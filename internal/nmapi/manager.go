package nmapi

import (
	"context"
	"log"
	"path/filepath"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"

	"github.com/singularityos-lab/sinty-nm/internal/core"

	"github.com/singularityos-lab/libsingularity/src/system/core/go/netkind"
)

// Backends is the wiring seam: main plugs the concrete rtnl/iwd/dhcp/wg/sys
// implementations of the core interfaces here, and nmapi drives them.
type Backends struct {
	Link   core.LinkBackend
	Wifi   core.WifiBackend
	DHCP   core.DHCPClient
	WG     core.WGBackend
	DNS    core.DNSManager
	RFKill core.RFKill
	Conn   core.ConnChecker
	Wwan   core.WwanBackend
	P2P    core.P2PBackend // nil when the wifi mechanism has no Wi-Fi Direct

	RadiosFile string
}

// Manager is the root org.freedesktop.NetworkManager object plus the live registries of
// child objects (devices, active connections, settings). It owns the bus connection and
// serializes registry mutation under mu.
type Manager struct {
	conn *dbus.Conn
	b    Backends

	rootProps *prop.Properties
	settings  *Settings
	om        *objectManager

	devGen  pathGen
	apGen   pathGen
	acGen   pathGen
	ipGen   pathGen
	peerGen pathGen

	mu          sync.Mutex
	devices     []*Device
	devByPath   map[dbus.ObjectPath]*Device
	devByIface  map[string]*Device
	activeConns map[dbus.ObjectPath]*ActiveConnection

	state        uint32
	connectivity core.Connectivity
	primary      dbus.ObjectPath

	wwanMu sync.Mutex

	radiosMu sync.Mutex
	radios   radios

	ctx context.Context
}

// New builds the manager bound to conn with the given backends. It loads persisted
// connection profiles and discovers the current links so Export can publish a populated
// tree; live updates and scans start in Run.
func New(conn *dbus.Conn, b Backends) (*Manager, error) {
	m := &Manager{
		conn:         conn,
		b:            b,
		devByPath:    map[dbus.ObjectPath]*Device{},
		devByIface:   map[string]*Device{},
		activeConns:  map[dbus.ObjectPath]*ActiveConnection{},
		state:        StateDisconnected,
		connectivity: core.ConnUnknown,
		primary:      nullPath,
		ctx:          context.Background(),
		radios:       loadRadios(b.RadiosFile),
	}
	m.om = newObjectManager(m)

	s, err := newSettings(m)
	if err != nil {
		return nil, err
	}
	m.settings = s

	links, err := b.Link.DumpLinks()
	if err != nil {
		return nil, err
	}
	for _, li := range links {
		m.addDeviceLocked(li)
	}
	return m, nil
}

// Export publishes the whole object tree: the root manager, the Settings store with its
// connections, and every discovered device with its sub-interfaces. Dynamic objects
// (access points, active connections, IP configs) export themselves as they are created.
// The well-known name is owned by main before Export runs.
func (m *Manager) Export() error {
	if err := m.om.export(); err != nil {
		return err
	}
	propsSpec := prop.Map{
		RootIface: {
			"Version":                 {Value: Version, Writable: false, Emit: prop.EmitConst},
			"State":                   {Value: m.state, Writable: false, Emit: prop.EmitTrue},
			"Connectivity":            {Value: uint32(m.connectivity), Writable: false, Emit: prop.EmitTrue},
			"Devices":                 {Value: m.managedPathsLocked(), Writable: false, Emit: prop.EmitTrue},
			"AllDevices":              {Value: m.allPathsLocked(), Writable: false, Emit: prop.EmitTrue},
			"ActiveConnections":       {Value: []dbus.ObjectPath{}, Writable: false, Emit: prop.EmitTrue},
			"PrimaryConnection":       {Value: m.primary, Writable: false, Emit: prop.EmitTrue},
			"NetworkingEnabled":       {Value: true, Writable: false, Emit: prop.EmitTrue},
			"WirelessEnabled":         {Value: m.radios.Wireless, Writable: true, Emit: prop.EmitTrue, Callback: m.onSetWirelessEnabled},
			"WirelessHardwareEnabled": {Value: true, Writable: false, Emit: prop.EmitTrue},
			"WwanEnabled":             {Value: m.radios.Wwan, Writable: true, Emit: prop.EmitTrue, Callback: m.onSetWwanEnabled},
			"WwanHardwareEnabled":     {Value: true, Writable: false, Emit: prop.EmitTrue},
		},
	}
	p, err := prop.Export(m.conn, RootPath, propsSpec)
	if err != nil {
		return err
	}
	m.rootProps = p
	m.om.add(RootPath, RootIface, p)

	mapping := map[string]string{"NMState": "state"}
	if err := m.conn.ExportWithMap(m, mapping, RootPath, RootIface); err != nil {
		return err
	}
	if err := m.conn.Export(introspect.NewIntrospectable(m.rootNode()), RootPath, "org.freedesktop.DBus.Introspectable"); err != nil {
		return err
	}

	if err := m.settings.export(); err != nil {
		return err
	}
	if err := m.exportVPNArea(); err != nil {
		return err
	}
	m.mu.Lock()
	devs := append([]*Device(nil), m.devices...)
	m.mu.Unlock()
	for _, d := range devs {
		if err := d.export(); err != nil {
			return err
		}
	}

	// Reflect the current radio hard-block on the hardware-enabled props.
	if hard, err := m.b.RFKill.WifiHardBlocked(); err == nil {
		m.setProp(m.rootProps, RootIface, "WirelessHardwareEnabled", !hard)
	}
	return nil
}

// Run starts the backend event loops (link, wifi, rfkill), performs the initial access
// point population, and polls connectivity. It blocks until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) error {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	m.restoreRadios()

	go func() {
		_ = m.b.Link.Subscribe(ctx, m.onLinkEvent)
	}()
	go func() {
		_ = m.b.Wifi.Subscribe(ctx, m.onWifiEvent)
	}()
	go func() {
		_ = m.b.RFKill.Subscribe(ctx, m.onRFKillEvent)
	}()

	m.mu.Lock()
	wifiDevs := make([]*Device, 0)
	ethDevs := make([]*Device, 0)
	for _, d := range m.devices {
		switch d.kind {
		case core.KindWifi:
			wifiDevs = append(wifiDevs, d)
		case core.KindEthernet:
			ethDevs = append(ethDevs, d)
		}
	}
	m.mu.Unlock()
	// Ethernet present at boot (desktop/dock, QEMU virtio-net): raise the link so carrier can
	// be sensed, then DHCP. Wifi self-associates via iwd; wired has no equivalent, so without
	// this a wired-only machine boots with no network.
	for _, d := range ethDevs {
		go m.manageWired(d)
	}
	// Power each wifi radio up and kick an initial scan so the AP list is populated at
	// startup (GetOrderedNetworks only returns what a scan already found). Then keep
	// rescanning on a slow cadence so the list stays fresh while the desktop is open.
	for _, d := range wifiDevs {
		go d.scanAndPopulate()
	}
	go m.rescanLoop(ctx, wifiDevs)
	m.startP2P(ctx)
	go netkind.Watch(ctx, filepath.Dir(domainNetwork), m.publishNetworkKind)

	m.pollConnectivity(ctx)
	ticker := time.NewTicker(connectivityInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			m.pollConnectivity(ctx)
		}
	}
}

const (
	connectivityInterval = 5 * time.Minute
	rescanInterval       = 20 * time.Second
	scanInterest         = 2 * time.Minute
)

// rescanLoop keeps re-scanning a wifi device for a while after a client asked for a
// scan, so the AP list stays fresh while someone is looking at it. iwd scans on its own
// to join known networks, so nothing else needs the radio woken.
func (m *Manager) rescanLoop(ctx context.Context, wifiDevs []*Device) {
	ticker := time.NewTicker(rescanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			for _, d := range wifiDevs {
				d.mu.Lock()
				wanted := d.scanWanted
				d.mu.Unlock()
				if rescanDue(now, wanted) {
					d.scanAndPopulate()
				}
			}
		}
	}
}

func rescanDue(now, wanted time.Time) bool {
	return !wanted.IsZero() && now.Sub(wanted) <= scanInterest
}

// rootNode is the introspection data for the root manager object.
func (m *Manager) rootNode() *introspect.Node {
	return &introspect.Node{
		Name: string(RootPath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{
				Name: RootIface,
				Methods: []introspect.Method{
					{Name: "GetDevices", Args: []introspect.Arg{{Name: "devices", Type: "ao", Direction: "out"}}},
					{Name: "GetAllDevices", Args: []introspect.Arg{{Name: "devices", Type: "ao", Direction: "out"}}},
					{Name: "GetDeviceByIpIface", Args: []introspect.Arg{{Name: "iface", Type: "s", Direction: "in"}, {Name: "device", Type: "o", Direction: "out"}}},
					{Name: "ActivateConnection", Args: []introspect.Arg{{Name: "connection", Type: "o", Direction: "in"}, {Name: "device", Type: "o", Direction: "in"}, {Name: "specific_object", Type: "o", Direction: "in"}, {Name: "active_connection", Type: "o", Direction: "out"}}},
					{Name: "AddAndActivateConnection", Args: []introspect.Arg{{Name: "connection", Type: "a{sa{sv}}", Direction: "in"}, {Name: "device", Type: "o", Direction: "in"}, {Name: "specific_object", Type: "o", Direction: "in"}, {Name: "path", Type: "o", Direction: "out"}, {Name: "active_connection", Type: "o", Direction: "out"}}},
					{Name: "DeactivateConnection", Args: []introspect.Arg{{Name: "active_connection", Type: "o", Direction: "in"}}},
					{Name: "CheckConnectivity", Args: []introspect.Arg{{Name: "connectivity", Type: "u", Direction: "out"}}},
					{Name: "Enable", Args: []introspect.Arg{{Name: "enable", Type: "b", Direction: "in"}}},
					{Name: "GetPermissions", Args: []introspect.Arg{{Name: "permissions", Type: "a{ss}", Direction: "out"}}},
					{Name: "state", Args: []introspect.Arg{{Name: "state", Type: "u", Direction: "out"}}},
				},
				Signals: []introspect.Signal{
					{Name: "StateChanged", Args: []introspect.Arg{{Name: "state", Type: "u"}}},
					{Name: "DeviceAdded", Args: []introspect.Arg{{Name: "device_path", Type: "o"}}},
					{Name: "DeviceRemoved", Args: []introspect.Arg{{Name: "device_path", Type: "o"}}},
				},
			},
		},
	}
}

// GetDevices returns the managed device object paths.
func (m *Manager) GetDevices() ([]dbus.ObjectPath, *dbus.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.managedPathsLocked(), nil
}

// GetAllDevices returns every known device, managed or not (NM distinguishes the two).
func (m *Manager) GetAllDevices() ([]dbus.ObjectPath, *dbus.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.allPathsLocked(), nil
}

// GetDeviceByIpIface resolves a device by its IP interface name.
func (m *Manager) GetDeviceByIpIface(iface string) (dbus.ObjectPath, *dbus.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devByIface[iface]; ok {
		return d.path, nil
	}
	return nullPath, dbus.NewError("org.freedesktop.NetworkManager.UnknownDevice", []interface{}{"no such device"})
}

// ActivateConnection activates a persisted profile on a device.
func (m *Manager) ActivateConnection(connection, device, specificObject dbus.ObjectPath) (dbus.ObjectPath, *dbus.Error) {
	sc := m.settings.byPath(connection)
	if sc == nil {
		return nullPath, dbus.NewError("org.freedesktop.NetworkManager.UnknownConnection", []interface{}{"no such connection"})
	}
	dev := m.resolveDevice(device, sc)
	if dev == nil && sc.connType() == "wireguard" {
		d, err := m.ensureWireGuardDevice(sc)
		if err != nil {
			return nullPath, dbus.MakeFailedError(err)
		}
		dev = d
	}
	if dev == nil {
		return nullPath, dbus.NewError("org.freedesktop.NetworkManager.UnknownDevice", []interface{}{"no suitable device"})
	}
	ac, err := m.activate(sc, dev, specificObject)
	if err != nil {
		return nullPath, dbus.MakeFailedError(err)
	}
	return ac.path, nil
}

// AddAndActivateConnection persists a new profile and immediately activates it. Per NM
// semantics the settings may be PARTIAL: clients (the shell's connect_to_ap builds only
// the wireless+security sections) rely on the daemon completing the connection from the
// device and the specific object, so missing pieces are filled in before validation.
func (m *Manager) AddAndActivateConnection(settings map[string]map[string]dbus.Variant, device, specificObject dbus.ObjectPath) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	m.completeSettings(settings, device, specificObject)
	sc, err := m.settings.add(settings)
	if err != nil {
		return nullPath, nullPath, dbus.MakeFailedError(err)
	}
	dev := m.resolveDevice(device, sc)
	if dev == nil && sc.connType() == "wireguard" {
		d, err := m.ensureWireGuardDevice(sc)
		if err != nil {
			return sc.path, nullPath, dbus.MakeFailedError(err)
		}
		dev = d
	}
	if dev == nil {
		return sc.path, nullPath, dbus.NewError("org.freedesktop.NetworkManager.UnknownDevice", []interface{}{"no suitable device"})
	}
	ac, err := m.activate(sc, dev, specificObject)
	if err != nil {
		return sc.path, nullPath, dbus.MakeFailedError(err)
	}
	return sc.path, ac.path, nil
}

// completeSettings fills the gaps of a partial AddAndActivateConnection payload the way
// NM does: a "connection" section with type inferred from the sections present, an id
// derived from the SSID (or interface kind), and the SSID itself taken from the specific
// object's access point when the client only pointed at the AP.
func (m *Manager) completeSettings(settings map[string]map[string]dbus.Variant, device, specificObject dbus.ObjectPath) {
	if settings == nil {
		return
	}
	connType := ""
	switch {
	case settings["802-11-wireless"] != nil || settings["802-11-wireless-security"] != nil:
		connType = "802-11-wireless"
	case settings["wireguard"] != nil:
		connType = "wireguard"
	case settings["wifi-p2p"] != nil:
		connType = "wifi-p2p"
	case settings["802-3-ethernet"] != nil:
		connType = "802-3-ethernet"
	}
	if connType == "" && device != "" && device != nullPath {
		m.mu.Lock()
		if d := m.devByPath[device]; d != nil {
			switch d.kind {
			case core.KindWifi:
				connType = "802-11-wireless"
			case core.KindEthernet:
				connType = "802-3-ethernet"
			case core.KindWireGuard:
				connType = "wireguard"
			case core.KindP2P:
				connType = "wifi-p2p"
			}
		}
		m.mu.Unlock()
	}

	if connType == "802-11-wireless" {
		if settings["802-11-wireless"] == nil {
			settings["802-11-wireless"] = map[string]dbus.Variant{}
		}
		g := settings["802-11-wireless"]
		if _, ok := g["ssid"]; !ok {
			if ssid := m.apSSID(device, specificObject); len(ssid) > 0 {
				g["ssid"] = dbus.MakeVariant(ssid)
			}
		}
	}

	if settings["connection"] == nil {
		settings["connection"] = map[string]dbus.Variant{}
	}
	c := settings["connection"]
	if variantString(c, "type") == "" && connType != "" {
		c["type"] = dbus.MakeVariant(connType)
	}
	if variantString(c, "id") == "" {
		id := ""
		if g := settings["802-11-wireless"]; g != nil {
			if b, ok := g["ssid"].Value().([]byte); ok {
				id = string(b)
			} else if s, ok := g["ssid"].Value().(string); ok {
				id = s
			}
		}
		if id == "" {
			id = "connection"
		}
		c["id"] = dbus.MakeVariant(id)
	}
}

// apSSID resolves the SSID of the access point at path on the given device (or any
// device when the device path is unspecific). Empty when the AP is unknown.
func (m *Manager) apSSID(device, apPath dbus.ObjectPath) []byte {
	if apPath == "" || apPath == nullPath {
		return nil
	}
	m.mu.Lock()
	devs := make([]*Device, 0, len(m.devices))
	if d := m.devByPath[device]; d != nil {
		devs = append(devs, d)
	} else {
		devs = append(devs, m.devices...)
	}
	m.mu.Unlock()
	for _, d := range devs {
		d.mu.Lock()
		for _, ap := range d.aps {
			if ap.path == apPath {
				ssid := append([]byte(nil), ap.ssid...)
				d.mu.Unlock()
				return ssid
			}
		}
		d.mu.Unlock()
	}
	return nil
}

// DeactivateConnection tears down an active connection and drops it.
func (m *Manager) DeactivateConnection(activeConnection dbus.ObjectPath) *dbus.Error {
	m.mu.Lock()
	ac := m.activeConns[activeConnection]
	m.mu.Unlock()
	if ac == nil {
		return dbus.NewError("org.freedesktop.NetworkManager.ConnectionNotActive", []interface{}{"not active"})
	}
	m.deactivate(ac)
	return nil
}

// CheckConnectivity forces a connectivity probe and returns the fresh state.
func (m *Manager) CheckConnectivity() (uint32, *dbus.Error) {
	ctx := m.runCtx()
	m.pollConnectivity(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	return uint32(m.connectivity), nil
}

// Enable toggles networking on/off. We reflect it on NetworkingEnabled; the radio path is
// handled via WirelessEnabled.
func (m *Manager) Enable(enable bool) *dbus.Error {
	if m.rootProps != nil {
		m.setProp(m.rootProps, RootIface, "NetworkingEnabled", enable)
	}
	return nil
}

// GetPermissions returns the PolicyKit-style permission map. We are permissive: every
// known permission is granted (single-user Sinty box).
func (m *Manager) GetPermissions() (map[string]string, *dbus.Error) {
	perms := map[string]string{
		"org.freedesktop.NetworkManager.enable-disable-network": "yes",
		"org.freedesktop.NetworkManager.enable-disable-wifi":    "yes",
		"org.freedesktop.NetworkManager.enable-disable-wwan":    "yes",
		"org.freedesktop.NetworkManager.network-control":        "yes",
		"org.freedesktop.NetworkManager.wifi.share.protected":   "yes",
		"org.freedesktop.NetworkManager.wifi.share.open":        "yes",
		"org.freedesktop.NetworkManager.settings.modify.system": "yes",
		"org.freedesktop.NetworkManager.settings.modify.own":    "yes",
	}
	return perms, nil
}

// NMState is exported on the bus as the lowercase "state" method (NM's legacy accessor).
func (m *Manager) NMState() (uint32, *dbus.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, nil
}

// onSetWirelessEnabled accepts the Set immediately and applies the radio change off the
// caller path: rfkill soft-block plus powering the wifi devices.
func (m *Manager) onSetWirelessEnabled(c *prop.Change) *dbus.Error {
	on, _ := c.Value.(bool)
	go func() {
		m.keepRadios(func(r *radios) { r.Wireless = on })
		_ = m.b.RFKill.SetWifiBlocked(!on)
		m.mu.Lock()
		devs := append([]*Device(nil), m.devices...)
		m.mu.Unlock()
		for _, d := range devs {
			if d.kind == core.KindWifi {
				_ = m.b.Wifi.SetPowered(d.iface, on)
			}
		}
	}()
	return nil
}

func (m *Manager) onSetWwanEnabled(c *prop.Change) *dbus.Error {
	on, _ := c.Value.(bool)
	go func() {
		m.wwanMu.Lock()
		defer m.wwanMu.Unlock()
		got := m.applyWwan(on)
		if got != on {
			m.rootProps.SetMust(RootIface, "WwanEnabled", got)
		}
		m.keepRadios(func(r *radios) { r.Wwan = got })
	}()
	return nil
}

func (m *Manager) applyWwan(on bool) bool {
	if m.b.Wwan == nil {
		return on
	}
	if err := m.b.Wwan.SetPowered(on); err != nil {
		log.Printf("wwan: %v", err)
		return !on
	}
	return on
}

// addDeviceLocked creates and registers a Device from a link. mu must be held.
func (m *Manager) addDeviceLocked(li core.LinkInfo) *Device {
	if _, ok := m.devByIface[li.Name]; ok {
		return m.devByIface[li.Name]
	}
	d := newDevice(m, li)
	m.devices = append(m.devices, d)
	m.devByPath[d.path] = d
	m.devByIface[li.Name] = d
	return d
}

// managedPathsLocked returns object paths of managed devices. mu must be held.
func (m *Manager) managedPathsLocked() []dbus.ObjectPath {
	out := []dbus.ObjectPath{}
	for _, d := range m.devices {
		if d.managed {
			out = append(out, d.path)
		}
	}
	return out
}

// allPathsLocked returns object paths of every device. mu must be held.
func (m *Manager) allPathsLocked() []dbus.ObjectPath {
	out := []dbus.ObjectPath{}
	for _, d := range m.devices {
		out = append(out, d.path)
	}
	return out
}

// resolveDevice picks the device for an activation: the explicit path if given and known,
// otherwise the first managed device matching the profile's connection type.
func (m *Manager) resolveDevice(path dbus.ObjectPath, sc *SettingsConnection) *Device {
	m.mu.Lock()
	defer m.mu.Unlock()
	if path != "" && path != nullPath {
		return m.devByPath[path]
	}
	want := sc.connType()
	if want == "wireguard" {
		if d := m.devByIface[sc.interfaceName()]; d != nil && d.kind == core.KindWireGuard {
			return d
		}
		return nil
	}
	for _, d := range m.devices {
		if !d.managed {
			continue
		}
		if (want == "802-11-wireless" && d.kind == core.KindWifi) ||
			(want == "802-3-ethernet" && d.kind == core.KindEthernet) ||
			(want == "wifi-p2p" && d.kind == core.KindP2P) {
			return d
		}
	}
	return nil
}

// runCtx returns the active Run context, or Background if Run has not started.
func (m *Manager) runCtx() context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx != nil {
		return m.ctx
	}
	return context.Background()
}

// pollConnectivity probes reachability and updates the Connectivity property and the
// derived global State.
func (m *Manager) pollConnectivity(ctx context.Context) {
	c, err := m.b.Conn.Check(ctx)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.connectivity = c
	m.mu.Unlock()
	if m.rootProps != nil {
		m.setProp(m.rootProps, RootIface, "Connectivity", uint32(c))
	}
	switch c {
	case core.ConnFull:
		m.setState(StateConnectedGlobal)
	case core.ConnLimited, core.ConnPortal:
		m.setState(StateConnectedSite)
	case core.ConnNone:
		m.setState(StateConnectedLocal)
	}
}

// setState updates the global State property and emits StateChanged.
func (m *Manager) setState(s uint32) {
	m.mu.Lock()
	if m.state == s {
		m.mu.Unlock()
		return
	}
	m.state = s
	m.mu.Unlock()
	if m.rootProps != nil {
		m.setProp(m.rootProps, RootIface, "State", s)
	}
	_ = m.conn.Emit(RootPath, RootIface+".StateChanged", s)
}

// refreshRootLists recomputes and publishes Devices, AllDevices, and ActiveConnections.
func (m *Manager) refreshRootLists() {
	if m.rootProps == nil {
		return
	}
	m.mu.Lock()
	managed := m.managedPathsLocked()
	all := m.allPathsLocked()
	acs := make([]dbus.ObjectPath, 0, len(m.activeConns))
	for p := range m.activeConns {
		acs = append(acs, p)
	}
	primary := m.primary
	m.mu.Unlock()
	m.setProp(m.rootProps, RootIface, "Devices", managed)
	m.setProp(m.rootProps, RootIface, "AllDevices", all)
	m.setProp(m.rootProps, RootIface, "ActiveConnections", acs)
	m.setProp(m.rootProps, RootIface, "PrimaryConnection", primary)
	m.publishNetworkKind()
}

func (m *Manager) setProp(p *prop.Properties, iface, name string, v any) {
	defer func() {
		if r := recover(); r != nil {
			if m.conn.Connected() {
				panic(r)
			}
		}
	}()
	p.SetMust(iface, name, v)
}
