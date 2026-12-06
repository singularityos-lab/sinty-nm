package nmapi

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"

	"github.com/singularityos-lab/sinty-nm/internal/core"
)

const (
	defaultFindSeconds = 30
	maxFindSeconds     = 600
	findRefresh        = 2 * time.Second
	wfdPort            = 7236
	wfdThroughput      = 10
)

// P2PPeer is one Wi-Fi Direct device in range, exposed as
// org.freedesktop.NetworkManager.WifiP2PPeer.
type P2PPeer struct {
	m     *Manager
	path  dbus.ObjectPath
	props *prop.Properties

	mu   sync.Mutex
	last core.P2PPeer
}

func newP2PPeer(m *Manager, p core.P2PPeer) *P2PPeer {
	return &P2PPeer{m: m, path: m.peerGen.next(prefixPeer), last: p}
}

func (pp *P2PPeer) peer() core.P2PPeer {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	return pp.last
}

func (pp *P2PPeer) export() error {
	p := pp.peer()
	spec := prop.Map{
		ifaceP2PPeer: {
			"Name":         {Value: p.Name, Writable: false, Emit: prop.EmitTrue},
			"Flags":        {Value: uint32(0), Writable: false, Emit: prop.EmitConst},
			"Manufacturer": {Value: "", Writable: false, Emit: prop.EmitConst},
			"Model":        {Value: "", Writable: false, Emit: prop.EmitConst},
			"ModelNumber":  {Value: "", Writable: false, Emit: prop.EmitConst},
			"Serial":       {Value: "", Writable: false, Emit: prop.EmitConst},
			"WfdIEs":       {Value: wfdIEs(p.Display), Writable: false, Emit: prop.EmitTrue},
			"HwAddress":    {Value: p.Address, Writable: false, Emit: prop.EmitConst},
			"Strength":     {Value: p.Strength, Writable: false, Emit: prop.EmitTrue},
			"LastSeen":     {Value: int32(nowBoot()), Writable: false, Emit: prop.EmitTrue},
		},
	}
	props, err := prop.Export(pp.m.conn, pp.path, spec)
	if err != nil {
		return err
	}
	pp.props = props
	pp.m.om.add(pp.path, ifaceP2PPeer, props)
	node := &introspect.Node{
		Name: string(pp.path),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{Name: ifaceP2PPeer},
		},
	}
	return pp.m.conn.Export(introspect.NewIntrospectable(node), pp.path, "org.freedesktop.DBus.Introspectable")
}

func (pp *P2PPeer) unexport() {
	pp.m.om.remove(pp.path)
	_ = pp.m.conn.Export(nil, pp.path, "org.freedesktop.DBus.Properties")
	_ = pp.m.conn.Export(nil, pp.path, "org.freedesktop.DBus.Introspectable")
}

func (pp *P2PPeer) update(p core.P2PPeer) {
	pp.mu.Lock()
	pp.last = p
	pp.mu.Unlock()
	if pp.props == nil {
		return
	}
	pp.m.setProp(pp.props, ifaceP2PPeer, "Name", p.Name)
	pp.m.setProp(pp.props, ifaceP2PPeer, "Strength", p.Strength)
	pp.m.setProp(pp.props, ifaceP2PPeer, "WfdIEs", wfdIEs(p.Display))
	pp.m.setProp(pp.props, ifaceP2PPeer, "LastSeen", int32(nowBoot()))
}

// wfdIEs encodes a display service as the Wi-Fi Display subelements NetworkManager
// reports for a peer: the device information subelement with the role, session
// availability and RTSP port.
func wfdIEs(d *core.Display) []byte {
	if d == nil {
		return []byte{}
	}
	var info uint16
	switch {
	case d.Source && d.Sink:
		info = 3
	case d.Sink:
		info = 1
	}
	info |= 1 << 4
	if d.Sink && !d.Audio {
		info |= 1 << 10
	}
	out := []byte{0, 0, 6, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(out[3:], info)
	binary.BigEndian.PutUint16(out[5:], d.Port)
	binary.BigEndian.PutUint16(out[7:], wfdThroughput)
	return out
}

// displayOf reads the device information subelement of Wi-Fi Display subelements, as a
// client passes them in the wifi-p2p.wfd-ies setting. Nothing when there is none.
func displayOf(ies []byte) *core.Display {
	for len(ies) >= 3 {
		id := ies[0]
		size := int(binary.BigEndian.Uint16(ies[1:3]))
		if len(ies) < 3+size {
			return nil
		}
		body := ies[3 : 3+size]
		ies = ies[3+size:]
		if id != 0 || size < 6 {
			continue
		}
		info := binary.BigEndian.Uint16(body[0:2])
		d := &core.Display{Port: binary.BigEndian.Uint16(body[2:4])}
		switch info & 3 {
		case 0:
			d.Source = true
		case 3:
			d.Source, d.Sink = true, true
		default:
			d.Sink = true
		}
		d.Audio = d.Sink && info&(1<<10) == 0
		if !d.Source {
			d.Port = 0
		}
		return d
	}
	return nil
}

// newP2PDevice builds an unexported Device for the Wi-Fi Direct side of a radio.
func newP2PDevice(m *Manager, pd core.P2PDevice) *Device {
	d := newDevice(m, core.LinkInfo{Name: pd.Name, Kind: core.KindP2P, MAC: pd.MAC, Up: true})
	d.p2pHandle = pd.Handle
	d.peerByHandle = map[string]*P2PPeer{}
	return d
}

// startP2P publishes the P2P devices the backend offers and follows its events.
func (m *Manager) startP2P(ctx context.Context) {
	if m.b.P2P == nil {
		return
	}
	m.syncP2PDevices()
	go func() {
		_ = m.b.P2P.Subscribe(ctx, m.onP2PEvent)
	}()
}

// syncP2PDevices adds P2P devices that appeared (iwd started late, a radio was plugged)
// and drops those that left.
func (m *Manager) syncP2PDevices() {
	if m.b.P2P == nil {
		return
	}
	found, err := m.b.P2P.P2PDevices()
	if err != nil {
		return
	}
	want := map[string]core.P2PDevice{}
	for _, pd := range found {
		want[pd.Handle] = pd
	}
	m.mu.Lock()
	var gone []*Device
	have := map[string]bool{}
	for _, d := range m.devices {
		if d.kind != core.KindP2P {
			continue
		}
		if _, ok := want[d.p2pHandle]; !ok {
			gone = append(gone, d)
			continue
		}
		have[d.p2pHandle] = true
	}
	for _, d := range gone {
		m.removeDeviceLocked(d)
	}
	var added []*Device
	for handle, pd := range want {
		if have[handle] {
			continue
		}
		d := newP2PDevice(m, pd)
		m.devices = append(m.devices, d)
		m.devByPath[d.path] = d
		m.devByIface[d.iface] = d
		added = append(added, d)
	}
	m.mu.Unlock()
	for _, d := range gone {
		if ac := m.activeOn(d); ac != nil {
			m.deactivate(ac)
		}
		m.announceRemoved(d)
	}
	for _, d := range added {
		if err := d.export(); err != nil {
			continue
		}
		_ = m.conn.Emit(RootPath, RootIface+".DeviceAdded", d.path)
	}
	if len(gone) > 0 || len(added) > 0 {
		m.refreshRootLists()
	}
}

func (m *Manager) p2pDeviceByHandle(handle string) *Device {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.devices {
		if d.kind == core.KindP2P && d.p2pHandle == handle {
			return d
		}
	}
	return nil
}

// onP2PEvent refreshes the peers of the device the event is about, and ends a connection
// whose group ended.
func (m *Manager) onP2PEvent(ev core.P2PEvent) {
	if ev.Device == "" {
		m.syncP2PDevices()
		return
	}
	d := m.p2pDeviceByHandle(ev.Device)
	if d == nil {
		m.syncP2PDevices()
		return
	}
	if ev.Peer != "" && !ev.Connected {
		d.mu.Lock()
		ended := d.groupPeer == ev.Peer
		d.mu.Unlock()
		if ended {
			if ac := m.activeOn(d); ac != nil && ac.state == acStateActivated {
				m.deactivateBecause(ac, devReasonPeerGone)
			}
		}
	}
	d.refreshPeers()
}

// refreshPeers mirrors the backend's peer list onto WifiP2PPeer objects.
func (d *Device) refreshPeers() {
	found, err := d.m.b.P2P.Peers(d.p2pHandle)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	var added, removed []*P2PPeer
	d.mu.Lock()
	for _, p := range found {
		seen[p.Handle] = true
		if pp, ok := d.peerByHandle[p.Handle]; ok {
			pp.update(p)
			continue
		}
		pp := newP2PPeer(d.m, p)
		d.peerByHandle[p.Handle] = pp
		d.peers = append(d.peers, pp)
		added = append(added, pp)
	}
	kept := d.peers[:0]
	for _, pp := range d.peers {
		if seen[pp.peer().Handle] {
			kept = append(kept, pp)
			continue
		}
		delete(d.peerByHandle, pp.peer().Handle)
		removed = append(removed, pp)
	}
	d.peers = kept
	paths := d.peerPathsLocked()
	d.mu.Unlock()
	for _, pp := range added {
		if err := pp.export(); err == nil {
			_ = d.m.conn.Emit(d.path, ifaceWifiP2P+".PeerAdded", pp.path)
		}
	}
	for _, pp := range removed {
		_ = d.m.conn.Emit(d.path, ifaceWifiP2P+".PeerRemoved", pp.path)
		pp.unexport()
	}
	if d.props != nil && (len(added) > 0 || len(removed) > 0) {
		d.m.setProp(d.props, ifaceWifiP2P, "Peers", paths)
	}
}

func (d *Device) peerPathsLocked() []dbus.ObjectPath {
	out := make([]dbus.ObjectPath, 0, len(d.peers))
	for _, pp := range d.peers {
		out = append(out, pp.path)
	}
	return out
}

// peerByAddress returns the peer with the P2P device address addr, if one was found.
func (d *Device) peerByAddress(addr string) *P2PPeer {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, pp := range d.peers {
		if strings.EqualFold(pp.peer().Address, addr) {
			return pp
		}
	}
	return nil
}

// StartFind starts looking for Wi-Fi Direct devices for the "timeout" option in seconds
// (30 by default). While it looks, the machine advertises itself as a Wi-Fi Display
// source, so displays in range report their display service.
func (d *Device) StartFind(options map[string]dbus.Variant) *dbus.Error {
	if d.kind != core.KindP2P {
		return dbus.NewError("org.freedesktop.NetworkManager.Device.NotAllowed", []interface{}{"not a Wi-Fi P2P device"})
	}
	seconds := defaultFindSeconds
	if v, ok := options["timeout"]; ok {
		n, ok := v.Value().(int32)
		if !ok || n < 1 || n > maxFindSeconds {
			return dbus.NewError("org.freedesktop.NetworkManager.Device.InvalidArgument", []interface{}{"timeout must be between 1 and 600 seconds"})
		}
		seconds = int(n)
	}
	own := &core.Display{Source: true, Port: wfdPort}
	if err := d.m.b.P2P.StartFind(d.p2pHandle, own); err != nil {
		return dbus.MakeFailedError(err)
	}
	until := time.Now().Add(time.Duration(seconds) * time.Second)
	d.mu.Lock()
	running := !d.findUntil.IsZero()
	d.findUntil = until
	d.mu.Unlock()
	if !running {
		go d.findLoop()
	}
	return nil
}

// StopFind stops looking for Wi-Fi Direct devices.
func (d *Device) StopFind() *dbus.Error {
	if d.kind != core.KindP2P {
		return dbus.NewError("org.freedesktop.NetworkManager.Device.NotAllowed", []interface{}{"not a Wi-Fi P2P device"})
	}
	d.mu.Lock()
	d.findUntil = time.Time{}
	d.mu.Unlock()
	if err := d.m.b.P2P.StopFind(d.p2pHandle); err != nil {
		return dbus.MakeFailedError(err)
	}
	return nil
}

// findLoop refreshes the peers while a search runs and ends it at its deadline.
func (d *Device) findLoop() {
	ticker := time.NewTicker(findRefresh)
	defer ticker.Stop()
	ctx := d.m.runCtx()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		d.mu.Lock()
		until := d.findUntil
		d.mu.Unlock()
		if until.IsZero() {
			return
		}
		d.refreshPeers()
		if time.Now().After(until) {
			d.mu.Lock()
			d.findUntil = time.Time{}
			d.mu.Unlock()
			_ = d.m.b.P2P.StopFind(d.p2pHandle)
			return
		}
	}
}

// bringUpP2P forms the group with the profile's peer and publishes the group interface
// and the address the group handed out.
func (m *Manager) bringUpP2P(ctx context.Context, ac *ActiveConnection, sc *SettingsConnection, dev *Device) error {
	addr := sc.p2pPeer()
	if addr == "" {
		return fmt.Errorf("wifi-p2p profile without a peer")
	}
	pp := dev.peerByAddress(addr)
	if pp == nil {
		dev.refreshPeers()
		pp = dev.peerByAddress(addr)
	}
	if pp == nil {
		return fmt.Errorf("peer %s not found", addr)
	}
	ac.setSpecific(pp.path)
	dev.setState(devStateConfig, devReasonNone)
	handle := pp.peer().Handle
	dev.mu.Lock()
	dev.groupPeer = handle
	dev.mu.Unlock()
	iface, err := m.b.P2P.Connect(ctx, dev.p2pHandle, handle, displayOf(sc.wfdIEs()))
	if err != nil {
		dev.mu.Lock()
		dev.groupPeer = ""
		dev.mu.Unlock()
		return err
	}
	dev.setState(devStateIPConfig, devReasonNone)
	dev.setIPInterface(iface)
	li, err := m.b.Link.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("group interface %s: %w", iface, err)
	}
	lease, err := m.b.Link.IPv4(li.Index)
	if err != nil {
		return err
	}
	if lease == nil || lease.IP == nil {
		return fmt.Errorf("group interface %s has no address", iface)
	}
	m.publishIP4(ac, dev, lease)
	return nil
}

// tearDownP2P ends the group of a P2P device.
func (m *Manager) tearDownP2P(dev *Device) {
	dev.mu.Lock()
	peer := dev.groupPeer
	dev.groupPeer = ""
	dev.mu.Unlock()
	if peer != "" {
		_ = m.b.P2P.Disconnect(dev.p2pHandle, peer)
	}
	dev.setIPInterface(dev.iface)
}

// setIPInterface updates the IpInterface property.
func (d *Device) setIPInterface(iface string) {
	if d.props != nil {
		d.m.setProp(d.props, ifaceDevice, "IpInterface", iface)
	}
}
