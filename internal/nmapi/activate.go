package nmapi

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/singularityos-lab/sinty-nm/internal/core"
)

// onLinkEvent keeps the device registry in sync with kernel link add/remove events and
// republishes the root device lists. mu is taken only around the registry mutation.
func (m *Manager) onLinkEvent(li core.LinkInfo, up bool) {
	if !up {
		m.mu.Lock()
		d := m.devByIface[li.Name]
		if d != nil {
			m.removeDeviceLocked(d)
		}
		m.mu.Unlock()
		if d != nil {
			m.announceRemoved(d)
		}
		return
	}

	m.mu.Lock()
	d, existed := m.devByIface[li.Name]
	var renamed *Device
	if !existed {
		for _, x := range m.devices {
			if x.index == li.Index && x.iface != li.Name {
				renamed = x
				break
			}
		}
		if renamed != nil {
			m.removeDeviceLocked(renamed)
		}
		d = m.addDeviceLocked(li)
	}
	m.mu.Unlock()
	if renamed != nil {
		m.announceRemoved(renamed)
	}
	if existed {
		d.updateLink(li)
		return
	}
	if err := d.export(); err != nil {
		return
	}
	_ = m.conn.Emit(RootPath, RootIface+".DeviceAdded", d.path)
	m.refreshRootLists()
	if d.kind == core.KindWifi && d.managed {
		d.populateAPs()
		go m.syncP2PDevices()
	}
	if d.kind == core.KindEthernet {
		go m.manageWired(d) // a wired device appeared: raise the link, sense carrier, autoconnect
	}
}

func (m *Manager) removeDeviceLocked(d *Device) {
	kept := m.devices[:0]
	for _, x := range m.devices {
		if x != d {
			kept = append(kept, x)
		}
	}
	m.devices = kept
	delete(m.devByPath, d.path)
	if m.devByIface[d.iface] == d {
		delete(m.devByIface, d.iface)
	}
}

func (m *Manager) announceRemoved(d *Device) {
	d.unexport()
	_ = m.conn.Emit(RootPath, RootIface+".DeviceRemoved", d.path)
	m.refreshRootLists()
}

// onWifiEvent reflects backend wifi state transitions onto the device object and, on a
// completed association, refreshes the active access point and AP list.
func (m *Manager) onWifiEvent(ev core.WifiEvent) {
	m.mu.Lock()
	d := m.devByIface[ev.Device]
	m.mu.Unlock()
	if d == nil || d.kind != core.KindWifi {
		return
	}
	switch ev.State {
	case core.WifiConnected:
		d.setState(devStateActivated, devReasonNone)
		if len(ev.ConnectedSSID) > 0 {
			d.setActiveAP(d.apPathForSSID(ev.ConnectedSSID))
		}
		go d.populateAPs()
		m.adoptWifi(d, ev.ConnectedSSID)
	case core.WifiConnecting:
		d.setState(devStateConfig, devReasonNone)
	case core.WifiDisconnecting:
		d.setState(devStateDeactivating, devReasonNone)
	case core.WifiDisconnected:
		m.dropAdoptedWifi(d)
		d.setState(devStateDisconnected, devReasonNone)
		d.setActiveAP(nullPath)
	}
}

// onRFKillEvent mirrors the radio hard/soft block onto the root wireless-enabled flags.
// SetMust bypasses the writable callback, so this does not loop back into the radio path.
func (m *Manager) onRFKillEvent(soft, hard bool) {
	if m.rootProps == nil {
		return
	}
	m.setProp(m.rootProps, RootIface, "WirelessHardwareEnabled", !hard)
	m.setProp(m.rootProps, RootIface, "WirelessEnabled", !(soft || hard))
}

// activate creates and exports an ActiveConnection in the activating state, moves the
// device to prepare, and runs the actual bring-up asynchronously (NM returns the active
// connection path immediately, before association/DHCP complete).
func (m *Manager) activate(sc *SettingsConnection, dev *Device, specific dbus.ObjectPath) (*ActiveConnection, error) {
	if old := m.activeOn(dev); old != nil {
		m.deactivate(old)
	}
	ac := m.newActiveConnection(sc, dev, specific)
	ctx, cancel := context.WithCancel(m.runCtx())
	ac.cancel = cancel
	m.mu.Lock()
	m.activeConns[ac.path] = ac
	m.mu.Unlock()
	defer m.vpnAreaChanged(ac.typ)
	if err := ac.export(); err != nil {
		m.mu.Lock()
		delete(m.activeConns, ac.path)
		m.mu.Unlock()
		return nil, err
	}
	dev.setActiveConnection(ac.path)
	dev.setState(devStatePrepare, devReasonUserRequested)
	m.refreshRootLists()
	go m.runActivation(ctx, ac, sc, dev)
	return ac, nil
}

// activeOn returns the active connection currently bound to dev, if any.
func (m *Manager) activeOn(dev *Device) *ActiveConnection {
	dev.mu.Lock()
	p := dev.activeConn
	dev.mu.Unlock()
	if p == nullPath {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeConns[p]
}

// superseded reports whether ac was deactivated or replaced while it was being brought up.
func (m *Manager) superseded(ctx context.Context, ac *ActiveConnection) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return ctx.Err() != nil || ac.gone
}

// runActivation performs the bring-up and settles the final device/active-connection state.
func (m *Manager) runActivation(ctx context.Context, ac *ActiveConnection, sc *SettingsConnection, dev *Device) {
	err := m.bringUp(ctx, ac, sc, dev)
	if m.superseded(ctx, ac) {
		return
	}
	if err != nil {
		log.Printf("activation of %s on %s failed: %v", sc.id, dev.iface, err)
		dev.setState(devStateFailed, devReasonNone)
		m.deactivate(ac)
		m.retryWired(dev)
		return
	}
	ac.setState(acStateActivated, devReasonNone)
	dev.setState(devStateActivated, devReasonNone)
	if dev.kind == core.KindP2P {
		m.refreshRootLists()
		return
	}
	dev.mu.Lock()
	dev.autoTries = 0
	dev.mu.Unlock()
	m.mu.Lock()
	m.primary = ac.path
	m.mu.Unlock()
	m.refreshRootLists()
	m.pollConnectivity(ctx)
}

// bringUp drives the mechanism for a device kind: associate/link-up, then L3 (DHCP or the
// static/wireguard path).
func (m *Manager) bringUp(ctx context.Context, ac *ActiveConnection, sc *SettingsConnection, dev *Device) error {
	switch dev.kind {
	case core.KindWifi:
		dev.setState(devStateConfig, devReasonNone)
		secret := func([]byte) (string, error) { return sc.psk(), nil }
		if err := m.b.Wifi.Connect(dev.iface, sc.ssid(), secret); err != nil {
			return err
		}
		dev.setActiveAP(dev.apPathForSSID(sc.ssid()))
		return m.configureIPv4(ctx, ac, sc, dev)
	case core.KindEthernet:
		if err := m.b.Link.SetUp(dev.index, true); err != nil {
			return err
		}
		return m.configureIPv4(ctx, ac, sc, dev)
	case core.KindWireGuard:
		return m.bringUpWireGuard(ac, sc, dev)
	case core.KindP2P:
		return m.bringUpP2P(ctx, ac, sc, dev)
	default:
		return fmt.Errorf("unsupported device kind for %s", dev.iface)
	}
}

// configureIPv4 follows the profile's ipv4 method: nothing for disabled, the stored
// address for manual, a DHCP lease otherwise.
func (m *Manager) configureIPv4(ctx context.Context, ac *ActiveConnection, sc *SettingsConnection, dev *Device) error {
	switch sc.ipv4Method() {
	case "disabled":
		return nil
	case "manual":
		dev.setState(devStateIPConfig, devReasonNone)
		lease, extra, err := sc.manualLease()
		if err != nil {
			return err
		}
		return m.applyLease(ac, dev, lease, extra)
	}
	return m.configureDHCP(ctx, ac, sc, dev)
}

// configureDHCP acquires a lease, merges the profile's DNS choice into it, and applies it.
func (m *Manager) configureDHCP(ctx context.Context, ac *ActiveConnection, sc *SettingsConnection, dev *Device) error {
	dev.setState(devStateIPConfig, devReasonNone)
	mac, _ := net.ParseMAC(dev.mac)
	lease, err := m.b.DHCP.Acquire(ctx, dev.iface, mac)
	if err != nil {
		if dev.kind != core.KindEthernet || ctx.Err() != nil || len(mac) != 6 {
			return err
		}
		log.Printf("sinty-nmd: %v, using a link-local address", err)
		lease = core.LinkLocalLease(mac)
		sc.mergeDNS(lease)
		if err := m.applyLease(ac, dev, lease, nil); err != nil {
			return err
		}
		go m.keepAskingDHCP(ctx, ac, sc, dev, mac)
		return nil
	}
	sc.mergeDNS(lease)
	return m.applyLease(ac, dev, lease, nil)
}

func (m *Manager) keepAskingDHCP(ctx context.Context, ac *ActiveConnection, sc *SettingsConnection, dev *Device, mac net.HardwareAddr) {
	for tries := 1; ; tries++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wiredRetryDelay(tries)):
		}
		lease, err := m.b.DHCP.Acquire(ctx, dev.iface, mac)
		if err != nil {
			continue
		}
		if m.superseded(ctx, ac) {
			return
		}
		sc.mergeDNS(lease)
		if err := m.applyLease(ac, dev, lease, nil); err != nil {
			log.Printf("sinty-nmd: lease for %s arrived after link-local but could not be applied: %v", dev.iface, err)
		}
		return
	}
}

// applyLease applies address, default route, and DNS, then publishes an IP4Config on the
// device and active connection. extra lists further addresses of a manual profile.
func (m *Manager) applyLease(ac *ActiveConnection, dev *Device, lease *core.Lease, extra []net.IPNet) error {
	if err := m.b.Link.FlushAddrs(dev.index); err != nil {
		return fmt.Errorf("flush addrs before applying lease: %w", err)
	}
	if err := m.b.Link.AddAddr(dev.index, lease.IP, lease.PrefixLen); err != nil {
		return err
	}
	for _, a := range extra {
		prefix, _ := a.Mask.Size()
		if err := m.b.Link.AddAddr(dev.index, a.IP, prefix); err != nil {
			return err
		}
	}
	_ = m.b.Link.SetUp(dev.index, true)
	if lease.Gateway != nil {
		_ = m.b.Link.AddRoute(dev.index, core.RouteInfo{Gw: lease.Gateway, Metric: 100})
	}
	_ = m.b.DNS.Set(core.DNSEntry{Iface: dev.iface, Nameservers: lease.DNS, Domains: lease.Domains, Priority: 100})

	m.publishIP4(ac, dev, lease)
	return nil
}

func (m *Manager) publishIP4(ac *ActiveConnection, dev *Device, lease *core.Lease) {
	ip4 := m.newIP4Config(lease)
	if err := ip4.export(); err == nil {
		dev.mu.Lock()
		dev.ip4obj = ip4
		dev.mu.Unlock()
		dev.setIP4Config(ip4.path, nullPath)
		ac.setIP4(ip4.path)
	}
}

func (m *Manager) dropIP4(dev *Device) {
	dev.mu.Lock()
	old := dev.ip4obj
	dev.ip4obj = nil
	dev.mu.Unlock()
	if old != nil {
		old.unexport()
	}
	dev.setIP4Config(nullPath, nullPath)
}

// deactivate tears down an active connection: disconnect/remove the mechanism, flush L3,
// revert DNS, drop the objects, and settle the device back to disconnected.
func (m *Manager) deactivate(ac *ActiveConnection) {
	m.deactivateBecause(ac, devReasonUserRequested)
}

// deactivateBecause tears the connection down for reason. A lost carrier leaves the
// device unavailable rather than disconnected, as NetworkManager reports it.
func (m *Manager) deactivateBecause(ac *ActiveConnection, reason uint32) {
	m.mu.Lock()
	if ac.gone {
		m.mu.Unlock()
		return
	}
	ac.gone = true
	m.mu.Unlock()
	defer m.vpnAreaChanged(ac.typ)
	if ac.cancel != nil {
		ac.cancel()
	}
	dev := ac.device
	ac.setState(acStateDeactivating, reason)
	if dev != nil {
		dev.setState(devStateDeactivating, reason)
		switch dev.kind {
		case core.KindWifi:
			_ = m.b.Wifi.Disconnect(dev.iface)
		case core.KindWireGuard:
			m.tearDownWireGuard(ac)
			_ = m.b.WG.Remove(dev.iface)
		case core.KindP2P:
			m.tearDownP2P(dev)
		}
		if dev.kind != core.KindP2P {
			_ = m.b.Link.FlushAddrs(dev.index)
			_ = m.b.DNS.Revert(dev.iface)
		}
		dev.setActiveConnection(nullPath)
		dev.setActiveAP(nullPath)
		m.dropIP4(dev)
	}
	m.mu.Lock()
	delete(m.activeConns, ac.path)
	if m.primary == ac.path {
		m.primary = nullPath
	}
	m.mu.Unlock()
	ac.setState(acStateDeactivated, reason)
	ac.unexport()
	if ac.typ == "wifi-p2p" {
		if sc := m.settings.byPath(ac.conn); sc != nil {
			m.settings.remove(sc)
		}
	}
	if dev != nil {
		end := devStateDisconnected
		if reason == devReasonCarrier {
			end = devStateUnavailable
		}
		dev.setState(end, reason)
	}
	m.refreshRootLists()
}
