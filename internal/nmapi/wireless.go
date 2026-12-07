package nmapi

import (
	"bytes"

	"github.com/godbus/dbus/v5"

	"github.com/singularityos-lab/sinty-nm/internal/core"
)

// scanAndPopulate powers the radio, triggers a backend scan, and refreshes the AP list.
// GetOrderedNetworks only returns what a completed scan found, so a scan must run first;
// SetPowered is a no-op when the radio is already up. While the device is mid-activation
// the scan is skipped entirely: a scan issued during association aborts the handshake,
// which made every connect fail as long as the rescan loop was running.
func (d *Device) scanAndPopulate() {
	d.mu.Lock()
	activating := d.state >= devStatePrepare && d.state < devStateActivated
	d.mu.Unlock()
	if activating {
		return
	}
	if !d.m.wifiWanted() {
		_ = d.m.b.Wifi.SetPowered(d.iface, false)
		return
	}
	_ = d.m.b.Wifi.SetPowered(d.iface, true)
	_ = d.m.b.Wifi.Scan(d.iface)
	d.populateAPs()
}

// populateAPs reads the backend's ordered network list for this wifi device and
// reconciles the AccessPoint object set: new APs are exported and announced, vanished
// ones are unexported, survivors are refreshed in place. The AccessPoints property is
// republished with the live ordered paths.
func (d *Device) populateAPs() {
	nets, err := d.m.b.Wifi.OrderedNetworks(d.iface)
	if err != nil {
		return
	}
	link := d.currentLink()

	// Key by the backend Handle (the iwd Network object path): it is unique and stable
	// per network, whereas BSSID is empty for iwd (a Network aggregates its BSSes and
	// exposes no single MAC). Keying by BSSID collapsed every network onto the "" key,
	// so only one survived and the list showed a single AP.
	d.mu.Lock()
	old := d.apByHandle
	newList := make([]*AccessPoint, 0, len(nets))
	newByHandle := make(map[string]*AccessPoint, len(nets))
	var added []*AccessPoint
	seen := make(map[string]bool, len(nets))
	for _, n := range nets {
		seen[n.Handle] = true
		if ap, ok := old[n.Handle]; ok {
			if ap.path == d.activeAP && n.Frequency == 0 {
				n.Frequency = link.Frequency
			}
			ap.update(n)
			newByHandle[n.Handle] = ap
			newList = append(newList, ap)
			continue
		}
		ap := newAccessPoint(d.m, n)
		newByHandle[n.Handle] = ap
		newList = append(newList, ap)
		added = append(added, ap)
	}
	var removed []*AccessPoint
	for h, ap := range old {
		if !seen[h] {
			removed = append(removed, ap)
		}
	}
	d.aps = newList
	d.apByHandle = newByHandle
	paths := make([]dbus.ObjectPath, 0, len(newList))
	for _, ap := range newList {
		paths = append(paths, ap.path)
	}
	d.mu.Unlock()

	for _, ap := range added {
		if err := ap.export(); err == nil {
			_ = d.m.conn.Emit(d.path, ifaceWireless+".AccessPointAdded", ap.path)
		}
	}
	for _, ap := range removed {
		_ = d.m.conn.Emit(d.path, ifaceWireless+".AccessPointRemoved", ap.path)
		ap.unexport()
	}
	if d.props != nil {
		d.m.setProp(d.props, ifaceWireless, "AccessPoints", paths)
		d.m.setProp(d.props, ifaceWireless, "Bitrate", link.BitrateKbps)
	}
}

// currentLink asks the backend for the association in force; zero while the device
// is not activated.
func (d *Device) currentLink() core.WifiLink {
	d.mu.Lock()
	active := d.state == devStateActivated
	d.mu.Unlock()
	if !active {
		return core.WifiLink{}
	}
	link, err := d.m.b.Wifi.Link(d.iface)
	if err != nil {
		return core.WifiLink{}
	}
	return link
}

// apPathForSSID returns the object path of the AP advertising ssid, or nullPath.
func (d *Device) apPathForSSID(ssid []byte) dbus.ObjectPath {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, ap := range d.aps {
		if bytes.Equal(ap.ssid, ssid) {
			return ap.path
		}
	}
	return nullPath
}
