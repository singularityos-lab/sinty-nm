package iwd

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"

	"github.com/singularityos-lab/sinty-nm/internal/core"
)

const (
	ifaceP2PDevice      = "net.connman.iwd.p2p.Device"
	ifaceP2PPeer        = "net.connman.iwd.p2p.Peer"
	ifaceP2PDisplay     = "net.connman.iwd.p2p.Display"
	ifaceServiceManager = "net.connman.iwd.p2p.ServiceManager"
	ifaceSimpleConfig   = "net.connman.iwd.SimpleConfiguration"

	serviceManagerPath = dbus.ObjectPath("/net/connman/iwd")
)

// P2P is the Wi-Fi Direct side of iwd. iwd holds discovery and the display service on
// behalf of the D-Bus connection that asked for them, so both live as long as the
// daemon's connection.
type P2P struct {
	conn *dbus.Conn

	mu      sync.Mutex
	display *core.Display
}

// NewP2P builds the backend over an existing system-bus connection.
func NewP2P(conn *dbus.Conn) *P2P {
	return &P2P{conn: conn}
}

func (p *P2P) objects() managedObjects {
	var objs managedObjects
	err := p.conn.Object(Dest, "/").
		Call(ifaceObjectManager+".GetManagedObjects", dbus.FlagNoAutoStart).Store(&objs)
	if err != nil {
		return managedObjects{}
	}
	return objs
}

// P2PDevices lists every radio iwd offers Wi-Fi Direct on, named after its station
// interface as NetworkManager names P2P devices.
func (p *P2P) P2PDevices() ([]core.P2PDevice, error) {
	objs := p.objects()
	var out []core.P2PDevice
	for path, ifaces := range objs {
		if _, ok := ifaces[ifaceP2PDevice]; !ok {
			continue
		}
		name, mac := stationOf(objs, path)
		if name == "" {
			name = strings.TrimPrefix(string(path), "/net/connman/iwd/")
		}
		out = append(out, core.P2PDevice{Name: "p2p-dev-" + name, MAC: mac, Handle: string(path)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Handle < out[j].Handle })
	return out, nil
}

// stationOf returns the interface name and address of the station on the same adapter
// as the P2P device at path.
func stationOf(objs managedObjects, p2p dbus.ObjectPath) (string, string) {
	for _, ifaces := range objs {
		dev, ok := ifaces[ifaceDevice]
		if !ok || variantPath(dev["Adapter"]) != p2p {
			continue
		}
		return variantString(dev["Name"]), variantString(dev["Address"])
	}
	return "", ""
}

// StartFind enables the P2P device and starts discovery.
func (p *P2P) StartFind(dev string, own *core.Display) error {
	if err := p.enable(dev); err != nil {
		return err
	}
	if err := p.advertise(own); err != nil {
		return err
	}
	err := p.conn.Object(Dest, dbus.ObjectPath(dev)).
		Call(ifaceP2PDevice+".RequestDiscovery", dbus.FlagNoAutoStart).Err
	if err != nil && !isDBusError(err, "net.connman.iwd.AlreadyExists") {
		return fmt.Errorf("iwd: discovery on %s: %w", dev, err)
	}
	return nil
}

// StopFind ends the discovery StartFind asked for.
func (p *P2P) StopFind(dev string) error {
	err := p.conn.Object(Dest, dbus.ObjectPath(dev)).
		Call(ifaceP2PDevice+".ReleaseDiscovery", dbus.FlagNoAutoStart).Err
	if err != nil && !isDBusError(err, "net.connman.iwd.NotFound") {
		return err
	}
	return nil
}

func (p *P2P) enable(dev string) error {
	obj := p.conn.Object(Dest, dbus.ObjectPath(dev))
	v, err := obj.GetProperty(ifaceP2PDevice + ".Enabled")
	if err == nil && variantBool(v) {
		return nil
	}
	err = obj.Call(ifaceProps+".Set", dbus.FlagNoAutoStart,
		ifaceP2PDevice, "Enabled", dbus.MakeVariant(true)).Err
	if err != nil {
		return fmt.Errorf("iwd: enable %s: %w", dev, err)
	}
	return nil
}

// advertise registers own as this machine's display service, replacing a different one.
// A nil own leaves whatever is registered.
func (p *P2P) advertise(own *core.Display) error {
	if own == nil || (!own.Source && !own.Sink) {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.display != nil && *p.display == *own {
		return nil
	}
	manager := p.conn.Object(Dest, serviceManagerPath)
	if p.display != nil {
		_ = manager.Call(ifaceServiceManager+".UnregisterDisplayService", dbus.FlagNoAutoStart).Err
		p.display = nil
	}
	props := map[string]dbus.Variant{
		"Source": dbus.MakeVariant(own.Source),
		"Sink":   dbus.MakeVariant(own.Sink),
	}
	if own.Source && own.Port != 0 {
		props["Port"] = dbus.MakeVariant(own.Port)
	}
	if own.Sink {
		props["HasAudio"] = dbus.MakeVariant(own.Audio)
	}
	err := manager.Call(ifaceServiceManager+".RegisterDisplayService", dbus.FlagNoAutoStart, props).Err
	if isDBusError(err, "net.connman.iwd.AlreadyExists") {
		_ = manager.Call(ifaceServiceManager+".UnregisterDisplayService", dbus.FlagNoAutoStart).Err
		err = manager.Call(ifaceServiceManager+".RegisterDisplayService", dbus.FlagNoAutoStart, props).Err
	}
	if err != nil {
		return fmt.Errorf("iwd: display service: %w", err)
	}
	copied := *own
	p.display = &copied
	return nil
}

// Peers lists the devices the last discovery found.
func (p *P2P) Peers(dev string) ([]core.P2PPeer, error) {
	var found []struct {
		Path dbus.ObjectPath
		RSSI int16
	}
	err := p.conn.Object(Dest, dbus.ObjectPath(dev)).
		Call(ifaceP2PDevice+".GetPeers", dbus.FlagNoAutoStart).Store(&found)
	if err != nil {
		return nil, fmt.Errorf("iwd: peers of %s: %w", dev, err)
	}
	objs := p.objects()
	out := make([]core.P2PPeer, 0, len(found))
	for _, f := range found {
		ifaces, ok := objs[f.Path]
		if !ok {
			continue
		}
		peer := peerFrom(f.Path, ifaces)
		peer.Strength = signalToPercent(f.RSSI)
		out = append(out, peer)
	}
	return out, nil
}

func peerFrom(path dbus.ObjectPath, ifaces map[string]map[string]dbus.Variant) core.P2PPeer {
	props := ifaces[ifaceP2PPeer]
	peer := core.P2PPeer{
		Handle:    string(path),
		Name:      variantString(props["Name"]),
		Address:   strings.ToUpper(variantString(props["Address"])),
		Connected: variantBool(props["Connected"]),
		Iface:     variantString(props["ConnectedInterface"]),
	}
	if d, ok := ifaces[ifaceP2PDisplay]; ok {
		port, _ := d["Port"].Value().(uint16)
		peer.Display = &core.Display{
			Source: variantBool(d["Source"]),
			Sink:   variantBool(d["Sink"]),
			Port:   port,
			Audio:  variantBool(d["HasAudio"]),
		}
	}
	return peer
}

// Connect forms a group with peer by push button. iwd answers once the group is up and
// the group interface has its address, whichever side became the group owner.
func (p *P2P) Connect(ctx context.Context, dev, peer string, own *core.Display) (string, error) {
	if err := p.enable(dev); err != nil {
		return "", err
	}
	if err := p.advertise(own); err != nil {
		return "", err
	}
	obj := p.conn.Object(Dest, dbus.ObjectPath(peer))
	call := obj.CallWithContext(ctx, ifaceSimpleConfig+".PushButton", dbus.FlagNoAutoStart)
	if call.Err != nil {
		if ctx.Err() != nil {
			_ = p.Disconnect(dev, peer)
			return "", ctx.Err()
		}
		return "", fmt.Errorf("iwd: connect to %s: %w", peer, call.Err)
	}
	v, err := obj.GetProperty(ifaceP2PPeer + ".ConnectedInterface")
	if err != nil {
		return "", fmt.Errorf("iwd: group interface of %s: %w", peer, err)
	}
	iface := variantString(v)
	if iface == "" {
		return "", fmt.Errorf("iwd: %s connected without a group interface", peer)
	}
	return iface, nil
}

// Disconnect ends the group with peer.
func (p *P2P) Disconnect(dev, peer string) error {
	err := p.conn.Object(Dest, dbus.ObjectPath(peer)).
		Call(ifaceP2PPeer+".Disconnect", dbus.FlagNoAutoStart).Err
	if err != nil && !isDBusError(err, "net.connman.iwd.NotConnected") {
		return err
	}
	return nil
}

// Subscribe reports peers appearing and leaving and groups forming and ending, until ctx
// is cancelled.
func (p *P2P) Subscribe(ctx context.Context, fn func(core.P2PEvent)) error {
	matches := [][]dbus.MatchOption{
		{dbus.WithMatchSender(Dest), dbus.WithMatchInterface(ifaceObjectManager), dbus.WithMatchMember("InterfacesAdded")},
		{dbus.WithMatchSender(Dest), dbus.WithMatchInterface(ifaceObjectManager), dbus.WithMatchMember("InterfacesRemoved")},
		{dbus.WithMatchSender(Dest), dbus.WithMatchInterface(ifaceProps), dbus.WithMatchMember("PropertiesChanged"), dbus.WithMatchArg(0, ifaceP2PPeer)},
	}
	for _, m := range matches {
		if err := p.conn.AddMatchSignal(m...); err != nil {
			return err
		}
	}
	ch := make(chan *dbus.Signal, 64)
	p.conn.Signal(ch)
	defer p.conn.RemoveSignal(ch)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case sig, ok := <-ch:
			if !ok {
				return nil
			}
			if ev, ok := p.eventOf(sig); ok {
				fn(ev)
			}
		}
	}
}

func (p *P2P) eventOf(sig *dbus.Signal) (core.P2PEvent, bool) {
	switch sig.Name {
	case ifaceObjectManager + ".InterfacesAdded", ifaceObjectManager + ".InterfacesRemoved":
		if len(sig.Body) < 2 || !peerTouched(sig.Body[1]) {
			return core.P2PEvent{}, false
		}
		path, _ := sig.Body[0].(dbus.ObjectPath)
		return core.P2PEvent{Device: deviceOfPeer(path)}, true
	case ifaceProps + ".PropertiesChanged":
		if len(sig.Body) < 2 {
			return core.P2PEvent{}, false
		}
		if iface, _ := sig.Body[0].(string); iface != ifaceP2PPeer {
			return core.P2PEvent{}, false
		}
		changed, _ := sig.Body[1].(map[string]dbus.Variant)
		v, ok := changed["Connected"]
		if !ok {
			return core.P2PEvent{}, false
		}
		return core.P2PEvent{
			Device:    deviceOfPeer(sig.Path),
			Peer:      string(sig.Path),
			Connected: variantBool(v),
		}, true
	}
	return core.P2PEvent{}, false
}

// peerTouched reports whether an InterfacesAdded or InterfacesRemoved body names the
// peer interface.
func peerTouched(body interface{}) bool {
	switch v := body.(type) {
	case map[string]map[string]dbus.Variant:
		_, ok := v[ifaceP2PPeer]
		return ok
	case []string:
		for _, s := range v {
			if s == ifaceP2PPeer {
				return true
			}
		}
	}
	return false
}

// deviceOfPeer returns the P2P device a peer path lives under: iwd puts peers at
// /net/connman/iwd/<wiphy>/p2p_peers/<address>.
func deviceOfPeer(path dbus.ObjectPath) string {
	s := string(path)
	if i := strings.Index(s, "/p2p_peers/"); i > 0 {
		return s[:i]
	}
	return ""
}

func isDBusError(err error, name string) bool {
	if err == nil {
		return false
	}
	e, ok := err.(dbus.Error)
	if !ok {
		if pe, ok := err.(*dbus.Error); ok {
			return pe.Name == name
		}
		return false
	}
	return e.Name == name
}
