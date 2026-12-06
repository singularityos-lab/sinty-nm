package iwd

import (
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/singularityos-lab/sinty-nm/internal/core"
)

const peerPath = dbus.ObjectPath("/net/connman/iwd/0/p2p_peers/02_00_00_00_01_00")

func TestPeerSignalsBecomeEvents(t *testing.T) {
	p := &P2P{}
	added := &dbus.Signal{
		Name: ifaceObjectManager + ".InterfacesAdded",
		Body: []interface{}{peerPath, map[string]map[string]dbus.Variant{ifaceP2PPeer: {}}},
	}
	if ev, ok := p.eventOf(added); !ok || ev != (core.P2PEvent{Device: "/net/connman/iwd/0"}) {
		t.Fatalf("added: %+v %v", ev, ok)
	}
	station := &dbus.Signal{
		Name: ifaceObjectManager + ".InterfacesAdded",
		Body: []interface{}{dbus.ObjectPath("/net/connman/iwd/0/4"), map[string]map[string]dbus.Variant{ifaceStation: {}}},
	}
	if _, ok := p.eventOf(station); ok {
		t.Fatal("a station became a P2P event")
	}
	removed := &dbus.Signal{
		Name: ifaceObjectManager + ".InterfacesRemoved",
		Body: []interface{}{peerPath, []string{ifaceP2PDisplay, ifaceP2PPeer}},
	}
	if ev, ok := p.eventOf(removed); !ok || ev.Device != "/net/connman/iwd/0" {
		t.Fatalf("removed: %+v %v", ev, ok)
	}
	gone := &dbus.Signal{
		Path: peerPath,
		Name: ifaceProps + ".PropertiesChanged",
		Body: []interface{}{ifaceP2PPeer, map[string]dbus.Variant{"Connected": dbus.MakeVariant(false)}, []string{}},
	}
	ev, ok := p.eventOf(gone)
	if !ok || ev.Peer != string(peerPath) || ev.Connected || ev.Device != "/net/connman/iwd/0" {
		t.Fatalf("disconnected: %+v %v", ev, ok)
	}
	renamed := &dbus.Signal{
		Path: peerPath,
		Name: ifaceProps + ".PropertiesChanged",
		Body: []interface{}{ifaceP2PPeer, map[string]dbus.Variant{"Name": dbus.MakeVariant("TV")}, []string{}},
	}
	if _, ok := p.eventOf(renamed); ok {
		t.Fatal("a rename became a connection event")
	}
}

func TestPeerPropertiesIncludeTheDisplay(t *testing.T) {
	ifaces := map[string]map[string]dbus.Variant{
		ifaceP2PPeer: {
			"Name":               dbus.MakeVariant("Living Room TV"),
			"Address":            dbus.MakeVariant("02:00:00:00:01:0a"),
			"Connected":          dbus.MakeVariant(true),
			"ConnectedInterface": dbus.MakeVariant("wlan0-p2p-cl0"),
		},
		ifaceP2PDisplay: {
			"Source":   dbus.MakeVariant(false),
			"Sink":     dbus.MakeVariant(true),
			"Port":     dbus.MakeVariant(uint16(0)),
			"HasAudio": dbus.MakeVariant(true),
		},
	}
	peer := peerFrom(peerPath, ifaces)
	if peer.Address != "02:00:00:00:01:0A" || !peer.Connected || peer.Iface != "wlan0-p2p-cl0" {
		t.Fatalf("peer %+v", peer)
	}
	if peer.Display == nil || !peer.Display.Sink || peer.Display.Source || !peer.Display.Audio {
		t.Fatalf("display %+v", peer.Display)
	}
	delete(ifaces, ifaceP2PDisplay)
	if peerFrom(peerPath, ifaces).Display != nil {
		t.Fatal("a peer without a display service got one")
	}
}
