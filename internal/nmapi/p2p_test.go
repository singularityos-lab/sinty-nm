package nmapi

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/singularityos-lab/sinty-nm/internal/core"
)

type groupLink struct{ fakeLink }

func (groupLink) LinkByName(name string) (core.LinkInfo, error) {
	if name != "wlan0-p2p-cl0" {
		return core.LinkInfo{}, errors.New("no link")
	}
	return core.LinkInfo{Index: 9, Name: name, Kind: core.KindWifi, P2PGroup: true}, nil
}

func (groupLink) IPv4(index int) (*core.Lease, error) {
	if index != 9 {
		return &core.Lease{}, nil
	}
	return &core.Lease{IP: net.IPv4(192, 168, 49, 23), PrefixLen: 24}, nil
}

type fakeP2P struct {
	mu        sync.Mutex
	finding   bool
	found     bool
	advertise *core.Display
	connected *core.Display
	peer      string
}

const fakeTV = "/net/connman/iwd/0/p2p_peers/02_00_00_00_01_00"

func (*fakeP2P) P2PDevices() ([]core.P2PDevice, error) {
	return []core.P2PDevice{{Name: "p2p-dev-wlan0", MAC: "02:00:00:00:00:01", Handle: "/net/connman/iwd/0"}}, nil
}

func (p *fakeP2P) StartFind(_ string, own *core.Display) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.finding, p.found, p.advertise = true, true, own
	return nil
}

func (p *fakeP2P) StopFind(string) error {
	p.mu.Lock()
	p.finding = false
	p.mu.Unlock()
	return nil
}

func (p *fakeP2P) Peers(string) ([]core.P2PPeer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.found {
		return nil, nil
	}
	return []core.P2PPeer{{
		Handle:   fakeTV,
		Name:     "Living Room TV",
		Address:  "02:00:00:00:01:00",
		Strength: 80,
		Display:  &core.Display{Sink: true, Audio: true},
	}}, nil
}

func (p *fakeP2P) Connect(_ context.Context, _, peer string, own *core.Display) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.peer, p.connected = peer, own
	return "wlan0-p2p-cl0", nil
}

func (p *fakeP2P) Disconnect(_, peer string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peer == peer {
		p.peer = ""
	}
	return nil
}

func (*fakeP2P) Subscribe(context.Context, func(core.P2PEvent)) error { return nil }

func setupP2P(t *testing.T) (*Manager, *Device, *fakeP2P) {
	conn := privateBus(t)
	w := &fakeWifi{}
	p := &fakeP2P{}
	m, err := New(conn, Backends{Link: groupLink{}, Wifi: w, DHCP: &fakeDHCP{wifi: w}, DNS: fakeDNS{}, RFKill: fakeRF{}, Conn: fakeConn{}, P2P: p})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Export(); err != nil {
		t.Fatal(err)
	}
	m.startP2P(context.Background())
	dev := m.devByIface["p2p-dev-wlan0"]
	if dev == nil {
		t.Fatal("no P2P device")
	}
	return m, dev, p
}

func TestP2PDeviceFindsDisplaysAndFormsAGroup(t *testing.T) {
	m, dev, p := setupP2P(t)
	if dev.nmType != devTypeWifiP2P || !dev.managed {
		t.Fatalf("device type %d managed %v", dev.nmType, dev.managed)
	}
	if derr := dev.StartFind(map[string]dbus.Variant{"timeout": dbus.MakeVariant(int32(5))}); derr != nil {
		t.Fatal(derr)
	}
	if p.advertise == nil || !p.advertise.Source || p.advertise.Port != 7236 {
		t.Fatalf("discovery advertised %+v", p.advertise)
	}
	dev.refreshPeers()
	pp := dev.peerByAddress("02:00:00:00:01:00")
	if pp == nil {
		t.Fatal("peer not published")
	}
	if ies := wfdIEs(pp.peer().Display); !bytes.Equal(ies, []byte{0, 0, 6, 0, 0x11, 0, 0, 0, 10}) {
		t.Fatalf("peer WfdIEs % x", ies)
	}

	source := []byte{0, 0, 6, 0, 0x10, 0x1c, 0x44, 0, 200}
	settings := map[string]map[string]dbus.Variant{
		"connection": {"id": dbus.MakeVariant("Living Room TV")},
		"wifi-p2p":   {"peer": dbus.MakeVariant("02:00:00:00:01:00"), "wfd-ies": dbus.MakeVariant(source)},
	}
	scPath, acPath, derr := m.AddAndActivateConnection(settings, dev.path, nullPath)
	if derr != nil {
		t.Fatal(derr)
	}
	sc := m.settings.byPath(scPath)
	if sc == nil || sc.file != "" || sc.connType() != "wifi-p2p" {
		t.Fatalf("profile %+v", sc)
	}
	m.mu.Lock()
	ac := m.activeConns[acPath]
	m.mu.Unlock()
	waitFor(t, "group formed", func() bool { return locked(&m.mu, &ac.state) == acStateActivated })
	p.mu.Lock()
	peer, own := p.peer, p.connected
	p.mu.Unlock()
	if peer != fakeTV || own == nil || !own.Source || own.Sink || own.Port != 7236 {
		t.Fatalf("connected %s advertising %+v", peer, own)
	}
	if v, err := dev.props.Get(ifaceDevice, "IpInterface"); err != nil || v.Value() != "wlan0-p2p-cl0" {
		t.Fatalf("IpInterface %v %v", v, err)
	}
	if locked(&dev.mu, &dev.ip4) == nullPath || locked(&m.mu, &ac.specific) != pp.path {
		t.Fatal("group address or peer not published")
	}
	if locked(&m.mu, &m.primary) == acPath {
		t.Fatal("a Wi-Fi Direct group became the primary connection")
	}

	m.onP2PEvent(core.P2PEvent{Device: "/net/connman/iwd/0", Peer: fakeTV})
	if !locked(&m.mu, &ac.gone) {
		t.Fatal("connection outlived its group")
	}
	if m.settings.byPath(scPath) != nil {
		t.Fatal("volatile profile kept")
	}
	if v, _ := dev.props.Get(ifaceDevice, "IpInterface"); v.Value() != "p2p-dev-wlan0" {
		t.Fatalf("IpInterface after the group ended: %v", v)
	}
}

func TestWfdIEsReadTheDisplayRole(t *testing.T) {
	cases := []struct {
		ies  []byte
		want *core.Display
	}{
		{[]byte{0, 0, 6, 0, 0x10, 0x1c, 0x44, 0, 200}, &core.Display{Source: true, Port: 7236}},
		{[]byte{0, 0, 6, 0, 0x11, 0, 0, 0, 10}, &core.Display{Sink: true, Audio: true}},
		{[]byte{0, 0, 6, 0x04, 0x11, 0, 0, 0, 10}, &core.Display{Sink: true}},
		{[]byte{1, 0, 2, 9, 9, 0, 0, 6, 0, 0x13, 0x1c, 0x44, 0, 10}, &core.Display{Source: true, Sink: true, Port: 7236, Audio: true}},
		{[]byte{0, 0, 9, 0}, nil},
		{nil, nil},
	}
	for _, c := range cases {
		got := displayOf(c.ies)
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("displayOf(% x) = %+v, want %+v", c.ies, got, c.want)
		}
	}
	for _, d := range []core.Display{{Source: true, Port: 7236}, {Sink: true, Audio: true}, {Sink: true}} {
		if got := displayOf(wfdIEs(&d)); got == nil || *got != d {
			t.Errorf("round trip of %+v gave %+v", d, got)
		}
	}
}

func TestStartFindRefusesABadTimeout(t *testing.T) {
	_, dev, _ := setupP2P(t)
	if derr := dev.StartFind(map[string]dbus.Variant{"timeout": dbus.MakeVariant(int32(0))}); derr == nil {
		t.Fatal("a zero timeout was accepted")
	}
	if derr := dev.StartFind(map[string]dbus.Variant{"timeout": dbus.MakeVariant("30")}); derr == nil {
		t.Fatal("a text timeout was accepted")
	}
}
