package iwd

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestDiagnosticsGiveTheLink(t *testing.T) {
	link := linkOf(map[string]dbus.Variant{
		"Frequency": dbus.MakeVariant(uint32(5180)),
		"TxBitrate": dbus.MakeVariant(uint32(5764)),
		"RSSI":      dbus.MakeVariant(int16(-71)),
	})
	if link.Frequency != 5180 || link.BitrateKbps != 576400 {
		t.Fatalf("got %+v", link)
	}
	if empty := linkOf(map[string]dbus.Variant{}); empty.Frequency != 0 || empty.BitrateKbps != 0 {
		t.Fatalf("got %+v", empty)
	}
}
