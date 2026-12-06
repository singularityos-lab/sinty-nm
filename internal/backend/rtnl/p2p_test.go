package rtnl

import "testing"

func TestP2PGroupNames(t *testing.T) {
	for name, want := range map[string]bool{
		"wlan0-p2p-cl0": true,
		"wlan1-p2p-go3": true,
		"p2p-wlan0-0":   true,
		"p2p-dev-wlan0": false,
		"wlan0":         false,
		"wlp2s0":        false,
	} {
		if got := isP2PGroup(name); got != want {
			t.Errorf("isP2PGroup(%q) = %v", name, got)
		}
	}
}
