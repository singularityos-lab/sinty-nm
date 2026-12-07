package wpa

import "testing"

func TestSignalPollGivesTheLink(t *testing.T) {
	link := parseSignalPoll("RSSI=-60\nLINKSPEED=866\nNOISE=9999\nFREQUENCY=5180\nWIDTH=80 MHz\n")
	if link.Frequency != 5180 || link.BitrateKbps != 866000 {
		t.Fatalf("got %+v", link)
	}
	if empty := parseSignalPoll("FAIL\n"); empty.Frequency != 0 || empty.BitrateKbps != 0 {
		t.Fatalf("got %+v", empty)
	}
}
