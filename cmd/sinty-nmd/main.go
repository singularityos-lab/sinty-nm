package main

import (
	"github.com/mirkobrombin/atomloops/sealedlog"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/singularityos-lab/sinty-nm/internal/backend/dhcp"
	"github.com/singularityos-lab/sinty-nm/internal/backend/iwd"
	"github.com/singularityos-lab/sinty-nm/internal/backend/mm"
	"github.com/singularityos-lab/sinty-nm/internal/backend/rtnl"
	"github.com/singularityos-lab/sinty-nm/internal/backend/sys"
	"github.com/singularityos-lab/sinty-nm/internal/backend/wg"
	"github.com/singularityos-lab/sinty-nm/internal/backend/wpa"
	"github.com/singularityos-lab/sinty-nm/internal/core"
	"github.com/singularityos-lab/sinty-nm/internal/nmapi"
)

const radiosFile = "/var/lib/sinty-nm/radios.json"

// connectBus waits for the system bus to accept connections, retrying through the boot
// window where dbus.service has been spawned but its socket is not serving yet. The godbus
// default address is /var/run/dbus/system_bus_socket, which only resolves where /var/run
// is a symlink to /run; on a system with a real /var partition that path does not exist,
// so we pin the canonical /run path unless the environment overrides it.
func connectBus() (*dbus.Conn, error) {
	if os.Getenv("DBUS_SYSTEM_BUS_ADDRESS") == "" {
		os.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/run/dbus/system_bus_socket")
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		conn, err := dbus.ConnectSystemBus()
		if err == nil {
			return conn, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("sinty-nmd: ")
	sealed, _ := sealedlog.Open("sinty-nm")
	sealed.Log("start")
	fatal := func(stage uint64, format string, args ...any) {
		sealed.Log("fail", stage)
		log.Fatalf(format, args...)
	}

	conn, err := connectBus()
	if err != nil {
		fatal(1, "system bus: %v", err)
	}
	defer conn.Close()

	// Claim the NetworkManager name. On Sinty, NM is absent, so this succeeds and the
	// whole userland (desktop, nmcli) transparently talks to us. On a host where NM is
	// already running, we refuse rather than fight for the name.
	reply, err := conn.RequestName(nmapi.BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		fatal(2, "request name %s: %v", nmapi.BusName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		fatal(3, "%s already owned (real NetworkManager running?) - not starting", nmapi.BusName)
	}

	link, err := rtnl.New()
	if err != nil {
		fatal(4, "rtnl backend: %v", err)
	}
	var wifi core.WifiBackend
	var p2p core.P2PBackend
	if os.Getenv("SINTY_NM_WIFI") == "wpa" {
		wifi = wpa.New()
	} else if wifi, err = iwd.New(conn); err != nil {
		fatal(5, "iwd backend: %v", err)
	} else {
		p2p = iwd.NewP2P(conn)
	}
	wgb, err := wg.New()
	if err != nil {
		fatal(6, "wireguard backend: %v", err)
	}

	var rfk core.RFKill
	if r, err := sys.NewRFKill(); err == nil {
		rfk = r
	} else {
		// No /dev/rfkill (kernel without CONFIG_RFKILL, or a VM with no radio): the
		// radio is simply never blocked. Everything else keeps working.
		log.Printf("rfkill unavailable (%v); running without radio kill switch", err)
		rfk = sys.NewNullRFKill()
	}

	dns := sys.NewDNS()
	if w, ok := dns.(interface{ WatchExternal() }); ok {
		w.WatchExternal()
	}

	backends := nmapi.Backends{
		Link:   link,
		Wifi:   wifi,
		DHCP:   dhcp.New(),
		WG:     wgb,
		DNS:    dns,
		RFKill: rfk,
		Conn:   sys.NewConnChecker(""),
		Wwan:   mm.New(conn),
		P2P:    p2p,

		RadiosFile: radiosFile,
	}

	mgr, err := nmapi.New(conn, backends)
	if err != nil {
		fatal(7, "nmapi: %v", err)
	}
	if err := mgr.Export(); err != nil {
		fatal(8, "export: %v", err)
	}
	log.Printf("owning %s; serving NetworkManager API", nmapi.BusName)
	sealed.Log("ready")

	ctx, stop := signal.NotifyContext(conn.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go followRadio(ctx, conn)

	if err := mgr.Run(ctx); err != nil && ctx.Err() == nil {
		fatal(9, "run: %v", err)
	}
	_ = os.Stdin
}
