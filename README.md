# sinty-nm

A network manager for Sinty OS that speaks the NetworkManager D-Bus API. It owns
`org.freedesktop.NetworkManager` on the system bus and serves the same object tree, so
`nmcli`, applets, portals, and any libnm-based tool keep working against it unchanged.
Wi-Fi runs through iwd, L2/L3 through rtnetlink, IPv4 through a built-in DHCP client, and
VPN through WireGuard.

Wi-Fi Direct is a `WifiP2P` device per radio, with `WifiP2PPeer` objects and `wifi-p2p`
connections, on top of iwd's P2P support. While `StartFind` runs, the machine advertises
itself to iwd as a Wi-Fi Display source on TCP port 7236, so displays in range report their
display service in `WfdIEs`. The `wfd-ies` of a `wifi-p2p` connection set the display
service advertised while the group forms. iwd configures the group interface's address;
`wifi-p2p` profiles are never written to disk and are dropped when their group ends.

It drives iwd directly instead of shipping NetworkManager with its experimental iwd
backend, while staying wire-compatible with the NM ecosystem.

Packaging notes are in `packaging/`.

## Build

Links, WireGuard and Wi-Fi power saving go through the Sinty system core from
[libsingularity](https://github.com/singularityos-lab/libsingularity), so the build needs
cgo and the `sinty-system-1` pkg-config file:

    CGO_ENABLED=1 go build -trimpath -ldflags "-s -w" -o sinty-nmd ./cmd/sinty-nmd

## Use of Generative AI

Maintainers may use generative AI tools as assistants while working on sinty-nm. Non-trivial assisted commits disclose the tool, model, and scope of the work.

AI tools may assist with code comments, documentation, repetitive code, and issue triage. Maintainers make project decisions and review every assisted change before it is merged.

Use these trailers for non-trivial assisted commits:

```plain
Assisted-by: <tool>:<model-version>
AI-Scope: <what the tool generated and the prompt or a short prompt summary>
```

Single-line completions, renames, and formatting changes do not need trailers.

Coding agents must also follow [AGENTS.md](AGENTS.md) before changing files,
creating commits, or opening pull requests.
