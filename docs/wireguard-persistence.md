# Optional feature: a persistent WireGuard server

Your custom image can carry an optional **persistent WireGuard server** —
a LAN-first VPN endpoint on the Deco that survives reboots. This page is
the recipe; a ready-to-use script is in
`examples/mods-wireguard-persistence/`.

> **LAN-first, off until you configure it.** No internet exposure is
> configured or implied here (that would be a separate, security-reviewed
> phase). The server comes up at boot only if you have explicitly saved a
> configuration (the `/data/wg/enabled` marker) — never automatically.

## Why a service, not just a runtime command

A WireGuard server you bring up at runtime lives in RAM: the interface,
the keys, the peer list, the firewall rules — all gone at the next reboot.
And `/etc/config/*` is restored from the vendor defaults volume at boot,
so config changes there do not persist either. Durable state belongs in
**`/data`** (UBIFS, survives reboots). This recipe adds a small service
that keeps the server configuration in `/data` and re-applies it at boot.

## The layout

Persistent state lives in `/data/wg/`:

```
server-key      private key (mode 600; generated on first `up` if absent)
server-pub      public key
params          "<tunnel-net>|<lan-if>|<port>"  (e.g. 10.88.0.0/24|br-lan|51820)
peers.list      "<pubkey>|<allowed-ips>|<psk-file>" lines (psk-file may be empty)
psk/            durable copies of the peers' psk files
enabled         marker — the server comes up at boot ONLY when it exists
```

## The service

`deco-wg` (POSIX sh, busybox-safe) goes at `/usr/bin/deco-wg` in your mods
tree, plus one line in `/etc/rc.local`:

```sh
[ -x /usr/bin/deco-wg ] && /usr/bin/deco-wg up >/dev/null 2>&1
```

rc.local runs at boot and periodically (the vendor cron, ~every 10 min),
so `up` is idempotent: it skips when the running interface already matches
the saved config, and rebuilds on drift (including peer-list changes).
Commands:

- `up` — bring the server up from `/data/wg` (no-op without the marker)
- `down` — tear down the runtime (rules + link; `/data/wg` untouched)
- `save` — migrate the RUNNING state into `/data/wg` + create the marker
- `status` — report marker / interface / params / peers / rules

## The owner journey

1. Bring the server up at runtime (manually, or from a console such as
   DecoDash) and add your peers.
2. Make it durable: `deco-wg save` copies the running state into
   `/data/wg` and enables boot bring-up.
3. Reboot: rc.local runs `deco-wg up` → the server is back, keys and peers
   intact.
4. To change peers: edit at runtime, then `deco-wg save` again; drift is
   rebuilt on the next rc.local cycle.

## The rule set

The vendor zone INPUT drops INNER wg0 traffic — one
`iptables -I INPUT 1 -i wg0 -j ACCEPT` fixes it; FORWARD needs the wg0→LAN
accept; LAN access needs MASQUERADE for the tunnel net. `ip_forward` is
already 1 on this device. The WireGuard config is written in
setconf/syncconf format (**not** wg-quick): the server address is assigned
with `ip addr add`, and `PresharedKey` carries the key itself
(wg(8) 1.0.20210914).

## Gotchas

- **setconf vs wg-quick**: `wg setconf` rejects `Address` (a wg-quick key).
  The server side always uses the setconf format; a client config may need
  wg-quick or a manual route setup.
- **Key mismatch is silent**: a regenerated client key leaves the server
  peering the old pubkey — the client sends handshakes into the void
  (0 B received). Swap the peer in `peers.list` and rebuild.
- **The idempotency marker must cover peer CONTENTS** (an md5 of
  `peers.list`), not just the count — a pubkey swap at equal count is
  still drift.

## DecoDash (optional console)

[DecoDash](https://github.com/mrk1987/decodash) is an optional mesh console
that manages the runtime side — starting the WireGuard server, adding
peers, exporting client configs — over the device root channel. This
service is what makes that configuration durable; DecoDash is not required
(the `deco-wg` commands work standalone), but it is the convenient way to
manage peers.