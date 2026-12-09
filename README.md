# Deco XE75 — custom firmware recipe

**Method, docs and tools — not firmware binaries.** A reproducible
recipe for Deco XE75 (EU V1, stock 1.5.1) owners: how the device's
firmware verification works, how to build your own signed custom image
with **your own RSA key**, how to flash it, and how to roll back.

> **Version 1.0 (2026-12-08).** Rehearsed end to end before release:
> clean-room build rehearsals on fresh machines, and a flash
> rehearsal on spare hardware — build, flash, rollback, both
> directions.

> **Disclaimer: hobbyist research, published as-is. Flashing firmware
> can destroy your device; the authors take NO responsibility for
> anything that happens when you use this repository. Read
> [SECURITY.md](SECURITY.md) and the disclaimer + §1 of REPRODUCE.md
> first. Not affiliated with TP-Link.**

## Start here

1. **[REPRODUCE.md](REPRODUCE.md)** — the from-scratch walkthrough:
   risk first, bill of materials, keygen, patched verifier, build,
   flash loop, verification, rollback, troubleshooting.
2. **`docs/`** — the deep material: container format, verification
   architecture, the key bridge, the builder pipeline and its five
   bugs, the root channel, the rollback drill record, evidence hashes.
3. **`tools/`** — the builder and container tools: plain Python 3 plus
   `cryptography` and squashfs-tools 4.6.1 (REPRODUCE.md §4).

## What you end up with

- Your own XE75 firmware image, signed with your own key, carrying
  whatever factory-tree mods you choose.
- A working rollback path: the dual-bank layout, the stock image you
  keep, and the drill procedure.
- Optional factory-tree features you can drop into the mods tree — e.g. a
  **persistent WireGuard server** ([docs/wireguard-persistence.md](docs/wireguard-persistence.md),
  ready-to-use script in `examples/mods-wireguard-persistence/`).

## Related

- **DecoDash** — an optional mesh console that pairs with this work: it
  watches the mesh and, over the device root channel, manages the things
  this recipe makes possible (a persistent WireGuard/OpenVPN server, QoS,
  radio controls, firewall, port forwards, schedules). Use it or not — the
  firmware mods stand on their own. <https://github.com/mrk1987/decodash>
- Credits: [CREDITS.md](CREDITS.md) · License: [LICENSE](LICENSE) (MIT)
  · Security: [SECURITY.md](SECURITY.md)

## Hard limits

- Deco XE75 **EU V1** on stock **1.5.1 Build 26090212 Rel. 23251** only. Every
  other variant, hardware revision or firmware version is untested and
  out of scope.
- Your device, your network, your risk. Keep the stock image —
  it is your rollback.