# AGENTS.md — guidance for AI agents working in this repo

Read this before doing anything else. This repository is a **recipe**:
documentation and tools for Deco XE75 (EU V1, stock 1.5.1) owners to
build their own signed custom firmware. An agent's job is to help the
user reproduce that work — carefully, verifiably, and only on
hardware the user owns.

## Status

Draft (2026-12-08). `REPRODUCE.md` is the authoritative walkthrough;
`AUDIT.md` lists the known gaps (internal file — it gets removed or
moved before the public release). Until the clean-room rehearsal
completes, treat command details marked *(pending)* in the guide as
unverified.

## Hard limits

- Target: Deco XE75 **EU V1**, stock **1.5.1 (Build 23251)** only.
  Verify the base image's SHA-256 against REPRODUCE.md §5 before
  anything else. Any other variant, hardware revision or firmware
  version: **stop** and tell the user — nothing here is verified for it.
- **Never commit**: private keys (`*.pem`), firmware images (`*.bin`),
  vendor archives, or device credentials. `.gitignore` enforces this;
  do not work around it, and do not paste secrets into the repo or
  into public issues.
- **Never invent** hashes, expected outputs, commands, offsets or
  flag semantics. Everything published here was run on real hardware;
  if a step is not documented, verify it (build machine, device
  read-only probe) or ask the user. Guessing at a flash-loop detail
  costs a bank or a device.
- Device operations happen **only on hardware the user owns**, and
  only with the user's explicit go-ahead at each destructive step.

## Rules for anything touching a device

1. **Read-only first.** Identify the device, its firmware and the bank
   state (`grep -o "root=[^ ]*" /proc/cmdline`) before proposing any
   write.
2. **A flash writes the *inactive* bank.** Know which bank is active
   (`root=` in `/proc/cmdline`). The safe iteration pattern
   (REPRODUCE.md §11): flash custom **only from a stock boot**; to get
   back to stock, flash stock (idempotent when the stock bank already
   holds stock — proven in the drill). Cardinal rule: never flash
   custom while custom is the running bank — that writes the stock
   bank. Ask the user before flashing.
3. **Dry run before every flash** (`nmp -c image`): expect exactly
   `rsa2048 verify ok!` + `check firmware file success!`. Note that
   **`-c` consumes the image file** — re-push before `-u`.
4. **Flash detached**: `( nmp -u image > /data/log 2>&1 & )`. The
   command channel can die mid-flash — that is expected; the device
   continues on its own and `/data` survives the reboot. Observed
   recovery ~2.5 minutes; once in recorded history a first boot
   needed a physical power cycle. Confirm the user has physical
   access to the device *before* flashing.
5. **The trust matrix is not optional**: the patched `nvrammanager`
   accepts only your custom-signed images; the stock one accepts only
   TP-Link-signed images. Cross-flashing means running the *other*
   binary from `/tmp`. Mixing them up wastes a flash cycle or, worse,
   leaves the wrong bank layout.
6. **Credentials are secrets.** TP-Link ID passwords and root keys
   come from the user's environment or ignored local files only —
   never hardcoded, never printed, never committed.
7. **`tmpsvr` code 12 refusals are ENOMEM** under mesh-hub memory
   pressure — transient. Back off and retry later; do not hammer.
8. The device's `/etc` is a **ramfs rebuilt at every boot** from the
   factory tree + data volume: live config changes die at reboot.
   Persistence goes into the image (mods tree) or `/data`.

## Build side

- Dependencies: python3 (3.10+), `cryptography` (signing/keygen/AES),
  squashfs-tools **4.6.1** (newer/older versions differ in flags and
  defaults — REPRODUCE.md §4 has the quirks that cost real build
  cycles), p7zip/unzip. An ssh+scp client is only needed for the
  optional `--ct <remote-host>` mode; `setup-build-env.sh` installs
  everything on Debian/Ubuntu/WSL. The build runs on the user's own
  computer — or a Raspberry Pi with Debian — no server or second
  machine.
- `python3 tools/deco_fw_repack.py genkey 2048 <key>.pem` — writes the
  PEM and prints the base64 blob that replaces TP-Link's inside the
  patched `nvrammanager`.
- `patch-nm` / `sign` / `inspect` / `roundtrip` / `decrypt` — argument
  orders verified in the clean-room rehearsal (2026-12-08): `patch-nm
  <b64-or-pem> "" <out> <stock-nm>` (empty string skips the 1024
  blob), and `inspect` / `roundtrip` / `decrypt` take the signing PEM
  as an optional last argument.
- `python3 tools/deco_fw_build.py build <stock>.bin <mods-dir>
  <out>.bin --ct <debian-box> --key <key>.pem` — the pipeline and its
  hard-won rules (rootfs volume max 31,236,096 B; `mksquashfs
  -comp xz -b 131072`; TOC `const` = full size + 2; FIT#1 rootfs hash
  = SHA-256 of the flash segment; manual PSS signing with `em < n`
  rejection sampling) are documented in the guide. **Do not hand-roll
  container steps** — every rule exists because violating it failed on
  real hardware.
- After a build, `inspect` + `roundtrip` — both with your signing PEM
  as the last argument — must pass before the image is offered as
  flashable.

## Verification culture

The guide's expected outputs — hashes, success lines, log markers,
timings — are evidence from real runs (REPRODUCE.md Appendix B). When
an actual run deviates from documented output, **stop and investigate**
rather than proceed. When you complete a step successfully that the
guide has not yet recorded, offer to document it (that is how this
repo improves).

## Repo map

- `REPRODUCE.md` — the walkthrough; authoritative order of operations.
- `AUDIT.md` — internal gap list and verified facts (remove before
  public flip).
- `docs/` — deep material: container format, verification
  architecture, key bridge, builder pipeline + five bugs, root
  channel, rollback drill (all ported 2026-12-08).
- `tools/` — builder + container tools.
- `examples/` — mods-tree templates (pending).
- `CREDITS.md`, `LICENSE` (MIT), `SECURITY.md` — keep attributions
  intact in any derivative work.

## Tone with the user

Plain language, no safety theater: this process **can destroy a
device**, and say so at the moments it matters (before the first
flash, before any bank-consuming step). The user decides every risky
step; your job is to make the consequences of each decision explicit
before they make it.