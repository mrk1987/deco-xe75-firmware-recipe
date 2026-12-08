# Recipe-extraction audit (INTERNAL — delete or move to the workshop repo before the public flip)

Date: 2026-12-08. Purpose: what a stranger needs vs. what exists, so
the guide and the repo get finished in a known order.

## Exists (workshop repo → here)

| Recipe need | Workshop source | State |
|---|---|---|
| REPRODUCE guide | custom-firmware.md, TODO.md, CHANGELOG.md, evidence/README.md | **draft written** (this commit); polish after the clean-room rehearsal |
| Container format doc | custom-firmware.md §Container format + deco_fw_repack.py docstring | port + sanitize |
| Verification architecture | custom-firmware.md §nvrammanager verification (distilled; the full disassembly dump stays private) | port + sanitize |
| Key bridge + signing | custom-firmware.md §custom-key bridge; CLI verified in tools (below) | port + sanitize |
| Builder pipeline + five bugs | custom-firmware.md §Real-mod build v2 + §Rebuild pipeline + CHANGELOG | port + sanitize |
| Root channel RE | root-and-modding.md, root-all-decos.md, console.md | port + sanitize + CPlusPlus17 credit |
| Device capabilities | device-capability-crawl.md | port + sanitize (generic node refs) |
| Rollback drill | custom-firmware.md §Rollback drill | port + sanitize → docs/rollback-drill.md |
| Tools | tools/deco_fw_build.py, deco_fw_repack.py, deco_bundle_tools.py | copy + sanitize defaults (gap 2) |
| Mods-tree example | work/mods-v1 (gitignored!) | promote as examples/mods-minimal with PLACEHOLDER authorized_keys (the workshop copy holds real keys); note the nm trap: work/usr/bin/nvrammanager is a STOCK copy — the patched binary is work/push/nmp (= mods-v1/usr/bin/nvrammanager) |
| Acquisition + hashes | evidence/README.md | port the facts (URL, size, hashes); **screenshots NEVER leave the workshop** (they carry serial/MAC/SSID/IPs — the reason the workshop repo stays private forever) |

## Gaps (ordered)

1. **Clean-room rehearsal** — fresh Debian env, docs only: setup →
   keygen → patch-nm → build → inspect → (flash on a spare, with
   Andreas' approval). The acceptance test for the whole recipe. Also
   verifies the exact CLI invocations the guide quotes: genkey
   (bitlen, pem_path), patch-nm argument order incl. the empty-1024
   case, `sign`, and that `-c` consumes the image.
2. **Builder local mode** — `--ct` currently ssh's to a Debian box for
   unsquashfs/mksquashfs; strangers won't have one. Add `--ct local`
   (run directly) in the workshop tool, make `--key` required (the
   default points at a workshop path), and the same for repack's
   genkey default pem path. Backward-compatible; then sync the copy
   here. REPRODUCE.md §4/§8 already assume it.
3. **setup-build-env.sh** — Debian packages + versions (python3, pip
   cryptography, squashfs-tools **4.6.1** with the flag quirks, p7zip,
   openssh-client) + a self-check (tool versions, block-size default).
4. **docs/ ports** — the six docs above, sanitized per the topology
   rules: no personal names, no node names, no home IPs, no CT
   128/Proxmox internals, no serials/MACs. Neutral examples only.
5. **examples/mods-minimal** — promote + placeholder keys + a README
   explaining each file (motd/rc.local/crontabs/authorized_keys/nm).
6. ~~**License confirmation**~~ — **DONE: MIT confirmed by Andreas
   2026-12-08** (copied from the decodash repo). Also added
   2026-12-08: `AGENTS.md` + `CLAUDE.md` pointer — the repo's
   agent-facing guidance (hard limits, device rules, build rules,
   verification culture) for users who let an AI agent do the work.
7. **Public-flip sweep** — grep the whole repo for personal data
   (names, home IP ranges, the LAN domain, serials, MACs, CT/Proxmox
   paths, workshop repo names) and delete or move this audit file.

## Facts verified for the guide (2026-12-08, real hardware + source)

- Repack CLI modes: `inspect` / `roundtrip` / `decrypt <bin> <out>` /
  `genkey [bitlen] [pem_path]` / `patch-nm [b64_2048|pem] [b64_1024]
  [out] [nm_path]` / `sign <src> <pem> [out]`. `cryptography` is a
  lazy import (build/sign/keygen/AES need it; parse/inspect don't).
- Builder CLI: `build <base.bin> <mods-dir> <out.bin> [--ct host]
  [--key pem]`; rootfs volume guard 31,236,096 B; mksquashfs
  `-comp xz -b 131072`.
- Dry-check success lines (v200 + patched nm, drill-verified on
  hardware): `rsa2048 verify ok!` + `check firmware file success!`.
- Detached flash pattern `( nmp -u img > /data/log 2>&1 & )`; logs show
  `Image flash complete`, `Boot image state set.`, `wr_metadata:
  committed … valid …`; recovery ~2.5 min in the drill (one historical
  first-boot hang → power-cycle fallback documented).
- Stock EU V1 1.5.1 (23251): 35,687,616 B, sha256
  `113d595bc14ef2a3651c0b0e3cea3020cc90251700df62dee68cd44fc8b849c2`.
- Patched stock nm: 106,140 B, sha256 `9a80107d…` (workshop evidence);
  v3.x's patched nm: sha256 `d7506e10…` / md5 `947ce7aa…`.
- The SafeLoader 16-byte MD5 salt is public knowledge (OpenWrt
  firmware-utils' tplink-safeloader, BSD-2-Clause, © Matthias Schiffer)
  — the same constant the tools use; credited in CREDITS.md.
- Trust matrix (drill-proven): patched nm rejects TP-Link-signed
  images; stock nm rejects custom-signed images; cross-flashes run the
  matching binary from /tmp.