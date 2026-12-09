# nvrammanager verification architecture

How the device decides whether a firmware image is acceptable — the
knowledge that makes custom signing possible. The full disassembly dump
is not published; what follows is the distilled result, verified
against 1.5.1 Build 26090212 Rel. 23251 on real hardware (offsets are from that
build; 1.4.3 Build 38336 shares the container layout).

## Entry points

- `usr/bin/upgrade <file>` (Lua) locks and calls `nvrammanager -u
  <file>`; `nvrammanager -c <file>` is the dry-run checker.
- CheckUpgradeFile (`-c`) and upgradeFirmware (`-u`) share a 12-byte
  handler table `{flag, fn_a, fn_b}`; `fw-type:Cloud` dispatches to
  `handle_fw_cloud`.

## handle_fw_cloud

- **v200** (RSA-2048 + AES-128-CBC): zero the signature bytes,
  RSA-PSS-verify `image[0x14:size]` (sig zeroed) with the fleet
  RSA-2048 blob (a base64 PUBLICKEYBLOB in `.data`), recover the PSS
  salt → KEY/IV → decrypt the payload.
- **v100** (RSA-1024): zero sig, `MD5(image[0x14:size])`, RSA-PSS-verify
  over the 16-byte digest with the fleet RSA-1024 blob.

## PSS implementation details

- Base64 blob parse (**modulus stored little-endian**), modexp,
  `em[-1] == 0xBC`, `H = em[k-33:k-1]`, MGF1/SHA-256 compare, salt
  recovery.
- **Salt length is positional, not fixed**: TP-Link uses 128, but any
  length verifies — the salt is everything after the first `0x01` in
  the decoded message.
- DB separator scan: every byte before the `0x01` must be `0x00`.
  Failure modes print `RSA PSS Verify Error 2!` / `Error 3!`.

## Continue path

md5 verify (v100) → TOC parse (`nm_buildUpgradeStruct`) → partition
writes (dual bank). The TOC walk also runs the support-list match and
the `soft_ver:` comparison (the image must be >= the device's version).

## Output quirks that cost debugging time

- Debug step markers print as `cloud handle_fw_cloud : N` on stdout.
- **`[NM_Error]` markers go to `/dev/console`, not stdout** — captured
  `-u` stdout only ever shows the `cloud ... : N` printf family, which
  is why failures can look "silent". To capture the error markers,
  redirect `/dev/console` to something readable (a FIFO works; a plain
  file truncates on every write, so only the last marker survives).
- **`-c` consumes the image file** — it is gone after a successful
  check. Re-push between checks.

See `the-key-bridge.md` for how this architecture is turned into a
custom-signing path, and `builder-pipeline.md` for the build-side
consequences.