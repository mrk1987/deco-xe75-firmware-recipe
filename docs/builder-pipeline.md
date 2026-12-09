# Builder pipeline — and the five bugs it encodes

The builder (`tools/deco_fw_build.py`) rebuilds the container from a
stock base image + a mods overlay. Every rule below exists because
violating it failed on real hardware (2026-12-06, XE75 EU V1, 1.5.1
Build 26090212 Rel. 23251). Read this before debugging your own build.

## The rebuild pipeline (proven)

1. **Extract** the rootfs squashfs from the stock image
   (`unsquashfs`).
2. **Overlay the mods** (file replacements/additions). Patch a copy of
   nvrammanager's key blob inside the tree for the self-sustaining
   chain — see `the-key-bridge.md`, and the trap in
   `examples/mods-minimal/README.md`: the binary you extract is the
   STOCK one.
3. **Rebuild the squashfs**: `mksquashfs <tree> <out> -comp xz -b
   131072`. **squashfs-tools 4.6.1 quirks:** the default compressor is
   gzip (produces ~38 MB!); `-xz` and `-noappend` are invalid options;
   the default block size is already 131072. Verify with
   `unsquashfs -s`: 4:0, xz, 131072, fragments/dedup matching stock.
4. **FIT#1**: patch the `nand_squashfs` segment hash (verdict below).
   `-c` does NOT validate it, but `-u`'s pre-flash content verifier
   does — a stale hash kills `-u` before the flash phase.
5. **Rebuild the TOC**: `const` = full updatable-image size + 2; tail
   offsets per the TP-Link off-by-2 convention; the terminator entry
   shifted by the same delta as entry 0 (bug 4 below).
6. **Recompute** size + digest; **re-encrypt** (v200: new salt →
   KEY/IV); **manual PSS sign** (`em < n` rejection sampling); write
   the `.bin`.
7. **On device**: dry-run with the matching nvrammanager, then flash
   detached, reboot, verify (REPRODUCE.md §10).

The builder asserts its own invariants (const == segment end, TOC
monotonicity, stream 16-alignment) and refuses to write on violation —
that is the point of encoding these rules.

## The death path, fully mapped (1.5.1 nm)

Function names come from the marker literals in the binary:

- `handle_fw_cloud`: copies the signature aside, zeroes it in place;
  for v200, marker `399` → `strlen` of the fleet key blob → the PSS
  work function.
- The PSS path: gate on blob length → base64-decode the blob (skips a
  `+ ` line-wrap artifact) → PSS verify. On failure the dispatch
  prints `Verify error!` and returns 18005 with no marker at all.
- PSS verify: `RSA1` header check, modexp, `em[-1] == 0xBC` (else
  `RSA PSS Verify Error 3!`), DB separator scan (every byte before the
  `0x01` must be `0x00`, else Error 2), H compare (else Error 3).
  **The salt is everything after the first `0x01`: length-agnostic.**
- Return non-zero → the dispatch adjusts to the payload region →
  **`nm_readFwUpTbl`** (the TOC walk) → on pass, marker `637` →
  `/lib/upgrade/pre-upgrade` → flash; on fail, marker `634` → `main`
  marker `1445` "firmware upgrade fail--- !".
- The walk also runs the support-list match and the `soft_ver:`
  comparison (image must be >= the device's version).
- `[NM_Error]` markers go to `/dev/console`, not stdout (see
  `verification-architecture.md`).

## The five bugs

`-u` on a mods rebuild originally died **silently** after
`handle_fw_cloud : 399` — no flash phase, no reboot. Disassembly +
decryption of each rebuild isolated five stacked causes; all five are
builder bugs, all fixed:

| # | Cause | Symptom | Fix |
|---|---|---|---|
| 1 | TOC `const` stale (old formula was a no-op) | silent death in the TOC walk | const = updatable size + 2 |
| 2 | PSS `em >= n` (~42% of random salts) | `RSA PSS Verify Error 1!` | counter rejection-sampling |
| 3 | FIT#1 `nand_squashfs` hash stale | `-u` content verifier, pre-flash | sha256 of the flash segment, right needle |
| 4 | TOC terminator entry left stale | every rebuild dies pre-flash, **content-independent** | shift the terminator's const by the entry-0 delta |
| 5 | squashfs region double-counts the 4 KiB padding | flasher writes "N unknown bytes", image marked invalid, U-Boot falls back to the old bank | region = `bytes_used`, gap = `padded − 2 − bytes_used` |

### Bug 4: the TOC terminator

`nm_readFwUpTbl` copies the TOC into a static buffer and enforces a
**cumulative invariant** over entries `0..entry0.tail_off` (the entry
count): `C[i+1] >= C[i] + T[i]` — fail = marker `447` "Partition N is
overlapped with before." → walk returns -1 → `634` → `1445`. Stock
1.5.1 TOC:

```
 0: const=0x0220710c tail_off=0x002  index=0  'support-list'
 1: const=0x0220710c tail_off=0x30c  index=1  'soft-version'  (780 = len(sl))
 2: const=0x02207418 tail_off=0x08c  index=1  ''              (140 = sv_len)
 3..39: all-zero; 40+: 0xFF header padding
```

- `const` = **offset of the entry's content from the payload start**
  (0x1814): `payload + C0` = `tail+2` = support-list content; entry 2's
  const = the soft-version content offset = `C1 + T1` exactly (zero
  slack).
- The walk's comparisons: `C1 >= C0 + 0` (the first adds nothing), then
  `C2 >= C1 + T1`.

The original builder patched entries 0–1 but its name-based parse
**stopped at entry 2's empty name**, leaving `C2` at the stock value
while `C1` grew by the squashfs/gap delta → `C2 < C1 + T1` → 447 → 634
→ 1445. This is why rebuilds with different mods content died
identically: **bug 4 is content-independent**.

**Fix:** parse through the first ALL-ZERO entry, shift the terminator's
const by the same delta as `C0` (stock slack is zero), keep its stock
tail offset/index (the tail is verbatim), and assert the invariant
before writing.

### Bug 5: const == segment end

With bug 4 fixed, `-u` passed the TOC walk (marker `637`) and entered
the flash phase (which takes ~13 min for the 30 MB incremental NAND
write). The flasher log:

```
Flash image file_size = 35680860, up_image_offset = 6164   <- const, payload offset
...
PKGTB update image detected. Image Segments found:
    [0] PKGT_HDR --> offset:0x0, size:0x28, type:0
    [1] PKGT --> offset:0x0, size:0x3cd, type:1
    [2] bootfs_6756_a0+ --> offset:0x3d0, size:0x54ed3c, type:4
    [3] nand_squashfs --> offset:0x54f10c, size:0x1cb8000, type:3
...
Verifying SHA256 of bootfs_6756_a0+ ........OK!
Verifying SHA256 of nand_squashfs ........OK!
write_bytes_to_pkgtb_device: Error: Attempt to write 336 unknown img data
    bytes to invalid segment!
ERROR!!! Did not successfully write image to NAND
```

- **The flasher uses `const` as `file_size`** (confirms the cracked
  formula) and walks the FIT#1 PKGTB segments. Stock keeps
  `region + gap + 2 == data-size` exactly, so stock's `const` == the
  segment end (0 unknown bytes). The buggy builder placed the whole
  4 KiB-padded squashfs file as the region AND kept the stock gap —
  double-counting the padding — so `const` overshot the segment end by
  336 bytes (stock gap 330 + alignment pad 4 + tail prefix 2) and the
  flasher refused them.
- **The failed image is marked invalid** (`wr_metadata: committed 2
  valid 0,2`) and **U-Boot fell back to the old bank** — the device
  came up healthy. The A/B fallback works.
- `no aeskey` in the console log: the flash phase re-verifies the
  container signature with the RUNNING nm — a my-key image fails that
  check cosmetically when run from a stock boot; the SHA256 segment
  checks are the real gate.

**Fix:** region = superblock `bytes_used`, gap = `padded − 2 −
bytes_used` (the stock structure — the tail's `[00 00]` prefix is the
last 2 bytes of the padding), alignment zeros after the tail. Then
`const == segment end` (0 unknown bytes; asserted in the builder) and
the rebuilt image lands at exactly the stock size, 16-aligned for free.

### The 332-byte "gap" = mksquashfs 4 KiB padding

The rebuild mystery that pointed at bug 4: every rebuilt squashfs came
out at **stock + 332 bytes**, while stock's region is tight
(`bytes_used`). `unsquashfs -s` showed the rebuild is `bytes_used` +
trailing zeros — mksquashfs 4.6.1 zero-pads its output to the next
4 KiB boundary (deterministic). TP-Link did the same: stock FIT#1
`data-size` = the **padded** size; the image trims the padding to
`bytes_used`, and the trimmed zeros survive as the "zero gap" (330 B
in 1.5.1) + the 2-byte tail prefix = the 332-byte "footer" the FIT#1
hash covers. Cross-checked on 1.4.3: same scheme. Consequences:

- The device's component view uses `bytes_used` from the superblock,
  so a rebuilt squashfs region/gap split differs from stock's —
  harmless for `-u` (FIT#1 hash + data-size still line up), but it is
  why a round-tripped squashfs is never byte-identical to stock even
  for stock content (content identical; metadata + padding differ).
- The "footer" in the FIT#1 hash formula is TP-Link's own trimmed 4 KiB
  padding.

### FIT#1 verdict (formula cracked)

FIT#1 **is the PKGT package table** — a FIT dtb (magic `d00dfeed`,
description "Broadcom BCA image upgrade package tree binary"). It
describes the flash segments: `/images/bootfs_6756_a0+` (sha1) and
`/images/nand_squashfs` (data-size, sha256).

**The `nand_squashfs` hash = SHA256 of the flash SEGMENT** — sha256 of
the `data-size`-byte segment starting at the squashfs offset = the
squashfs region **plus the 332-byte footer that follows it**. It is
NOT sha256 of the squashfs region alone — that is why the original
needle found 0 hits and the hash stayed stale.

For a rebuilt rootfs the segment IS the new squashfs (`len(sq_new) ==
data-size`), so the replacement is `sha256(sq_new)`. The builder reads
the stock segment hash + data-size out of the FIT#1 dtb and patches
with the correct needle. **The upgrade path DOES validate it:** `-c`
passes with a stale FIT#1, but `-u`'s pre-flash content verifier checks
the segment hash — a stale hash kills `-u` before the flash phase.

### v200 file-layout notes

- The `fw_id` field at 0x280 is **inside the encrypted stream** for
  v200 (file bytes there are ciphertext; the real fw_id lives at
  plaintext 0x280 and matches the tail `fw_id:` text).
- Tail = `[00 00][support-list file][soft-version file][00×8]`,
  byte-exact vs the stock `fw_data` files — verified.
- The 8 trailing zero bytes after the soft-version text are builder
  padding and must be reproduced (they are inside the tail partition
  content the TOC points at).