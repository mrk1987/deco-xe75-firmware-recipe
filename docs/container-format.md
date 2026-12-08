# Container format (XE75, 1.4.3 and 1.5.1)

TP-Link safeloader **CLOUD** variant. Offsets verified byte-exact on
the 1.4.3 (v100) and 1.5.1 (v200) stock images. The `inspect` mode of
`tools/deco_fw_repack.py` parses all of this.

```
0x0000  u32 BE   total image size
0x0004  16 B     MD5 digest (rule below)
0x0014  "fw-type:Cloud\n"
0x0110  u32 BE   RSA version: 0x00000100 = RSA-1024 signed plaintext
                               0x00000200 = RSA-2048 + AES-128-CBC
0x0114  AA 55 | 0x0116 keyid (16 B fleet constant) | 0x0126 55 AA
0x0130  signature (128 B v100 / 256 B v200), stored little-endian
0x0280  fw_id (16 B)
0x02A0  0xFF padding up to 0x1014
0x1014  TOC (0x800 B): 44-byte entries
        [u32 const][u32 tail offset][u32 index][name 32 B NUL-padded]
        entries: support-list (tail+2), soft-version (tail+len(sl))
        const = u32 BE = updatable-image size + 2, i.e.
                fit1+fit2+boot+squashfs+gap+2 (verified byte-exact:
                stock 0x0220710c == 35,680,522 + 2). The flasher uses
                const as file_size and the pre-flash TOC walk bounds-
                checks it, so a stale const kills -u.
                NOT size>>16|nonce — the builder's old formula
                ((new_size>>16)<<16 | stock_const&0xFFFF) was a no-op
                whenever the size stayed in the same 0x220xxxx band.
0x1814  payload (plaintext v100; inside AES stream for v200):
        FIT#1  Broadcom BCA "Image Bundle" (973 B + 3 B align garbage)
               bootfs sha1, nand_squashfs sha256,
               conf_..._nand_squashfs, board string
        FIT#2  boot manifest (9,818 B): U-Boot, 4.19 kernel (LZMA),
               per-model DTBs
        bootfs region (U-Boot + kernel + DTBs), uncompressed
        rootfs squashfs (XZ, v4.0) at the first valid hsqs superblock
        zero gap
        tail metadata: [00 00][support-list file][soft-version file]
```

## Version-specific

- **v100 (1.4.3)**: everything from the signature onward is plaintext.
  `digest = MD5(safeloader_salt || image[0x14:] with the signature bytes
  zeroed)`, salt = `7a2b15ed9b98596de504ab44ac2a9f4e` (the upstream
  safeloader salt — public knowledge, see CREDITS.md). **Cracked and
  verified on-device.**
- **v200 (1.5.1)**: header + signature (0x0–0x22F) are plaintext; from
  0x230 to EOF is AES-128-CBC ciphertext. KEY/IV are the RSA-PSS salt
  (KEY = salt[0:16], IV = salt[16:32]) recovered by verifying the
  signature — "the signature was never the wall, it was the doorbell"
  (as publicly noted by tpbreak/watchfulip/robbins). The digest covers
  the **plaintext** image (same rule). The AES stream carries **no CBC
  padding**: the plaintext is 16-aligned by construction (the tail's
  soft-version file is zero-terminated). Verified by re-encryption:
  `re-encrypt[none] == original ciphertext: True`.

## Layout quirks (reproduced deliberately)

- FIT#1's `totalsize` is not 4-aligned; the builder pads to the next
  4-byte boundary (3 bytes of stale garbage) and FIT#2 starts there.
  FIT#2 is located by magic scan, not arithmetic.
- The soft-version TOC entry offset equals `len(support-list)`, i.e. it
  points at the support-list's last two bytes, not at the `soft_ver:`
  text two bytes later. TP-Link has shipped this off-by-2 for years and
  the device tolerates it — the builder reproduces it.
- The tail metadata blocks are byte-identical to the image's own rootfs
  `fw_data/support-list` and `fw_data/soft-version` files (verified).
- mksquashfs 4.6.1 zero-pads its output to a 4 KiB boundary; stock's
  FIT#1 `data-size` is the **padded** size and the image trims the
  padding — see `builder-pipeline.md` ("the 332-byte gap").