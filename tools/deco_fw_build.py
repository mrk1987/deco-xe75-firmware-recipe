#!/usr/bin/env python3
"""Deco XE75 custom firmware builder.

    python tools/deco_fw_build.py build <base.bin> <mods-dir> <out.bin>
            [--ct HOST|local] --key KEY.pem

--ct names a Debian box with unsquashfs/mksquashfs (4.6.1 verified) that
the builder drives over ssh/scp; `local` runs them on THIS machine
instead (no ssh, no remote paths) — the builder then has to run on that
box. --key is the PEM private key your images are signed with.

Pipeline:
  1. parse the base image (deco_fw_repack.Container; v100 or v200)
  2. slice the rootfs squashfs region, unsquashfs on the CT (Debian)
  3. overlay <mods-dir> onto the tree (cp -a, mirrors the tree)
  4. mksquashfs on the CT (-xz -b 131072, stock-matching defaults)
  5. pull the rebuilt squashfs back
  6. reassemble the container:
       header region [0, 0x1814)  stock bytes (size+digest recomputed)
       FIT#1                          stock, nand_squashfs sha256 +
                                      data-size patched in place
       FIT#2 + boot region            verbatim stock
       rootfs squashfs                rebuilt
       zero gap                       padded so the AES stream is 16-aligned
       tail metadata                  verbatim stock ([00 00][sl][sv][00x8])
       TOC                            rebuilt (const hi = size>>16, lo =
                                      stock nonce; tail offsets per TP-Link
                                      off-by-2 convention)
       digest                         md5_rule(plaintext)  (sig-zeroed)
       v200                           new salt -> KEY/IV -> AES-128-CBC
                                      encrypt of [0x230, EOF)
       signature                      manual PSS (salt in M' AND em),
                                      stored little-endian at 0x130
  7. write <out.bin>

The --ct box provides unsquashfs / mksquashfs (4.6.1 verified);
everything else runs on the machine invoking the builder.
"""
import argparse
import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from deco_fw_repack import (  # noqa: E402
    Container, FIT_MAGIC, PAYLOAD_OFF, TOC_OFF, TOC_SIZE, TOC_ENTRY_SIZE,
    SIG_OFF, PRE, VER_OFF, KEYID_OFF, FWID_OFF, SALT,
    md5_rule, u32be, align4, pss_sign_manual, aes_cbc_encrypt,
)

HERE = Path(__file__).resolve().parent.parent
STOCK_BLOCK_SIZE = 131072  # shipped 1.5.1 rootfs: xz, 128 KiB blocks
# rootfs1/rootfs2 are fixed-size dynamic UBI volumes: 246 LEB x 126,976 B
# = 31,236,096 B (ubinfo -a on a verified spare, 2026-12-06). The flasher writes
# the squashfs segment (padded size) to the volume, so a rebuilt squashfs
# larger than this cannot be flashed. v3.2 sits at 30,109,696 -> ~1.07 MiB
# of headroom for added content (e.g. tools/deco_bundle_tools.py kits).
ROOTFS_VOLUME_MAX = 31_236_096


def sh(cmd, **kw):
    print(f"  $ {cmd}")
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise SystemExit(f"command failed ({r.returncode}):\n{r.stderr[-2000:]}")
    return r.stdout


def ct_ssh(ct, remote_cmd):
    if ct == "local":
        return sh(remote_cmd)
    return sh(f'ssh -o ConnectTimeout=8 root@{ct} "{remote_cmd}"')


def ct_push(ct, local, remote):
    if ct == "local":
        shutil.copyfile(local, remote)
        return
    sh(f'scp -o ConnectTimeout=8 "{local}" root@{ct}:"{remote}"')


def ct_pull(ct, remote, local):
    if ct == "local":
        shutil.copyfile(remote, local)
        return
    sh(f'scp -o ConnectTimeout=8 root@{ct}:"{remote}" "{local}"')


def find_and_patch(blob: bytearray, needle: bytes, replacement: bytes, label: str):
    """Replace `needle` (must be unique) with `replacement` (same length)."""
    count = blob.count(needle)
    if count == 0:
        raise SystemExit(f"{label}: needle not found ({needle.hex()})")
    if count > 1:
        raise SystemExit(f"{label}: needle not unique ({count} hits)")
    idx = blob.find(needle)
    blob[idx:idx + len(needle)] = replacement
    print(f"  patched {label} at {idx:#x} ({len(needle)} bytes)")


def try_patch(blob: bytearray, needle: bytes, replacement: bytes, label: str):
    """Best-effort patch: replace if unique, warn+skip otherwise.

    FIT#1's hashes use TP-Link's own formula (not sha256 of the squashfs
    bytes in either 1.4.3 or 1.5.1) and the size fields are not plain
    u32s, so stock values are kept unless the needle is found verbatim.
    The device test decides which fields matter.
    """
    count = blob.count(needle)
    if count == 1:
        idx = blob.find(needle)
        blob[idx:idx + len(needle)] = replacement
        print(f"  patched {label} at {idx:#x}")
    else:
        print(f"  SKIP {label}: {count} hits (kept stock value)")


def fit1_dtb_props(fit1: bytes):
    """Parse a FIT#1 flattened-dt blob; return {(node_path, prop): value}.

    Node paths are root-joined ("/images/nand_squashfs"). Used to read the
    stock nand_squashfs data-size + hash-1:value out of FIT#1 so the builder
    can patch them with the correct needles.
    """
    (magic, _total, off_struct, off_strings, _rsv, _ver, _lc, _boot,
     sz_str, sz_struct) = struct.unpack(">IIIIIIIIII", fit1[:40])
    if magic != 0xD00DFEED:
        return {}
    blk = fit1[off_struct:off_struct + sz_struct]
    strs = fit1[off_strings:off_strings + sz_str]
    out, stack, pos = {}, [], 0
    while pos + 4 <= len(blk):
        tok, = struct.unpack(">I", blk[pos:pos + 4]); pos += 4
        if tok == 1:      # FDT_BEGIN_NODE
            e = blk.find(b"\x00", pos)
            stack.append(blk[pos:e].decode(errors="replace"))
            pos = (e + 1 + 3) & ~3
        elif tok == 2:    # FDT_END_NODE
            if stack:
                stack.pop()
        elif tok == 3:    # FDT_PROP
            plen, noff = struct.unpack(">II", blk[pos:pos + 8]); pos += 8
            val = blk[pos:pos + plen]; pos = (pos + plen + 3) & ~3
            e = strs.find(b"\x00", noff)
            out[("/".join(stack), strs[noff:e].decode(errors="replace"))] = val
        elif tok == 9:    # FDT_END
            break
    return out


def build(base_path: Path, mods_dir: Path, out_path: Path, ct: str, key_pem: Path):
    print(f"== base: {base_path}")
    c = Container(base_path.read_bytes())
    if not c.components:
        raise SystemExit("base parse failed")
    comps = c.components
    pt = c.plaintext
    sq_off, sq_size = comps["squashfs"]
    tail_off = comps["tail"][0]
    print(f"   version={c.version:#x} squashfs @{sq_off:#x} ({sq_size:,}) "
          f"tail @{tail_off:#x} ({comps['tail'][1]:,})")

    tmp = Path(tempfile.mkdtemp(prefix="decobuild-"))
    ct_tree = "/tmp/xe75-build"

    # 2. extract + unsquashfs on the CT
    sq_local = tmp / "rootfs.squashfs"
    sq_local.write_bytes(pt[sq_off:sq_off + sq_size])
    ct_push(ct, sq_local, ct_tree + ".sq")
    print("== unsquashfs on CT")
    ct_ssh(ct, f"rm -rf {ct_tree} && mkdir -p {ct_tree} && "
               f"unsquashfs -f -d {ct_tree} {ct_tree}.sq > /tmp/unsq.log 2>&1 && "
               f"tail -1 /tmp/unsq.log")

    # 3. overlay mods
    print(f"== overlay mods from {mods_dir}")
    # DELEME (optional): rootfs-relative paths to delete after the overlay
    # runs — used by the v3.3 Avira-payload trim. Validated: relative, no
    # "..", and the file itself is excluded from the mods tarball.
    delete_list = []
    deleme = mods_dir / "DELEME"
    if deleme.exists():
        for line in deleme.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("/") or ".." in Path(line).parts:
                raise SystemExit(f"DELEME: unsafe path {line!r}")
            delete_list.append(line)
        print(f"   DELEME: {len(delete_list)} paths to remove")
    mods_local = tmp / "mods.tgz"
    sh(f'tar czf "{mods_local}" -C "{mods_dir}" --exclude=DELEME .')
    ct_push(ct, mods_local, ct_tree + ".mods.tgz")
    rm_cmd = "".join(f"rm -rf {ct_tree}/{p}; " for p in delete_list)
    # every stub in the mods init.d must be executable — a tarball made on
    # Windows may not carry the exec bit, and the v3.1/v3.2 stubs were only
    # ever verified by absence of daemons, not by their exit status.
    stub_dir = mods_dir / "etc/init.d"
    stubs = (sorted(p.name for p in stub_dir.iterdir())
             if stub_dir.is_dir() else [])
    stub_cmd = ("chmod 755 " + " ".join(f"{ct_tree}/etc/init.d/{s}"
                                        for s in stubs) + " 2>/dev/null; ") \
        if stubs else ""
    ct_ssh(ct, f"tar xzf {ct_tree}.mods.tgz -C {ct_tree} && "
               f"{rm_cmd}{stub_cmd}"
               f"chmod 777 {ct_tree}/usr/bin/nvrammanager {ct_tree}/etc/rc.local "
               f"{ct_tree}/etc/crontabs/root {ct_tree}/etc/motd 2>/dev/null; "
               f"chmod 755 {ct_tree}/usr/bin/deco-desired-state 2>/dev/null; "
               # bundled diagnostic kit (tools/deco_bundle_tools.py install)
               f"chmod 755 {ct_tree}/usr/sbin/iperf3 {ct_tree}/usr/sbin/ethtool "
               f"{ct_tree}/usr/sbin/drill 2>/dev/null; "
               f"chmod 644 {ct_tree}/etc/config/leds 2>/dev/null; "
               f"chmod 600 {ct_tree}/etc/dropbear/authorized_keys "
               f"{ct_tree}/etc/dropbear/authorized_keys.custom 2>/dev/null; "
               f"echo overlay-done")

    # 4. rebuild squashfs on the CT
    print("== mksquashfs on CT")
    ct_ssh(ct, f"rm -f {ct_tree}.new.sq && "
               f"mksquashfs {ct_tree} {ct_tree}.new.sq "
               f"-comp xz -b {STOCK_BLOCK_SIZE} 2>&1 | tail -3")
    ct_ssh(ct, f"unsquashfs -s {ct_tree}.new.sq 2>&1 | head -8")

    # 5. pull back
    sq_new_local = tmp / "rootfs.new.squashfs"
    ct_pull(ct, ct_tree + ".new.sq", sq_new_local)
    sq_new = sq_new_local.read_bytes()
    assert sq_new[:4] == b"hsqs"
    if len(sq_new) > ROOTFS_VOLUME_MAX:
        raise SystemExit(
            f"rebuilt squashfs {len(sq_new):,} B exceeds the rootfs UBI volume "
            f"({ROOTFS_VOLUME_MAX:,} B = 246 LEB x 126,976); trim the mods "
            f"(bundled binaries are the usual culprit)")
    print(f"== rebuilt squashfs: {len(sq_new):,} bytes "
          f"(stock {sq_size:,}, delta {len(sq_new) - sq_size:+,}, "
          f"volume headroom {ROOTFS_VOLUME_MAX - len(sq_new):,})")

    # 5b. BUG 5 fix: strip the mksquashfs 4 KiB padding out of the region.
    # mksquashfs 4.6.1 zero-pads its output to the next 4 KiB boundary, and
    # TP-Link kept that padding INSIDE the stock image: the squashfs REGION
    # is the superblock bytes_used, the "zero gap" is the padding minus the
    # 2-byte tail prefix, FIT#1 data-size = the padded size, and
    # region + gap + 2 == data-size. Placing the whole padded file as the
    # region AND keeping the stock gap double-counts the padding: const
    # (updatable+2) then overshoots the FIT#1 segment end by gap+2+need
    # bytes, the flasher reports "N unknown img data bytes to invalid
    # segment", marks the image invalid, and U-Boot falls back to the old
    # bank (v2g: 336 bytes -> boot stayed on custom-v1). Fix: region =
    # bytes_used, gap = padded - 2 - bytes_used, so region+gap+2 == padded
    # == data-size and const == segment end (0 unknown bytes). Side effect:
    # region+gap == padded-2 == stock sq_region+stock gap, so the rebuilt
    # image lands at exactly the stock size (16-aligned for free).
    bytes_used, = struct.unpack("<Q", sq_new[0x28:0x30])
    padded = len(sq_new)
    assert padded % 4096 == 0 and bytes_used < padded, \
        f"squashfs superblock/padding mismatch: used={bytes_used} padded={padded}"
    region = sq_new[:bytes_used]
    pad_gap = padded - 2 - bytes_used
    print(f"   squashfs bytes_used={bytes_used:,} padded={padded:,} "
          f"-> region={len(region):,} gap={pad_gap:,} "
          f"(region+gap+2={len(region) + pad_gap + 2:,} == data-size)")

    # 6. reassemble
    print("== reassemble container")
    header = bytearray(pt[:PAYLOAD_OFF])          # stock header+TOC region
    fit1 = bytearray(pt[comps["fit1"][0]:comps["fit1"][0] + comps["fit1"][1]])
    fit2 = pt[comps["fit2"][0]:comps["fit2"][0] + comps["fit2"][1]]
    boot = pt[comps["boot"][0]:comps["boot"][0] + comps["boot"][1]]
    tail = pt[tail_off:]
    assert len(fit1) == comps["fit1"][1] and len(fit2) == comps["fit2"][1] \
        and len(boot) == comps["boot"][1], "component slice length mismatch"

    # FIT#1 nand_squashfs hash = sha256 of the FLASH SEGMENT (data-size bytes
    # from the squashfs offset = the squashfs region PLUS the 332-byte footer
    # that follows it), NOT sha256 of the squashfs region alone. That is why
    # the old needle (sha256 of the 30,113,460-byte region) found 0 hits and
    # was skipped, leaving the FIT#1 hash stale -> the device content verifier
    # (0x12230, called from the 0x123c4 TOC walk) killed -u pre-flash.
    # Read the stock segment hash + data-size straight out of the FIT#1 dtb;
    # for a rebuilt rootfs the segment IS the new squashfs (len(sq_new) ==
    # data-size), so the replacement is sha256(sq_new).
    f1props = fit1_dtb_props(bytes(fit1))
    nand = "/images/nand_squashfs"
    seg_size = struct.unpack(">I", f1props[(nand, "data-size")])[0]
    old_hash = f1props[(nand + "/hash-1", "value")]
    new_hash = hashlib.sha256(sq_new).digest()
    if len(sq_new) != seg_size:
        print(f"  WARN: rebuilt squashfs {len(sq_new):,} != FIT#1 data-size "
              f"{seg_size:,}; segment hash will cover {seg_size:,} bytes")
    try_patch(fit1, old_hash, new_hash, "FIT1 nand_squashfs segment sha256")
    # data-size = segment size; for v2d len(sq_new) == seg_size -> no-op
    old_size_be = struct.pack(">I", seg_size)
    new_size_be = struct.pack(">I", len(sq_new))
    if old_size_be != new_size_be:
        try_patch(fit1, old_size_be, new_size_be, "FIT1 nand_squashfs data-size")

    # plaintext image = header + FIT1 + FIT2 + boot + region + gap + tail.
    # The alignment zeros go AFTER the tail (at EOF): the tail must stay at
    # payload+updatable -- where const and the flasher point -- so alignment
    # padding cannot live in the gap (it would push const past the FIT#1
    # segment end again). With the stock-size layout the need is 0 anyway.
    body = bytearray(header)
    body += fit1
    body += fit2
    body += boot
    body += region
    gap_len = pad_gap
    # stream region = [0x230, EOF); total len must satisfy (len - 0x230) % 16 == 0
    pre_tail = PAYLOAD_OFF + len(fit1) + len(fit2) + len(boot) + len(region) + gap_len
    need = (0x230 - (pre_tail + len(tail))) % 16
    body += b"\x00" * gap_len
    body += tail
    body += b"\x00" * need
    plaintext = bytes(body)
    assert (len(plaintext) - 0x230) % 16 == 0, "stream not 16-aligned"
    # the crux of bug 5: const must equal the FIT#1 segment end, or the
    # flasher writes "N unknown img data bytes to invalid segment"
    upd = len(fit1) + len(fit2) + len(boot) + len(region) + gap_len
    seg_end = len(fit1) + len(fit2) + len(boot) + padded
    assert upd + 2 == seg_end, f"const {upd + 2} != segment end {seg_end}"
    print(f"   layout: region={len(region):,} gap={gap_len:,} "
          f"tail={len(tail):,} align-pad={need} -> "
          f"const == segment end == {PAYLOAD_OFF + seg_end:#x} (file-rel)")

    # TOC rebuild. const = the FULL updatable-image size (fit1+fit2+boot+
    # squashfs+gap) + 2 -- verified exactly on stock: 0x220710c ==
    # 976+9818+5555938+30113460+330+2. const is ALSO the offset of the tail
    # content from the payload start (0x1814): payload+const = tail+2 =
    # support-list content. The device walk (nm_readFwUpTbl 0x123c4)
    # enforces the cumulative invariant C[i+1] >= C[i] + T[i] over entries
    # 0..entry0.tail_off (fail = marker 447 "Partition N is overlapped with
    # before." -> 634 -> main 1445 "firmware upgrade fail--- !"). Stock
    # semantics (1.5.1):
    #   entry0 support-list:  C0 = updatable+2, T0 = 2
    #   entry1 soft-version:  C1 = C0 (TP-Link off-by-2 quirk), T1 = len(sl)
    #   entry2 terminator:    C2 = C1 + T1 (= sv content offset, zero slack),
    #                         T2 = sv_len, index = 1, name EMPTY.
    # BUG 4 (fixed here): the name-based parse stopped at the terminator's
    # empty name and left C2 at the stock value, while C1 grew by the
    # squashfs/gap delta -> C2 < C1 + T1 -> 447 killed -u for every rebuild
    # (v2e, v2f) regardless of content. Fix: parse through the first
    # ALL-ZERO entry (3+ are zero), shift the terminator's const by the same
    # delta as C0 (stock C2 = C1 + T1 with zero slack), keep its stock
    # T2/index (tail is verbatim), and assert the invariant before writing.
    toc = bytearray(pt[TOC_OFF:TOC_OFF + TOC_SIZE])
    new_size = len(plaintext)
    # const = updatable+2 where updatable = fit1+fit2+boot+region+gap;
    # region+gap+2 == data-size (padded), so const == the FIT#1 segment end
    # and the flasher sees 0 unknown bytes past the last segment.
    updatable_size = len(fit1) + len(fit2) + len(boot) + len(region) + gap_len
    new_const_val = updatable_size + 2
    # parse stock TOC entries; stop at the first ALL-ZERO entry
    entries = []
    off = 0
    while off + TOC_ENTRY_SIZE <= TOC_SIZE:
        blk = toc[off:off + TOC_ENTRY_SIZE]
        if not any(blk):
            break
        const, t_off, index = struct.unpack(">III", blk[:12])
        nm = bytes(blk[12:].split(b"\x00")[0])
        entries.append((const, t_off, index, nm))
        off += TOC_ENTRY_SIZE
    if not entries or entries[0][3] != b"support-list":
        raise SystemExit(f"TOC parse: unexpected entry layout {entries!r}")
    stock_c0 = entries[0][0]
    const_delta = new_const_val - stock_c0
    # support-list content length from the stock tail (sl file = tail[2:sv_start])
    sv_start = tail.find(b"soft_ver:")
    sl_content_len = sv_start - 2
    new_entries = []
    for i, (const, t_off, index, nm) in enumerate(entries):
        if nm == b"support-list":
            new_const, new_t_off = new_const_val, 2
        elif i == 1:
            new_const, new_t_off = new_const_val, sl_content_len
        else:
            # terminator: shift const by the C0 delta (stock C2 = C1 + T1,
            # zero slack); tail_off/index stay stock (tail is verbatim)
            new_const, new_t_off = const + const_delta, t_off
        new_entries.append((new_const, new_t_off, index, nm))
        # TOC lives at 0x1014 in the plaintext; patch const + tail_off in place
        abs_off = TOC_OFF + i * TOC_ENTRY_SIZE
        plaintext_arr = bytearray(plaintext)
        plaintext_arr[abs_off:abs_off + 4] = struct.pack(">I", new_const)
        plaintext_arr[abs_off + 4:abs_off + 8] = struct.pack(">I", new_t_off)
        plaintext = bytes(plaintext_arr)
    # device invariant (nm_readFwUpTbl 0x123c4): first comparison is
    # C[1] >= C[0] + 0; later ones C[i+1] >= C[i] + T[i]
    for j in range(len(new_entries) - 1):
        add = 0 if j == 0 else new_entries[j][1]
        c_cur, c_next = new_entries[j][0], new_entries[j + 1][0]
        if c_next < c_cur + add:
            raise SystemExit(
                f"TOC invariant broken at entry {j + 1} "
                f"({new_entries[j + 1][3]!r}): {c_next:#x} < {c_cur + add:#x}")
    print(f"  TOC: {len(entries)} entries, new_size={new_size:,} "
          f"const={new_const_val:#010x} (updatable={updatable_size:,}+2), "
          f"sl_len={sl_content_len}, delta={const_delta:+#x}, "
          f"invariant OK")
    for c, t, ix, nm in new_entries:
        print(f"    entry {nm!r}: const={c:#010x} tail_off={t} index={ix}")

    # header fields: size + digest (digest over the FINAL plaintext, sig zeroed)
    pt_arr = bytearray(plaintext)
    pt_arr[0x00:0x04] = struct.pack(">I", new_size)
    pt_arr[SIG_OFF:SIG_OFF + 0x100] = b"\x00" * 0x100
    pt_arr[0x04:0x14] = md5_rule(bytes(pt_arr), SIG_OFF, 0x100)
    plaintext = bytes(pt_arr)

    # 7. encrypt (v200) + sign
    from cryptography.hazmat.primitives import serialization
    import os
    salt = os.urandom(128)
    key, iv = salt[0:16], salt[16:32]
    stream_off = SIG_OFF + 0x100
    body_ct = aes_cbc_encrypt(plaintext[stream_off:], key, iv)
    file = bytearray(plaintext[:stream_off] + body_ct)
    file[SIG_OFF:SIG_OFF + 0x100] = b"\x00" * 0x100
    privkey = serialization.load_pem_private_key(key_pem.read_bytes(), password=None)
    sig = pss_sign_manual(bytes(file[PRE:]), privkey, salt)
    file[SIG_OFF:SIG_OFF + 0x100] = sig
    file[0x00:0x04] = struct.pack(">I", len(file))

    out_path.write_bytes(bytes(file))
    print(f"== wrote {out_path} ({len(file):,} bytes)")
    print(f"   salt={salt.hex()[:32]}... KEY={key.hex()} IV={iv.hex()}")
    return file


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["build"])
    ap.add_argument("base")
    ap.add_argument("mods")
    ap.add_argument("out")
    ap.add_argument("--ct", default="local",
                    help="Debian box with unsquashfs/mksquashfs, or 'local'")
    ap.add_argument("--key", required=True,
                    help="PEM private key your images are signed with")
    a = ap.parse_args()
    build(Path(a.base), Path(a.mods), Path(a.out), a.ct, Path(a.key))


if __name__ == "__main__":
    main()
