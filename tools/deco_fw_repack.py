#!/usr/bin/env python3
"""TP-Link Deco XE75 container repacker.

Container layout (safeloader CLOUD variant, XE75 v1; offsets verified on
1.4.3 build 38336 and 1.5.1 Build 26090212 Rel. 23251, 2026-12-06):

    0x0000  u32 BE  total image size
    0x0004  16B     MD5 digest = MD5(salt || image[0x14:] with the signature
            region zeroed); salt = TP-Link safeloader salt (below)
    0x0014  "fw-type:Cloud\\n"
    0x0110  u32 BE  RSA version: 0x00000100 = RSA-1024 signed plaintext,
            0x00000200 = RSA-2048 + AES-128-CBC
    0x0114  AA 55 | 0x0116 keyid (16B, fleet constant) | 0x0126 55 AA
    0x0130  signature (128B v100 / 256B v200), stored little-endian
    0x0280  fw_id (16B)
    0x02A0  0xFF padding up to 0x1014
    0x1014  TOC (0x800B): entries [u32 const][u32 tail offset][u32 index]
            [name, 34B NUL-padded]; support-list + soft-version only;
            component locations come from the FIT images
    0x1814  payload:
              FIT#1  Broadcom BCA "Image Bundle" (bootfs sha1, rootfs sha256)
              FIT#2  boot manifest (U-Boot, kernel LZMA, per-model DTBs)
              bootfs region (U-Boot + kernel + DTBs)
              rootfs squashfs (XZ, v4.0) at the first valid hsqs superblock
              zero gap
              tail metadata: [2B][SupportList:][soft_ver:][fw_id:][cfg_ver:]

For v200 the region from 0x230 (= 0x130 + 256) to EOF is AES-128-CBC
ciphertext; KEY/IV are the RSA-PSS salt (KEY = salt[0:16], IV = salt[16:32])
recovered by verifying the signature with the fleet RSA-2048 public key
("the signature was never the wall, it was the doorbell"). The framing is
resolved empirically among candidates (see decrypt_candidates).

nvrammanager verification (capstone, 2026-12-06):
  v200: sig zeroed -> RSA-PSS verify over image[0x14:] (sig zeroed) with the
        fleet RSA-2048 blob; salt -> KEY/IV -> decrypt payload.
  v100: sig zeroed -> MD5(image[0x14:]) -> RSA-PSS verify over the 16-byte
        digest with the fleet RSA-1024 blob.
  Custom-key bridge: verification keys live in nvrammanager's .data, so a
  patched copy (own public blob, same base64 length) run from /tmp verifies
  custom-signed images; the flashed image carries the patched binary.

CLI:
  inspect <bin> [key.pem]     parse + report (decrypts v200). Default key
                              is the fleet RSA-2048 key; pass your signing
                              PEM for custom-key images.
  roundtrip <bin> [key.pem]   component tiling + field re-derivation check
  decrypt <bin> <out> [pem]   write the plaintext-container image
"""
import hashlib
import struct
import sys
from pathlib import Path

SALT = bytes([0x7A, 0x2B, 0x15, 0xED, 0x9B, 0x98, 0x59, 0x6D,
              0xE5, 0x04, 0xAB, 0x44, 0xAC, 0x2A, 0x9F, 0x4E])

# Fleet RSA-2048 public key: nvrammanager .data blob @0x385dc (2026-12-06)
TP_RSA2048_N = int(
    "B6C7A388C3CE2AE87F390F7F30A889450B07934FD4B737EB34550AB68D8F4C88"
    "20F2C8D2E614474519C7A909A2E5B381DCB23855EA1110039A02AB31932EBD944"
    "7067781F6CC61FBE1CD04648E639FF78EB313C991FF44E0694895ECCA95EE8AF"
    "77BBB59958C9EC97803382CA2592B854C1AD55894990C8498070DFA7DC316F82"
    "01EF05F662DEEB335F23B10AD75C2D6B1B6739BC49BDA0ABB5A11E279F3BBA22"
    "E67EF6B86529E10C675E2746E5DF08CC21C83EDBE1DB4F73273BD646BA008609F"
    "514B458D1569B6B5ED98CEE4290A18BA7320D55942E08E38B5651269E0C006001"
    "638754C8908570DEA66BC56AAF3E37158A2CBD5945E632E24F04A1DC3A19D", 16)
TP_RSA2048_E = 65537

PRE = 0x14
VER_OFF = 0x110
KEYID_OFF = 0x116
SIG_OFF = 0x130
FWID_OFF = 0x280
TOC_OFF = 0x1014
TOC_SIZE = 0x800
PAYLOAD_OFF = 0x1814
FIT_MAGIC = b"\xd0\x0d\xfe\xed"
TOC_ENTRY_SIZE = 44  # [u32 const][u32 tail_off][u32 index][name 32B NUL-padded]
TOC_NAME_SIZE = 32


def u32be(b, off):
    return struct.unpack(">I", b[off:off + 4])[0]


def sig_len(version):
    return 0x100 if version == 0x200 else 0x80


def md5_rule(data, sig_off, siglen):
    """MD5(safeloader_salt || data[0x14:] with signature bytes zeroed)."""
    z = bytearray(data)
    z[sig_off:sig_off + siglen] = b"\x00" * siglen
    return hashlib.md5(SALT + bytes(z[PRE:])).digest()


def mgf1_sha256(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + struct.pack(">I", counter)).digest()
        counter += 1
    return out[:length]


def pss_recover_salt(sig, n, e, k=256):
    """RSA public op + PSS unpad; returns salt bytes or None.

    TP-Link stores the signature little-endian in the file.
    """
    s = int.from_bytes(sig, "little")
    em = pow(s, e, n).to_bytes(k, "big")
    if em[-1] != 0xBC:
        return None
    hlen = 32
    h = em[k - 1 - hlen:k - 1]
    masked = em[:k - 1 - hlen]
    db = bytearray(a ^ b for a, b in zip(masked, mgf1_sha256(h, len(masked))))
    db[0] &= 0x7F
    try:
        i = db.index(0x01)
    except ValueError:
        return None
    return bytes(db[i + 1:])


def rsa_params_from_pem(pem_path):
    """(n, e) of a PEM private key's public half (cryptography 43/51 safe)."""
    from cryptography.hazmat.primitives import serialization
    priv = serialization.load_pem_private_key(Path(pem_path).read_bytes(),
                                              password=None)
    pub = priv.public_key()
    try:
        nums = pub.public_numbers()
    except TypeError:  # cryptography >= 51: property, not method
        nums = pub.public_numbers
    return nums.n, nums.e


def _cipher(key, iv):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return Cipher(algorithms.AES(key), modes.CBC(iv))


def aes_cbc_decrypt(data, key, iv):
    d = _cipher(key, iv).decryptor()
    return d.update(data) + d.finalize()


def aes_cbc_encrypt(data, key, iv):
    e = _cipher(key, iv).encryptor()
    return e.update(data) + e.finalize()


def decrypt_candidates(blob, key, iv):
    """(name, plaintext) candidates for the v200 AES framing."""
    stream_off = SIG_OFF + 0x100  # 0x230
    out = [
        ("A: hdr+sig plain, stream from 0x230",
         blob[:stream_off] + aes_cbc_decrypt(blob[stream_off:], key, iv)),
        ("B: stream from 0x130 (sig inside stream)",
         blob[:SIG_OFF] + aes_cbc_decrypt(blob[SIG_OFF:], key, iv)),
        ("C: whole-file stream (camera style)",
         aes_cbc_decrypt(blob, key, iv)),
    ]
    return out


def parse_toc(pt):
    toc = pt[TOC_OFF:TOC_OFF + TOC_SIZE]
    entries = []
    off = 0
    while off + TOC_ENTRY_SIZE <= TOC_SIZE:
        const, tail_off, index = struct.unpack(">III", toc[off:off + 12])
        name = toc[off + 12:off + TOC_ENTRY_SIZE].split(b"\x00")[0]
        if not name:
            break
        entries.append({"const": const, "tail_off": tail_off, "index": index,
                        "name": name.decode("ascii", "replace"),
                        "off": TOC_OFF + off})
        off += TOC_ENTRY_SIZE
    return entries


def find_tail(pt):
    i = pt.rfind(b"SupportList:")
    return None if i < 0 else i - 2


def find_squashfs(pt, start):
    """First plausible hsqs superblock at or after start."""
    off = start
    while True:
        off = pt.find(b"hsqs", off)
        if off < 0:
            return None
        if off + 0x30 <= len(pt):
            inodes, = struct.unpack("<I", pt[off + 4:off + 8])
            bytes_used, = struct.unpack("<Q", pt[off + 0x28:off + 0x30])
            if 0 < inodes < 0x100000 and 0 < bytes_used < len(pt) - off:
                return off
        off += 4


def align4(n):
    return (n + 3) & ~3


def parse_components(pt):
    """Component map of the plaintext image.

    FIT#1 totalsize is NOT 4-aligned; the builder pads to the next 4-byte
    boundary (gap bytes are stale builder garbage) and FIT#2 starts there.
    FIT#2 is located by magic scan, not arithmetic.
    """
    fit1 = PAYLOAD_OFF
    fit1_size = u32be(pt, fit1 + 4)
    fit1_end = align4(fit1 + fit1_size)
    fit2 = pt.find(FIT_MAGIC, fit1 + fit1_size)
    if fit2 < 0 or fit2 > fit1_end + 16:
        return None
    fit2_size = u32be(pt, fit2 + 4)
    fit2_end = fit2 + fit2_size
    sq = find_squashfs(pt, fit2_end)
    if sq is None:
        return None
    sq_size, = struct.unpack("<Q", pt[sq + 0x28:sq + 0x30])
    tail = find_tail(pt)
    return {
        "fit1": (fit1, fit1_end - fit1),  # span includes the 4-align padding
        "fit2": (fit2, fit2_size),
        "boot": (fit2_end, sq - fit2_end),
        "squashfs": (sq, sq_size),
        "gap": (sq + sq_size, tail - (sq + sq_size)) if tail else None,
        "tail": (tail, len(pt) - tail) if tail is not None else None,
    }


class Container:
    def __init__(self, blob, rsa_n=None, rsa_e=None):
        self.blob = blob
        self.size = u32be(blob, 0)
        self.digest = blob[0x04:0x14]
        self.fw_type = blob[PRE:0x22]
        self.version = u32be(blob, VER_OFF)
        self.keyid = blob[KEYID_OFF:KEYID_OFF + 16]
        self.siglen = sig_len(self.version)
        self.sig = blob[SIG_OFF:SIG_OFF + self.siglen]
        self.fw_id = blob[FWID_OFF:FWID_OFF + 16]
        self.salt = None
        self.framing = None
        self.plaintext = None
        if self.version == 0x200:
            n = TP_RSA2048_N if rsa_n is None else rsa_n
            e = TP_RSA2048_E if rsa_e is None else rsa_e
            salt = pss_recover_salt(self.sig, n, e)
            self.salt = salt
            if salt:
                key, iv = salt[0:16], salt[16:32]
                for name, pt in decrypt_candidates(blob, key, iv):
                    if (pt[PAYLOAD_OFF:PAYLOAD_OFF + 4] == FIT_MAGIC
                            and b"SupportList:" in pt):
                        self.plaintext = pt
                        self.framing = name
                        break
        else:
            self.plaintext = blob
        self.components = parse_components(self.plaintext) if self.plaintext else None
        self.toc = parse_toc(self.plaintext) if self.plaintext else None
        self.tail_off = find_tail(self.plaintext) if self.plaintext else None
        # md5 rule checks
        self.md5_ok_file = md5_rule(blob, SIG_OFF, self.siglen) == self.digest
        self.md5_ok_pt = (self.plaintext is not blob and self.plaintext
                          and md5_rule(self.plaintext, SIG_OFF, self.siglen) == self.digest)

    def report(self):
        lines = []
        a = lines.append
        a(f"size={self.size:,} (file {len(self.blob):,}) fw_type={self.fw_type!r}")
        a(f"version={self.version:#06x} siglen={self.siglen} keyid={self.keyid.hex()}")
        a(f"fw_id={self.fw_id.hex()}")
        a(f"digest={self.digest.hex()}")
        a(f"md5 rule: file={self.md5_ok_file} plaintext={self.md5_ok_pt}")
        if self.version == 0x200:
            a(f"salt={self.salt.hex() if self.salt else None} framing={self.framing}")
            if self.salt:
                a(f"  KEY={self.salt[0:16].hex()} IV={self.salt[16:32].hex()}")
            else:
                a("  salt recovery failed: the signature is not fleet-signed"
                  " (custom build?) — pass the signing PEM as the 3rd arg")
        if self.toc:
            for e in self.toc:
                a(f"TOC @{e['off']:#x}: const={e['const']:#010x} tail_off={e['tail_off']} "
                  f"index={e['index']} name={e['name']}")
        if self.components:
            for name, (off, size) in self.components.items():
                if off is not None:
                    a(f"  {name:9s} @{off:#010x} size={size:,}")
        if self.tail_off is not None:
            pt = self.plaintext
            tail = pt[self.tail_off:]
            for tag in (b"SupportList:", b"soft_ver:", b"fw_id:", b"cfg_ver:"):
                i = tail.find(tag)
                a(f"  tail {tag.decode():14s} @ tail+{i}")
        return "\n".join(lines)


def extract_key_blobs(nm_path):
    """{bitlen: (file_offset, b64_blob)} from nvrammanager's .data."""
    import base64
    import re
    data = Path(nm_path).read_bytes()
    blobs = {}
    for m in re.finditer(rb"BgIAAA[A-Za-z0-9+/=]{100,}", data):
        raw = base64.b64decode(m.group(0))
        bitlen, = struct.unpack("<I", raw[12:16])
        blobs[bitlen] = (m.start(), m.group(0))
    return blobs


def parse_blob(b64):
    import base64
    raw = base64.b64decode(b64)
    bitlen, = struct.unpack("<I", raw[12:16])
    pubexp, = struct.unpack("<I", raw[16:20])
    modulus = raw[20:20 + bitlen // 8]
    return int.from_bytes(modulus, "little"), pubexp, bitlen, raw[:20]


def detect_pad(stream_pt):
    """(padlen, kind) for the tail of a decrypted stream."""
    if not stream_pt:
        return 0, "none"
    last = stream_pt[-1]
    if 1 <= last <= 16 and stream_pt[-last:] == bytes([last]) * last:
        return last, "pkcs7"
    i = len(stream_pt)
    while i > 0 and stream_pt[i - 1] == 0:
        i -= 1
    pad = len(stream_pt) - i
    return (pad, "zeros") if 0 < pad <= 16 else (0, "none")


def roundtrip(c):
    """Component tiling + field re-derivation + v200 stream re-encrypt check."""
    pt = c.plaintext
    out = []
    if not c.components:
        return "NO COMPONENTS (plaintext parse failed)"
    spans = [(0, TOC_OFF, "header"), (TOC_OFF, PAYLOAD_OFF, "toc")]
    for name in ("fit1", "fit2", "boot", "squashfs", "gap", "tail"):
        comp = c.components.get(name)
        if comp and comp[0] is not None:
            spans.append((comp[0], comp[0] + comp[1], name))
    spans.sort()
    prev = 0
    tiled = True
    for lo, hi, name in spans:
        if lo != prev:
            tiled = False
            out.append(f"  TILING @{lo:#x}: gap/overlap ({prev:#x} -> {lo:#x}) before {name}")
        prev = hi
    if prev != len(pt):
        tiled = False
        out.append(f"  TILING end: {prev:#x} != {len(pt):#x}")
    out.append(f"  tiling covers plaintext exactly: {tiled}")
    out.append(f"  size field re-derived: {u32be(pt, 0) == len(pt)}")
    out.append(f"  md5 rule (file): {c.md5_ok_file}  (plaintext): {c.md5_ok_pt}")
    # TOC/tail consistency
    if c.toc and c.tail_off is not None:
        for e in c.toc:
            content_off = c.tail_off + e["tail_off"]
            out.append(f"  TOC {e['name']}: tail+{e['tail_off']} -> pt@{content_off:#x} "
                       f"head={pt[content_off:content_off + 16]!r}")
    # v200: re-encrypt stream with recovered KEY/IV and compare
    if c.version == 0x200 and c.salt and c.framing and c.framing.startswith("A"):
        key, iv = c.salt[0:16], c.salt[16:32]
        stream_off = SIG_OFF + 0x100
        body = pt[stream_off:]
        target = c.blob[stream_off:]
        padlen, kind = detect_pad(body)
        out.append(f"  stream tail: last16={body[-16:].hex()} detect_pad={kind}({padlen})")
        out.append(f"  stream len {len(body):,} % 16 = {len(body) % 16}")
        modes = {"none": body}
        if padlen:
            modes["pkcs7"] = body[:len(body) - padlen] + bytes([padlen]) * padlen
            modes["strip"] = body[:len(body) - padlen]
        for mname, mdata in modes.items():
            if len(mdata) % 16:
                continue
            ct2 = aes_cbc_encrypt(mdata, key, iv)
            out.append(f"  re-encrypt[{mname}] matches original ciphertext: "
                       f"{ct2 == target}")
    # TOC const + tail layout
    if c.toc and len(c.toc) >= 2 and c.components:
        e0, e1 = c.toc[0], c.toc[1]
        out.append(f"  TOC const hi == size>>16: {(e0['const'] >> 16) == (c.size >> 16)}"
                   f" (lo={e0['const'] & 0xFFFF:#06x} nonce?)")
        tail_start = c.components["tail"][0]
        tail = pt[tail_start:]
        sl_len = e1["tail_off"]  # TP-Link: entry2 offset == len(support-list)
        sl_content = tail[2:2 + sl_len]
        sv_content = tail[2 + sl_len:]
        out.append(f"  tail layout: [00 00]=? {tail[:2].hex()!r} "
                   f"sl_len={sl_len} sv_len={len(sv_content)}")
        out.append(f"  tail sl head={sl_content[:16]!r} sv head={sv_content[:16]!r}")
        out.append(f"  sl ends cleanly: {sl_content.endswith(b'}') or sl_content.endswith(b'}' + bytes([10]))}"
                   f"  sv starts with soft_ver: {sv_content.lstrip(bytes([0]))[:8] == b'soft_ver' or sv_content[2:10] == b'soft_ver'}")
    # v100: verbatim file rebuild from components
    if c.version == 0x100:
        rebuilt = bytearray(pt)
        same = bytes(rebuilt) == c.blob
        out.append(f"  verbatim rebuild == original file: {same}")
    return "\n".join(out)


def gen_key(bitlen=2048, pem_path=None):
    """Generate an RSA keypair; return (private_pem, public_b64_blob)."""
    import base64
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    key = rsa.generate_private_key(public_exponent=65537, key_size=bitlen)
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption())
    nums = key.public_key().public_numbers()
    modulus = nums.n.to_bytes(bitlen // 8, "little")
    header = bytes([0x06, 0x02, 0x00, 0x00]) + struct.pack("<I", 0x00240000) \
        + b"RSA1" + struct.pack("<I", bitlen) + struct.pack("<I", 65537)
    blob = header + modulus
    b64 = base64.b64encode(blob).decode()
    if pem_path:
        Path(pem_path).write_bytes(pem)
    return pem, b64


def blob_from_pem(pem_path):
    """Base64 PUBLICKEYBLOB derived from a PEM private key (same encoding as
    TP-Link's blobs: 06 02 00 00 | 00 24 00 00 | RSA1 | bitlen LE | e LE |
    modulus LE)."""
    import base64
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(Path(pem_path).read_bytes(), password=None)
    nums = key.public_key().public_numbers()
    bitlen = key.key_size
    modulus = nums.n.to_bytes(bitlen // 8, "little")
    header = (bytes([0x06, 0x02, 0x00, 0x00]) + struct.pack("<I", 0x00240000)
              + b"RSA1" + struct.pack("<I", bitlen) + struct.pack("<I", nums.e))
    return base64.b64encode(header + modulus).decode()


def patch_nm(nm_path, out_path, b64_2048=None, b64_1024=None):
    """Replace the modulus inside nvrammanager's public blobs (same lengths).

    Args ending in .pem are treated as PEM private keys (blob derived from
    the public half), so patch and sign always share one key.
    """
    import base64
    data = bytearray(Path(nm_path).read_bytes())
    blobs = extract_key_blobs(nm_path)
    for bitlen, b64 in ((2048, b64_2048), (1024, b64_1024)):
        if not b64 or bitlen not in blobs:
            continue
        if b64.endswith(".pem"):
            b64 = blob_from_pem(b64)
        off, old = blobs[bitlen]
        assert len(b64) == len(old), f"blob {bitlen}: len {len(b64)} != {len(old)}"
        n_new, e_new, bl_new, header_new = parse_blob(b64)
        n_old, e_old, bl_old, header_old = parse_blob(old)
        assert bl_new == bl_old and e_new == e_old, f"blob {bitlen}: params differ"
        # The blob in .data is BASE64 TEXT: rebuild the whole text with the
        # new modulus (TP-Link header bytes kept), same length => in-place.
        new_raw = header_old[:20] + n_new.to_bytes(bitlen // 8, "little")
        new_b64 = base64.b64encode(new_raw)
        assert len(new_b64) == len(old), f"blob {bitlen}: rebuilt len mismatch"
        data[off:off + len(new_b64)] = new_b64
    Path(out_path).write_bytes(bytes(data))
    return sorted(blobs.keys())


def pss_sign_manual(data_region, privkey, salt):
    """TP-Link PSS variant, signed manually so the salt is fully controlled.

    em = maskedDB || h || 0xBC  (maskedDB = MGF1(h) XOR DB)
    DB = 00*ps || 01 || salt||ctr
    h  = SHA256(M'),  M' = 00*8 || SHA256(data) || salt||ctr
    Signature stored little-endian (tpbreak: int.from_bytes(S, 'little')).

    The library's PSS sign generates its own random salt, which would break
    the verifier's H' == h check (the salt inside M' must equal the salt
    embedded in em), so we do the private-key operation ourselves.

    em < n is REQUIRED: the verifier computes em' = s^e mod n = em mod n,
    and when em >= n that reduction scrambles the 0xBC trailer (observed as
    "RSA PSS Verify Error 1!" on the 2026-12-06 v2c build -- em[0] is
    mgf1(h)[0], uniform, so P(em < n) is only ~(n[0]+1)/256). A 4-byte
    big-endian counter is appended to the salt and rejection-sampled until
    em < n. The counter rides at the END, so salt[0:32] (the AES key/iv the
    device recovers) is unchanged; the recovered PSS salt is salt||ctr.
    """
    nums = privkey.private_numbers()
    pub = nums.public_numbers  # cryptography 51: property; n/e live on the public half
    n, d = pub.n, nums.d
    k = (n.bit_length() + 7) // 8
    hlen = 32
    dbLen = k - hlen - 1
    ctr_len = 4
    psLen = dbLen - 1 - (len(salt) + ctr_len)
    assert psLen >= 0, f"psLen {psLen} < 0 (salt too long for k={k})"
    m_hash = hashlib.sha256(data_region).digest()
    for ctr in range(1 << 24):
        s = salt + ctr.to_bytes(ctr_len, "big")
        prime = b"\x00" * 8 + m_hash + s
        h = hashlib.sha256(prime).digest()
        db = b"\x00" * psLen + b"\x01" + s
        db_mask = mgf1_sha256(h, dbLen)
        masked = bytes(a ^ b for a, b in zip(db, db_mask))
        em = masked + h + b"\xbc"
        em_int = int.from_bytes(em, "big")
        if em_int < n:
            return pow(em_int, d, n).to_bytes(k, "little")
    raise ValueError("pss_sign_manual: no em < n in 2^24 counter tries")


def build_custom_v200(pt, privkey_pem, salt=None, pad_kind="none"):
    """Encrypt + sign a plaintext-container image into the v200 file format.

    digest@0x04 = MD5(salt || PLAINTEXT[0x14:] sig-zeroed)  (verified on 1.5.1:
    the digest covers the plaintext image, not the ciphertext).
    PSS salt = 128 bytes like TP-Link (KEY = salt[0:16], IV = salt[16:32]).
    """
    import os
    from cryptography.hazmat.primitives import serialization
    if salt is None:
        salt = os.urandom(128)
    assert len(salt) >= 32
    key, iv = salt[0:16], salt[16:32]
    stream_off = SIG_OFF + 0x100
    body = pt[stream_off:]
    if pad_kind == "none":
        # TP-Link uses no CBC padding: the plaintext stream is 16-aligned by
        # construction (zero-padded tail region). Match that.
        rem = len(body) % 16
        if rem:
            body = body + b"\x00" * (16 - rem)
    else:
        padlen = 16 - (len(body) % 16)
        if pad_kind == "zeros" and padlen == 16:
            padlen = 0
        body = body + (bytes([padlen]) * padlen if pad_kind == "pkcs7" else b"\x00" * padlen)
    ct = aes_cbc_encrypt(body, key, iv)
    file = bytearray(pt[:stream_off] + ct)
    file[SIG_OFF:SIG_OFF + 0x100] = b"\x00" * 0x100
    file[0x00:0x04] = struct.pack(">I", len(file))
    file[0x04:0x14] = md5_rule(bytes(pt), SIG_OFF, 0x100)  # digest over PLAINTEXT
    privkey = serialization.load_pem_private_key(privkey_pem, password=None)
    sig = pss_sign_manual(bytes(file[PRE:]), privkey, salt)
    file[SIG_OFF:SIG_OFF + 0x100] = sig
    return bytes(file), salt


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    mode = sys.argv[1]
    nm = Path("nvrammanager")

    if mode == "inspect":
        params = rsa_params_from_pem(sys.argv[3]) if len(sys.argv) > 3 else (None, None)
        c = Container(Path(sys.argv[2]).read_bytes(), *params)
        print(c.report())
        # cross-check the hardcoded fleet key against nvrammanager's blob
        # (optional: the binary lives at a machine-specific path; skip
        # gracefully when it is not there — a clean machine has no
        # extracted rootfs tree)
        if not nm.exists():
            print("fleet-blob cross-check skipped (no nvrammanager at %s;"
                  " pass one as patch-nm's 5th arg or ignore)" % nm)
        else:
            blobs = extract_key_blobs(nm)
            for bitlen, (_off, b64) in sorted(blobs.items()):
                n, e, bl, _hdr = parse_blob(b64)
                if bitlen == 2048:
                    print(f"fleet blob 2048: n matches hardcoded: {n == TP_RSA2048_N}, "
                          f"e={e}, bitlen={bl}")
    elif mode == "roundtrip":
        params = rsa_params_from_pem(sys.argv[3]) if len(sys.argv) > 3 else (None, None)
        c = Container(Path(sys.argv[2]).read_bytes(), *params)
        print(c.report())
        print()
        print(roundtrip(c))
    elif mode == "decrypt":
        params = rsa_params_from_pem(sys.argv[4]) if len(sys.argv) > 4 else (None, None)
        c = Container(Path(sys.argv[2]).read_bytes(), *params)
        if not c.plaintext:
            print("no plaintext (framing unresolved)")
            return 1
        Path(sys.argv[3]).write_bytes(c.plaintext)
        print(f"wrote {sys.argv[3]} ({len(c.plaintext):,} bytes, framing={c.framing})")
    elif mode == "genkey":
        bitlen = int(sys.argv[2]) if len(sys.argv) > 2 else 2048
        pem_path = sys.argv[3] if len(sys.argv) > 3 else f"deco_custom_{bitlen}.pem"
        pem, b64 = gen_key(bitlen, pem_path)
        print(f"key: {pem_path}")
        print(f"blob ({len(b64)} b64 chars):")
        print(b64)
    elif mode == "patch-nm":
        b64_2048 = sys.argv[2] if len(sys.argv) > 2 else None
        b64_1024 = sys.argv[3] if len(sys.argv) > 3 else None
        out = sys.argv[4] if len(sys.argv) > 4 else "nvrammanager_patched"
        nm_path = Path(sys.argv[5]) if len(sys.argv) > 5 else nm
        bits = patch_nm(nm_path, out, b64_2048, b64_1024)
        print(f"patched {nm_path} -> {out} (blobs: {bits})")
    elif mode == "sign":
        src = Path(sys.argv[2])
        pem = Path(sys.argv[3]).read_bytes()
        out = Path(sys.argv[4]) if len(sys.argv) > 4 else src.with_suffix(".custom.bin")
        pt = src.read_bytes()
        blob, salt = build_custom_v200(pt, pem)
        out.write_bytes(blob)
        print(f"wrote {out} ({len(blob):,} bytes, salt={salt.hex()})")
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

