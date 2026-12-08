# Credits

This recipe stands on earlier work by others. It publishes **method and
tools**, not firmware binaries — the stock images belong to TP-Link and
are downloaded by the user from TP-Link's own support pages.

## The root route (device access)

Flashing and device-side operations ride a root channel over the Deco's
**`tmpsvr` debug path on TCP port 20001**. The discovery and public
disclosure of that file-write-to-root path is the work of:

- **CPlusPlus17** — [`deco-filepush-disclosure`](https://github.com/CPlusPlus17/deco-filepush-disclosure),
  the 2026 disclosure and proof-of-concept for the `tmpsvr` root
  file-write path. This recipe relies on that route; the PoC itself is
  not vendored here.

## Container format reference

- **Matthias Schiffer** — [`tplink-safeloader`](https://github.com/openwrt/firmware-utils/blob/master/src/tplink-safeloader.c)
  (BSD-2-Clause, © 2014; part of OpenWrt's firmware-utils), the image
  generation tool for TP-Link SafeLoader devices. Its published
  knowledge of the SafeLoader framing — including the same 16-byte MD5
  salt the tools in this repo use — informed the container work. The
  tool is **not vendored**; it stays where it is, upstream.

## Firmware

- **TP-Link** — the stock Deco XE75 firmware (downloaded by the user
  from TP-Link's support pages; hashes recorded in the guide for
  verification). All firmware copyrights remain TP-Link's.

## Libraries and tools used by the recipe

- **cryptography** (Python) — RSA/AES primitives for key generation,
  image signing and the patched-nm blob work.
- **squashfs-tools 4.6.1** — `unsquashfs` / `mksquashfs` (version-
  specific behaviour is documented in the guide; newer/older versions
  differ in flags and defaults).
- **capstone** — used only for the reverse-engineering notes behind the
  verification-architecture doc.
- **musl cross-toolchain**, **iperf3**, **ethtool**, **ldns** — the
  optional on-device diagnostics kit (Appendix A), with pinned source
  versions recorded in the tool manifest.

Everything else in this repository is original work, released under the
MIT license in `LICENSE`.