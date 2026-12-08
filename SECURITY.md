# Security policy

## Scope and intended use

This repository is a **recipe**: documentation and tools for owners of
a TP-Link Deco XE75 (EU V1, stock 1.5.1) to understand their device's
firmware verification, build their own signed custom firmware, and flash
it with a documented rollback path. It publishes method and tools —
**not firmware binaries**.

Everything here applies **only to mesh hardware you own, on a network
you control**. The device-side operations ride a debug root channel
(`tmpsvr`, TCP 20001 — see CREDITS.md) that grants full root on the
Deco. Use it only on your own devices.

## Trust model

- **Your key, your device.** Custom images are signed with an RSA key
  you generate. The stock `nvrammanager` will not accept them; the
  recipe's patched copy (run from `/tmp`, shipped inside your built
  image) verifies your key instead. Nobody else's trust is involved —
  and nobody else's signature is accepted by your build either.
- **The private key is a password.** If it leaks, anyone can build
  images your device accepts. Keep it out of repositories, backups of
  backups and screenshots. This repo `.gitignore`s `*.pem` by design.
- **Root channel credentials.** Device access uses the TP-Link ID
  account password (or an installed root key). Treat both as device
  secrets; the console tooling keeps them in ignored local files.

## Risk

- Flashing custom firmware voids any warranty posture and can brick a
  device if interrupted or misapplied. The dual-bank layout is a
  fallback, not a guarantee: a flash writes the *inactive* bank, an
  invalid image never becomes bootable, and U-Boot falls back — but an
  image that boots and misbehaves, or an interrupted write, is on the
  operator. The guide's rollback section is mandatory reading, not
  optional.
- A flash takes the radios down for minutes; attached clients drop.
- Once per recorded history, a post-flash boot did not come up on its
  own and needed a power cycle. Plan for physical access to the device.

## No responsibility

The authors and contributors take **no responsibility** for any
consequence of using this repository: bricked or damaged devices, lost
data, disrupted networks, voided warranties, legal trouble, or
anything else. The material is provided "as is", without warranty of
any kind (see [LICENSE](LICENSE)). You are solely responsible for
every command you run, on hardware you own, at your own risk. Nothing
in this repository makes the process safe; it documents the failure
modes the authors observed — which may not behave the same way on
your device.

## Reporting

Open a public issue for documentation gaps. For anything that touches
the flash chain or key handling, prefer private contact with the
maintainer first — details of the verification bypass should not be
amplified in public threads beyond what the recipe already states.