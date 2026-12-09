# Evidence — acquisition and hashes

The facts behind the guide: where the stock firmware comes from, and
the hashes of everything the work produced. Hashes let you verify your
own downloads and binaries match the verified ones.

## Acquisition

Stock firmware from the
[TP-Link Nordic EU V1 firmware page](https://www.tp-link.com/nordic/support/download/deco-xe75/v1/#Firmware)
(keep the vendor file names). Extract the archive with `7z` or
`unzip`; the firmware `.bin` is inside.

## Stock images (verified)

| Archive | Size (bytes) | SHA-256 |
|---|---|---|
| `deco-xe75-eu-v1-1.5.1.zip` | 36,171,338 | `560a8174550e718d1c7bead871ffcef1599f97891242cf51ead7ddb8c65a4b56` |
| — firmware image inside (1.5.1 Build 26090212 Rel. 23251) | 35,687,616 | `113d595bc14ef2a3651c0b0e3cea3020cc90251700df62dee68cd44fc8b849c2` |
| `deco-xe75-38336-firmware.zip` (1.4.3) | 35,261,613 | `cb84b5aa310b06ec0a24ac5b186e9851221ebc39991e62d7800343a3a497dd8f` |
| — squashfs inside 1.4.3 | 30,643,592 | `f03113f090d8e2161ffbb70b2dfc5b850299efe0da99c293f75dc96783ad75bb` |

The 1.5.1 image hash is the one REPRODUCE.md §5 tells you to verify
before building.

## nvrammanager binaries

Both 106,140 bytes — the patch swaps the embedded key blob, the size
does not change.

| Variant | SHA-256 | md5 |
|---|---|---|
| stock (extracted from the stock rootfs) | `9a80107d0ca4532527c47679f8a7e2d5f8af1d67652c813d106b200738a69a9a` | — |
| patched (custom key; what custom images run) | `d7506e10abdaa05605e7c883974d067b2d78827cf6279e5e7e9fb87065282512` | `947ce7aa1f5667e8bd763f70ba4063c5` |

**The trap:** a file extracted at `usr/bin/nvrammanager` is the STOCK
copy regardless of where you put it — the patched binary is whatever
`patch-nm` produced. On a running device, `md5sum /usr/bin/nvrammanager`
tells you which nm the boot is using, and the trust matrix decides
which binary to run from `/tmp` for a cross-flash.

(The patched hash above is from the authors' verified build with their
key; **your** patched nm will have a different hash — same size, your
blob inside.)

## Custom build images (the authors' history)

Rebuilt by `tools/deco_fw_build.py` from the stock 1.5.1 base:

| File | Size (bytes) | SHA-256 | Note |
|---|---|---|---|
| `XE75-custom-v2g.bin` | 35,687,952 | `114edc19b846887f185b8f3b5090a299a25a6ba8220972bf7aeef889ca731ba16` | bug-4 fix; flash failed on bug 5 (336 unknown bytes), U-Boot fell back |
| `XE75-custom-v2h.bin` | 35,687,616 | `3f4697d7cacb12b99f29f0c550c2c0eacbb29e70ff5b9f8ec875874bd681f114` | all five fixes; stock size exactly |
| `XE75-custom-v3.3.bin` | 31,538,368 | `ee1ee2000396d9e0bd4adec7af037caf9a92076239afdba94dcd19c92b35959f` | trimmed + extra tools; dry-run verified + flashed 2026-12-06; re-flashed in the rollback drill 2026-12-08 |

## Extra network tools (in the v3.3 image)

The three tools from Appendix A, bundled into the image. The build
tool lives in the authors' workshop; the versions below are what it
used:

| Binary | Size (bytes) | SHA-256 | Source |
|---|---|---|---|
| `iperf3` | 227,952 | `cccfc81895d9dea2f6626f6738e156bed6e0de34b3c581826faec4d1988823f0` | iperf-3.22.1 (es.net) |
| `ethtool` | 834,248 | `f26dc4bf27177f98dbeb6f5b4212c2dd13a8670996ce5eed5af477aad95f6f22` | ethtool-7.2 (kernel.org) |
| `drill` | 3,354,948 | `b02d919d301566d70dfc09140743edcc0c21b14f5a1d905acfcfe5ab13b48f15` | ldns-1.9.2 (nlnetlabs.nl) |

## What is NOT here

Vendor blobs, custom firmware images, keys and device screenshots all
stay out of this repo by design: the recipe publishes the method and
the tools, you build your own images with your own keys.