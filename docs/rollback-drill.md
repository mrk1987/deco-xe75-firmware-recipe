# Rollback drill — the record

The drill that proved both flash directions and the trust-matrix
behaviour, run 2026-12-08 on a spare XE75 (EU V1, 1.5.1). REPRODUCE.md
§11 is the procedure; this is the evidence record behind it.

## Starting point

Pre-drill banks: bank 1 = the current custom build (active), bank 2 =
an older custom build — custom/custom, **no stock safety net**. Goal:
land on `{active: custom, fallback: stock}`, both valid.

## Phase 1 — stock flash from a custom boot

The patched nvrammanager rejects TP-Link-signed images (trust matrix —
the bridge is NOT additive), so the **stock** nm binary (extracted
from the stock rootfs) was served over HTTP into `/tmp` and run from
there:

- `-c` → `rsa2048 verify ok!` + `check firmware file success!`
- The stock image was sha256-verified on-device before flashing
  (matches the evidence record).
- Detached launch, the proven pattern:
  `( /tmp/nm_stock -u /tmp/stock.bin > /data/drill-stock.log 2>&1 & )`

Recovery: ~2.5 min offline — no hang. Stock boot verified:
`root=/dev/ubiblock0_6`, `wr_metadata: committed 2 valid 1,2` +
`Boot image state set.`, stock nm running (hash matches evidence), no
custom motd, mesh rejoined.

## Phase 2 — custom reflash from the stock boot

The stock nm rejects custom images, so the **patched** nm (the binary
the custom boot runs) was served into `/tmp`:

- `-c` → `rsa2048 verify ok!` + `check firmware file success!`
- Detached `-u` → `/data/drill-v33.log`. Recovery ~2.5 min, no hang.

Final state verified: `root=/dev/ubiblock0_4`, `committed ... valid 1,2`
+ `Boot image state set.`, patched nm running, custom banner present,
mesh rejoined. End state: `{active: custom, fallback: stock}`, one of
each, both valid.

## Corroboration

An external monitor logged two offline windows matching the two
reboots (one partial record mid-boot: TCP up, root channel not yet
ready), and the final record clean. The build machine's HTTP log shows
all four downloads answered. Device-side flash logs persist in
`/data/` (UBIFS survives the reboot).

## Lessons

1. **Cross-flashing always needs the *other* nm binary run from
   `/tmp`** — the running nm verifies only its own key family.
2. Two nvrammanager files can live side by side: the one extracted
   from the rootfs at `usr/bin/nvrammanager` is a **STOCK** copy; the
   real patched binary is whatever `patch-nm` produced. Hashes in
   `evidence.md` tell you which is which — and `md5sum
   /usr/bin/nvrammanager` on a running device tells you which nm the
   boot is using.
3. The dropbear host key can change on every boot — probes re-pin TOFU
   each time.
4. A stock boot runs vendor-default daemons; any taming lives in the
   custom factory tree.
5. The **reset button was deliberately not exercised**: a factory
   reset on a mesh satellite can orphan it (app re-provisioning
   needed).
6. **Bank consumption**: a flash always writes the INACTIVE bank. From
   the drill's end state the phases are self-preserving (flashing
   stock rewrites the stock bank; flashing custom from a stock boot
   rewrites the custom bank) — but flashing custom **from a custom
   boot** would consume the stock bank. Check `root=` in
   `/proc/cmdline` before every flash (bank 1 = `0_4`, bank 2 =
   `0_6`).