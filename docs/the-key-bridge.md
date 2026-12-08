# The custom-key bridge

The verification keys live in nvrammanager's own `.data` (read-only
squashfs rootfs). TP-Link's private key is not published, so a stock
device cannot accept a foreign signature — **unless the verification
key is swapped**:

1. **Generate your own RSA keypair** (2048; a 1024 key only matters if
   you ever need v100 images — the builder works with 2048).
   `tools/deco_fw_repack.py genkey 2048 your.pem`.
2. **Patch nvrammanager**: rebuild the base64 blob **text** in a copy
   of nvrammanager with your modulus (TP-Link header bytes kept; same
   length → in-place). The blob is base64 *text* in `.data` — patching
   raw bytes at offset+20 corrupts it (that was the first failed
   attempt). `tools/deco_fw_repack.py patch-nm your.pem "" nmp
   stock-nvrammanager`.
3. **Run the patched copy from `/tmp`** (tmpfs, writable; `/` is read
   only): `/tmp/nmp -c custom.bin`, then `-u`.
4. **Sign the custom image with your private key.** Manual PSS signing
   is required: the salt must appear both inside `M'` (the hashed
   message) and embedded in `em`; a crypto library's stock sign
   generates its own random salt and breaks the verifier's `H' == h`
   check. The builder's signer does it by hand:
   `em = maskedDB || h || 0xBC`, `h = SHA256(00*8 || SHA256(data) ||
   salt)`, signature stored little-endian.
   **`em < n` is required:** the verifier computes `em' = s^e mod n =
   em mod n`; when `em >= n` that reduction scrambles the `0xBC`
   trailer and PSS verify fails (`RSA PSS Verify Error 1!`). `em[0]`
   comes from MGF1 and is uniform, so roughly 42% of random salts give
   `em >= n` for this modulus — a latent landmine. The signer appends
   a 4-byte big-endian counter to the salt and rejection-samples until
   `em < n`; the counter rides at the END so `salt[0:32]` (the AES
   key/IV the device recovers) is unchanged.
5. **The chain becomes self-sustaining**: the flashed image carries the
   patched nvrammanager, so the custom system keeps verifying your key
   once an image with the patched binary is flashed.

## On-device proof (four-way check battery)

Verified on a spare unit, 2026-12-06:

| # | nvrammanager blob | image signature | result |
|---|---|---|---|
| 1 | TP-Link | TP-Link | `rsa2048 verify ok!` + `check firmware file success!` |
| 2 | yours | TP-Link | `RSA PSS Verify Error 1!` |
| 3 | TP-Link | yours | `RSA PSS Verify Error 1!` |
| 4 | **yours** | **yours** | **`md5 verify ok!` + `chekc firmware file success!`** |

(The vendor typo "chekc" is in the success path; test 4 also confirms
the plaintext digest rule on-device.)

## The trust matrix — the bridge is NOT additive

Drill-proven: the patched nvrammanager accepts **only** your
custom-signed images; the stock one accepts **only** TP-Link-signed
images. There is no binary that accepts both.

| running binary | stock-signed image | your-signed image |
|---|---|---|
| stock nvrammanager | ok | `RSA PSS Verify Error 1!` |
| your patched nm | `RSA PSS Verify Error 1!` | ok |

Consequence for rollback: cross-flashing (e.g. restoring stock from a
custom boot) means running the *other* binary from `/tmp`. Mixing them
up wastes a flash cycle — or worse. `docs/rollback-drill.md` records
the drill; REPRODUCE.md §11 is the procedure.