# Example mod: persistent WireGuard server

A ready-to-use `deco-wg` service that makes a WireGuard server on the Deco
survive reboots. The full recipe — the `/data/wg` layout, the owner
journey, the rule set, the gotchas — is in
[../../docs/wireguard-persistence.md](../../docs/wireguard-persistence.md).

## How to use it

1. Copy `usr/bin/deco-wg` into your mods tree (it lands at
   `/usr/bin/deco-wg` in the image).
2. Add one line to your mods tree's `/etc/rc.local`, before `exit 0`:

   ```sh
   [ -x /usr/bin/deco-wg ] && /usr/bin/deco-wg up >/dev/null 2>&1
   ```

3. Make sure the script is executable in the image (mode 755). The
   builder's overlay chmods the kit binaries; if you assemble the image by
   hand, `chmod +x` it.
4. Build and flash per [REPRODUCE.md](../../REPRODUCE.md). The server stays
   **off** until you configure it at runtime and run `deco-wg save` (which
   creates the `/data/wg/enabled` marker) — it never comes up on its own.

## Notes

- **LAN-first**: no internet exposure is configured or implied.
- State lives in `/data/wg` (UBIFS, survives reboots). `/etc` is RAM and is
  rebuilt from the factory tree at boot, so the script + the rc.local line
  are factory-tree mods.
- Needs the `wg` tool and the kernel wireguard module on the device (both
  present on XE75 EU V1 stock 1.5.1).
- The optional [DecoDash](https://github.com/mrk1987/decodash) console
  manages the runtime side (start the server, add peers, export client
  configs); the `deco-wg` commands work standalone without it.