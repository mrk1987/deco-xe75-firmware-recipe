# examples/mods-minimal

The smallest useful mods tree: a version marker, a boot-time re-run hook,
and a placeholder for your root key. Copy it, then:

1. **Your nvrammanager.** The device verifies images with
   `usr/bin/nvrammanager` baked into the image. The one in a stock
   rootfs only accepts TP-Link-signed images. Generate your key
   (`tools/deco_fw_repack.py genkey 2048 your.pem`), extract the stock
   binary from the stock rootfs, patch it
   (`tools/deco_fw_repack.py patch-nm your.pem "" nvrammanager_patched
   stock-nvrammanager`), and place it as
   `usr/bin/nvrammanager` in this tree.
   **Trap:** the file you extract is the STOCK binary — patching is what
   makes it accept your images. A tree that ships the stock copy builds
   fine and then rejects your own images on the next flash.
2. **Your root key.** Replace the placeholder in
   `etc/dropbear/authorized_keys` with your own public key (or leave it
   out and push keys at runtime — but then they die at reboot; the
   factory tree is what survives).
3. Build: `python3 tools/deco_fw_build.py build stock.bin
   examples/mods-minimal out.bin --ct local --key your.pem`.

Everything here is generic on purpose: no device names, no keys, no
homelab anything.