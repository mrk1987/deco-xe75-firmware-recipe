# The root channel — tmpsvr on TCP 20001

How device-side commands reach the Deco, and what can go wrong. This
recipe builds on a **public disclosure**, it did not discover the
channel: the root file-write path of the Deco `tmpsvr` debug interface
was disclosed by **CPlusPlus17** (see CREDITS.md and the public
`deco-filepush-disclosure`).

## What it is

- An SSH-forwarding debug interface (`tmpsvr`) listening on **TCP
  20001** on every mesh unit.
- Authentication: SSH username = `SHA1(exact owner email)`, password =
  the **TP-Link ID account password** (not the local web admin
  password). All units of a mesh share the account.
- Once authenticated, TMPv2 opcodes give root file access:
  - `0xC456` — write any file as root
  - `0x00F0` — read any file as root
  - `0xC505` — `tty2tcp` command injection. **Validated and rejected
    on 1.5.1**; on that build, exec still works via the LuCI route
    cache (`/tmp/luci-indexcache` + `/cgi-bin/luci/admin`), verified
    as root.

## Firmware compatibility

| Build | Result |
|---|---|
| 1.4.3 Build 38336 | Verified: `0xC456` write, `0x00F0` read, `0xC505` exec |
| 1.5.0 (public disclosure) | Same opcodes reported |
| 1.5.1 Build 26090212 Rel. 23251 | Read + write work; **exec validated and rejected**; LuCI-route-cache exec fallback |

If a unit is missing a handler, a self-test reports what failed. A
failed exec test does not remove an installed key; a failed write
means nothing was changed.

## Getting a persistent root key (optional but recommended)

Dropbear accepts SSH public keys and `/etc/dropbear/` is on the
upgrade-preserve list, so one privileged action plants a permanent key:

1. Read the existing `/etc/dropbear/authorized_keys` as root; back it
   up.
2. **Append** your dedicated public key — never replace the file (the
   vendor key stays).
3. Read it back and verify the original content is still a prefix.
4. Verify key auth works (the key is for TCP forwarding; tooling
   handles the tunnel).

The operation is idempotent: a unit whose key is already installed
reports so and is not modified. Rollback = restore the saved file
(requires the TP-Link password; the key may be the thing being
removed).

## Failure modes (all observed)

- **Refused forwarding after a reboot** — the debug path resets;
  reconnect and re-authenticate. The SSH host key can change on every
  boot (TOFU re-pin each time).
- **`tmpsvr` code 12 refusals = ENOMEM** under mesh-hub memory
  pressure — transient. Back off and retry later; do not hammer.
- **Serialized CGI**: heavy device-side operations (e.g. a big file
  push) can block the vendor's uhttpd CGI for the duration — probes
  running concurrently may time out. Sequence heavy operations.
- **The channel can die mid-command** during a flash — that is
  expected (the flash takes the radios down); the device continues on
  its own. Always launch flashes detached (REPRODUCE.md §10).

## Security rules

- **Only on devices you own.** This is a debug interface; treat the
  TP-Link ID credentials and any root key as root secrets.
- Do not expose TCP 20001 to the internet; keep the TP-Link ID password
  unique to this device fleet.
- A passwordless root key is exactly that: protect it, never commit
  it, never reuse it outside your own Decos.
- The tooling never writes the password to disk; reports and logs must
  not contain it.

## Tooling

This repo ships the builder and container tools only. Device-access
tooling lives elsewhere: the companion console (**DecoDash**, public
repo) drives the same channel for monitoring and control, and the
public `deco-filepush-disclosure` documents the opcodes. The protocol
above is what matters for the flash loop.