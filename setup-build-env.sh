#!/bin/sh
# setup-build-env.sh — prepare a Debian box for the Deco XE75 firmware
# builder (REPRODUCE.md §4). Works on any apt-based Debian/Ubuntu,
# including WSL2 — your own computer is enough.
#
# Usage:  sh setup-build-env.sh        (as root)
# Verified on Debian 13 (trixie), 2026-12-08, clean-room rehearsal.
# Idempotent: safe to re-run.
set -eu

echo "== Deco XE75 build environment =="

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root (apt needs it)" >&2
    exit 1
fi

# --- 1. packages ----------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-cryptography squashfs-tools

# optional: vendor-archive extraction + remote --ct builds
apt-get install -y -qq p7zip-full unzip openssh-client 2>/dev/null || \
    echo "note: p7zip/unzip/openssh-client unavailable — needed only for" \
         "archive extraction and --ct <remote-host> builds"

# --- 2. self-check ---------------------------------------------------------
fail=0

echo "-- python3"
python3 --version 2>&1 || fail=1

echo "-- cryptography"
python3 -c "import cryptography; print('  cryptography', cryptography.__version__)" \
    || fail=1

echo "-- squashfs-tools"
if command -v mksquashfs >/dev/null 2>&1; then
    sqver=$(mksquashfs -version 2>&1 | head -1)
    echo "  $sqver"
    case "$sqver" in
        *4.6.1*)
            echo "  version OK — the builder is verified against 4.6.1" ;;
        *)
            echo "  WARNING: the builder is verified against squashfs-tools"
            echo "  4.6.1 only; other versions differ in flags/defaults"
            echo "  (REPRODUCE.md §4). Debian 13 ships 4.6.1-1 — on anything"
            echo "  else, expect to debug." ;;
    esac
else
    echo "  FAIL: mksquashfs not found" >&2
    fail=1
fi

echo "-- mksquashfs flag check (-comp xz -b 131072)"
tmpd=$(mktemp -d)
mkdir -p "$tmpd/src"
echo probe > "$tmpd/src/probe"
if mksquashfs "$tmpd/src" "$tmpd/probe.sq" -comp xz -b 131072 >/dev/null 2>&1 \
   && unsquashfs -s "$tmpd/probe.sq" >/dev/null 2>&1; then
    echo "  OK"
else
    echo "  FAIL: -comp xz -b 131072 did not work on this box" >&2
    fail=1
fi
rm -rf "$tmpd"

echo "-- ssh/scp (only needed for --ct <remote-host>; not for --ct local)"
if command -v ssh >/dev/null 2>&1 && command -v scp >/dev/null 2>&1; then
    echo "  present"
else
    echo "  missing (fine for --ct local; install openssh-client for remote builds)"
fi

if [ "$fail" -eq 0 ]; then
    echo "== setup OK — ready to build =="
else
    echo "== setup FAILED — see above ==" >&2
    exit 1
fi