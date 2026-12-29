#!/usr/bin/env bash
# One script from a fresh Linux box (root, /dev/kvm) to a verified undo demo.
# Runs scripts/setup.sh (downloads, rootfs image, Rust build) and then the
# end-to-end acceptance tests in scripts/demo.py.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    exec sudo -n env RECLUSE_BIN="${RECLUSE_BIN:-}" RECLUSE_SKIP_SETUP="${RECLUSE_SKIP_SETUP:-}" \
      bash "$0" "$@"
  fi
  echo "recluse demo: must run as root (or with passwordless sudo)" >&2
  exit 1
fi
if [ "${RECLUSE_SKIP_SETUP:-0}" != "1" ]; then
  bash "$REPO/scripts/setup.sh"
fi
exec python3 "$REPO/scripts/demo.py" "$@"
