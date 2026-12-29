#!/usr/bin/env bash
# Prepare a fresh Linux box (root, /dev/kvm) for recluse:
#   - official Firecracker v1.19.0 release, pinned sha256
#   - pinned official Firecracker CI kernel and Ubuntu 24.04 rootfs, both
#     sha256 verified, converted to ext4 with the recluse guest agent, systemd
#     unit and fixture project installed
#   - the Rust `recluse` binary built from this repository
# Safe to re-run: existing downloads are verified against their pinned hashes
# and re-fetched if corrupt; the Rust binary and rootfs image are rebuilt only
# when needed (the Rust binary is always rebuilt from the repository).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
ASSETS="${RECLUSE_ASSETS:-/opt/recluse}"
BIN="$ASSETS/bin"
BASE="$ASSETS/base"
SRC="$ASSETS/src"
ARCH=x86_64

# Pinned official inputs (do not resolve "latest" dynamically).
FC_VER=v1.19.0
FC_URL="https://github.com/firecracker-microvm/firecracker/releases/download/$FC_VER/firecracker-$FC_VER-$ARCH.tgz"
FC_SHA=400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a
S3="https://s3.amazonaws.com/spec.ccfc.min"
CI_PREFIX="firecracker-ci/20261223-b7cee793f541-0/x86_64"
KERNEL_NAME="vmlinux-6.18.65"
KERNEL_SHA=bb7efee17a28f5b360fc7e60f25e5cc74b0cf12106e6aee05e9b6193b9028569
ROOTFS_NAME="ubuntu-24.04.squashfs"
ROOTFS_SHA=8176fc807d512b90380c822462141a04f87177c2d6ffb450a6c7805a4f09a06c

NODE_VER=v26.15.1
NODE_URL="https://nodejs.org/dist/$NODE_VER/node-$NODE_VER-linux-x64.tar.xz"
NODE_SHA=382e7f8a496c242fcfa2063d23d7904cb5b0629a6cb059e26548f047511e41ae
LIBATOMIC_VER="14.2.0-4ubuntu2~24.04.2"
LIBATOMIC_URL="https://archive.ubuntu.com/ubuntu/pool/main/g/gcc-14/libatomic1_14.2.0-4ubuntu2~24.04.2_amd64.deb"
LIBATOMIC_SHA="a03c174318368723a3fe1d0425af58f823e87faf8a34570f098c18314317adf3"
ROOTFS_VER="v4-node${NODE_VER#v}-net1"

TMPDIRS=""
TMPFILES=""
new_tmpdir() {
  local d
  d=$(mktemp -d)
  TMPDIRS="$TMPDIRS $d"
  echo "$d"
}
cleanup() {
  local d f
  for d in $TMPDIRS; do rm -rf "$d"; done
  for f in $TMPFILES; do rm -f "$f"; done
}
trap cleanup EXIT

sha256_of() {
  sha256sum "$1" | awk '{print $1}'
}

download_verified() {
  local url="$1" dest="$2" want="$3" tmp actual
  tmp="${dest}.part.$$"
  TMPFILES="$TMPFILES $tmp"
  rm -f "$tmp"
  curl -fsSL -o "$tmp" "$url"
  actual=$(sha256_of "$tmp")
  if [ "$actual" != "$want" ]; then
    echo "setup: checksum mismatch for $url" >&2
    echo "  expected $want" >&2
    echo "  got      $actual" >&2
    rm -f "$tmp"
    exit 1
  fi
  mv -f "$tmp" "$dest"
}

find_prereq() {
  local missing=()
  for c in curl tar unsquashfs mkfs.ext4 truncate python3 cargo rustc dmsetup losetup dd sha256sum iptables conntrack xz-utils; do
    if [ "$c" = xz-utils ] && command -v xz >/dev/null 2>&1; then continue; fi
    command -v "$c" >/dev/null 2>&1 || missing+=("$c")
  done
  echo "${missing[*]}"
}

if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    exec sudo -n env RECLUSE_ASSETS="$ASSETS" bash "$0" "$@"
  fi
  echo "recluse setup: must run as root (or with passwordless sudo)" >&2
  exit 1
fi

T_START=$(date +%s%3N)
PHASE_START=$T_START
phase() {
  local now
  now=$(date +%s%3N)
  echo "setup-phase $1 $((now - PHASE_START))"
  PHASE_START=$now
}

mkdir -p "$BIN" "$BASE" "$ASSETS/cache"

# --- prerequisites -----------------------------------------------------------
missing=$(find_prereq)
if [ -n "$missing" ]; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    ca-certificates curl tar squashfs-tools e2fsprogs dmsetup util-linux \
    python3 cargo rustc iptables conntrack xz-utils >/dev/null
fi
phase apt

# --- Firecracker official release v1.19.0, pinned sha256 ---------------------
if [ ! -x "$BIN/firecracker" ] || [ ! -x "$BIN/jailer" ] || [ ! -x "$BIN/snapshot-editor" ]; then
  tgz="$ASSETS/cache/firecracker-$FC_VER-$ARCH.tgz"
  if [ ! -f "$tgz" ] || [ "$(sha256_of "$tgz")" != "$FC_SHA" ]; then
    echo "fetching pinned $FC_URL"
    download_verified "$FC_URL" "$tgz" "$FC_SHA"
  else
    echo "cached firecracker-$FC_VER-$ARCH.tgz: sha256 OK (pinned)"
  fi
  tmp=$(new_tmpdir)
  tar -xzf "$tgz" -C "$tmp"
  install -m 0755 "$tmp/release-$FC_VER-$ARCH/firecracker-$FC_VER-$ARCH" "$BIN/firecracker"
  install -m 0755 "$tmp/release-$FC_VER-$ARCH/jailer-$FC_VER-$ARCH" "$BIN/jailer"
  install -m 0755 "$tmp/release-$FC_VER-$ARCH/snapshot-editor-$FC_VER-$ARCH" "$BIN/snapshot-editor"
  rm -rf "$tmp"
  echo "firecracker-$FC_VER-$ARCH.tgz: sha256 OK (pinned), installed"
fi
"$BIN/firecracker" --version | head -1
phase firecracker

# --- Pinned Firecracker CI kernel + Ubuntu 24.04 rootfs ----------------------
echo "kernel: $CI_PREFIX/$KERNEL_NAME (sha256 pinned)"
echo "rootfs: $CI_PREFIX/$ROOTFS_NAME (sha256 pinned)"
if [ ! -f "$BASE/vmlinux" ] || [ "$(sha256_of "$BASE/vmlinux")" != "$KERNEL_SHA" ]; then
  echo "fetching pinned kernel $CI_PREFIX/$KERNEL_NAME"
  download_verified "$S3/$CI_PREFIX/$KERNEL_NAME" "$BASE/vmlinux" "$KERNEL_SHA"
else
  echo "kernel vmlinux: sha256 OK (pinned)"
fi
stamp="$BASE/rootfs-ready.ext4.stamp"
if [ ! -f "$BASE/rootfs-ready.ext4" ] || [ ! -f "$stamp" ] || [ "$(cat "$stamp")" != "$ROOTFS_VER" ]; then
  rm -f "$stamp"
  node_tgz="$ASSETS/cache/node-$NODE_VER-linux-x64.tar.xz"
  if [ ! -f "$node_tgz" ] || [ "$(sha256_of "$node_tgz")" != "$NODE_SHA" ]; then
    download_verified "$NODE_URL" "$node_tgz" "$NODE_SHA"
  fi
  deb="$ASSETS/cache/libatomic1_$LIBATOMIC_VER.deb"
  if [ ! -f "$deb" ] || [ "$(sha256_of "$deb")" != "$LIBATOMIC_SHA" ]; then
    download_verified "$LIBATOMIC_URL" "$deb" "$LIBATOMIC_SHA"
  fi
  sq="$ASSETS/cache/rootfs.squashfs"
  if [ ! -f "$sq" ] || [ "$(sha256_of "$sq")" != "$ROOTFS_SHA" ]; then
    echo "fetching pinned rootfs $CI_PREFIX/$ROOTFS_NAME"
    download_verified "$S3/$CI_PREFIX/$ROOTFS_NAME" "$sq" "$ROOTFS_SHA"
  else
    echo "cached ubuntu-24.04.squashfs: sha256 OK (pinned)"
  fi
  tmp=$(new_tmpdir)
  unsquashfs -q -d "$tmp/root" "$sq"
  dpkg-deb -x "$deb" "$tmp/root"
  # The kernel ip= argument already configures eth0.
  find "$tmp/root/etc/systemd" -name 'fcnet.service' -delete
  rm -f "$tmp/root/usr/local/bin/fcnet-setup.sh"
  mkdir -p "$tmp/root/usr/local"
  tar -xJf "$node_tgz" -C "$tmp/root/usr/local" --strip-components=1 \
    "node-$NODE_VER-linux-x64"/{bin,lib,include,share}
  rm -f "$tmp/root/etc/resolv.conf"
  printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$tmp/root/etc/resolv.conf"
  chmod 0644 "$tmp/root/etc/resolv.conf"
  install -m 0755 "$REPO/guest/recluse-agent.py" "$tmp/root/usr/local/sbin/recluse-agent"
  mkdir -p "$tmp/root/etc/systemd/system/multi-user.target.wants"
  cat > "$tmp/root/etc/systemd/system/recluse-agent.service" <<'EOF'
[Unit]
Description=recluse guest agent (vsock command channel)
After=local-fs.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/sbin/recluse-agent
Restart=always
RestartSec=0.2

[Install]
WantedBy=multi-user.target
EOF
  ln -sf /etc/systemd/system/recluse-agent.service \
    "$tmp/root/etc/systemd/system/multi-user.target.wants/recluse-agent.service"
  mkdir -p "$tmp/root/root/project"
  cp "$REPO/guest/project/app.py" "$REPO/guest/project/test_app.py" \
     "$REPO/guest/project/README.md" "$tmp/root/root/project/"
  python3 - "$tmp/root/root/project/data.bin" <<'PY'
import hashlib, sys
buf = bytearray()
i = 0
while len(buf) < 8 << 20:
    buf += hashlib.sha256(str(i).encode()).digest()
    i += 1
open(sys.argv[1], "wb").write(bytes(buf[: 8 << 20]))
PY
  chown -R 0:0 "$tmp/root"
  truncate -s 2G "$BASE/rootfs-ready.ext4.new"
  mkfs.ext4 -q -d "$tmp/root" -F "$BASE/rootfs-ready.ext4.new"
  mv -f "$BASE/rootfs-ready.ext4.new" "$BASE/rootfs-ready.ext4"
  printf '%s\n' "$ROOTFS_VER" > "$stamp"
  rm -rf "$tmp"
fi
ls -lh "$BASE"
phase rootfs

# --- Build recluse (Rust, no external crates) ---------------------------------
rm -rf "$SRC"
mkdir -p "$SRC"
cp -a "$REPO/Cargo.toml" "$REPO/src" "$SRC/"
( cd "$SRC" && CARGO_TARGET_DIR="$SRC/target" cargo build --release --offline )
install -m 0755 "$SRC/target/release/recluse" "$BIN/recluse"
ln -sf "$BIN/recluse" /usr/local/bin/recluse
phase rust

T_END=$(date +%s%3N)
echo "setup-total $((T_END - T_START))"
echo "recluse setup done: $BIN/recluse"
