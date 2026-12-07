#!/usr/bin/env bash
# Builds what a Linux client vendors from one core revision, on Linux and for
# the architecture of the machine it runs on: the static library, the C header
# with its module map, the host schema and a compatibility manifest.
#
# The manifest's deployment target is the C library of the build machine (for
# example "glibc 2.39"): that is where the library was built and tested, not a
# minimum that anybody checked.
#
# Usage: scripts/build_linux_library.sh [OUTPUT_DIRECTORY]
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Linux ]]; then
  echo "This script builds the Linux library on Linux only." >&2
  exit 1
fi
case "$(uname -m)" in
  x86_64) architecture=x86_64 ;;
  aarch64 | arm64) architecture=arm64 ;;
  *)
    echo "Unsupported architecture $(uname -m)" >&2
    exit 1
    ;;
esac
out="${1:-.local/host/linux}"
libc="$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unknown)"
build=target/linux
CARGO_TARGET_DIR="$build" cargo build --locked --release -p phi-ffi
mkdir -p "$out"
cp "$build/release/libphi_ffi.a" include/phi_core.h include/module.modulemap include/phi_host.proto "$out/"
python3 -I scripts/write_host_manifest.py "$out" "$libc" linux "$architecture"
echo "Linux library ($architecture, $libc) written to $out"
