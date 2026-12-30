#!/usr/bin/env bash
# Builds what a Mac client vendors from one core revision: the static library,
# the C header with its module map, the host schema and a compatibility
# manifest. The library is built for the client's deployment target, so that
# every object in it, the bundled SQLite included, links without a version
# warning.
#
# Usage: scripts/build_mac_library.sh [OUTPUT_DIRECTORY]
#   PHI_MAC_DEPLOYMENT_TARGET  deployment target, default 14.0 (the Mac client's)
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Darwin ]]; then
  echo "This script builds the macOS library only." >&2
  exit 1
fi
deployment="${PHI_MAC_DEPLOYMENT_TARGET:-14.0}"
out="${1:-.local/host/mac}"
export MACOSX_DEPLOYMENT_TARGET="$deployment"
# Objects built for another deployment target must not be reused.
build="target/mac-$deployment"
# Keep Rust source locations for the dSYM generated when the Mac app links this library.
CARGO_TARGET_DIR="$build" \
  CARGO_PROFILE_RELEASE_DEBUG="${CARGO_PROFILE_RELEASE_DEBUG:-line-tables-only}" \
  CARGO_PROFILE_RELEASE_STRIP=none \
  cargo build --locked --release -p phi-ffi
mkdir -p "$out"
cp "$build/release/libphi_ffi.a" include/phi_core.h include/module.modulemap include/phi_host.proto "$out/"
python3 -I scripts/write_host_manifest.py "$out" "$deployment"
echo "Mac library for macOS $deployment written to $out"
