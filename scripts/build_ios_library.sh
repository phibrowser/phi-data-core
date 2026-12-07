#!/usr/bin/env bash
# Builds what an iOS client vendors from one core revision: the static library
# for arm64 devices and for the arm64 simulator, each with the C header, its
# module map, the host schema and a compatibility manifest. The libraries are
# built for the client's deployment target, so that every object in them, the
# bundled SQLite included, links without a version warning.
#
# Needs the Rust targets once:
#   rustup target add aarch64-apple-ios aarch64-apple-ios-sim
#
# Usage: scripts/build_ios_library.sh [OUTPUT_DIRECTORY]
#   PHI_IOS_DEPLOYMENT_TARGET  deployment target, default 18.0 (the iOS client's)
# Writes OUTPUT_DIRECTORY/device and OUTPUT_DIRECTORY/simulator.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Darwin ]]; then
  echo "This script builds the iOS libraries on macOS only." >&2
  exit 1
fi
deployment="${PHI_IOS_DEPLOYMENT_TARGET:-18.0}"
out="${1:-.local/host/ios}"
export IPHONEOS_DEPLOYMENT_TARGET="$deployment"
# Objects built for another deployment target must not be reused.
build="target/ios-$deployment"
for slice in device:aarch64-apple-ios:ios simulator:aarch64-apple-ios-sim:ios-simulator; do
  IFS=: read -r name triple platform <<<"$slice"
  CARGO_TARGET_DIR="$build" cargo build --locked --release -p phi-ffi --target "$triple"
  mkdir -p "$out/$name"
  cp "$build/$triple/release/libphi_ffi.a" include/phi_core.h include/module.modulemap \
    include/phi_host.proto "$out/$name/"
  python3 -I scripts/write_host_manifest.py "$out/$name" "$deployment" "$platform" arm64
done
echo "iOS libraries for iOS $deployment written to $out"
