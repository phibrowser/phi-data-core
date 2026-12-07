#!/usr/bin/env bash
# The Swift binding package (bindings/swift): builds the library of this
# revision for the client's deployment target, wraps it as an XCFramework,
# checks the generated host schema types against the schema, and runs the
# package tests against real stores in temporary directories.
#
# With --ios the XCFramework also holds the libraries for iOS devices and the
# iOS simulator (scripts/build_ios_library.sh), and the package and its tests
# are compiled and linked for both; the tests run only on macOS here. The Mac
# client's check reads the macOS slice and the manifest at the framework's
# root, which --ios does not change.
#
# Needs the pinned generators once: bash scripts/setup_host_tools.sh
# Usage: scripts/test-swift-binding.sh [--record] [--ios]   (--record writes
# the generated Swift types when they are absent; it never overwrites them)
set -euo pipefail
cd "$(dirname "$0")/.."
record=0
ios=0
for argument in "$@"; do
  case "$argument" in
    --record) record=1 ;;
    --ios) ios=1 ;;
    *)
      echo "usage: scripts/test-swift-binding.sh [--record] [--ios]" >&2
      exit 1
      ;;
  esac
done
protoc=".local/tools/protoc-36.1/bin/protoc"
swift_protobuf=".local/tools/swift-protobuf-1.38.1/.build/release"
if [[ ! -x "$protoc" || ! -x "$swift_protobuf/protoc-gen-swift" ]]; then
  echo "The pinned generators are missing; run scripts/setup_host_tools.sh" >&2
  exit 1
fi
package=bindings/swift
out=.local/host/mac
bash scripts/build_mac_library.sh "$out"
python3 -I scripts/write_host_manifest.py --check "$out"

# The XCFramework holds the library with exactly its header and module map.
headers=.local/host/mac-headers
rm -rf "$headers" "$package/PhiCore.xcframework"
mkdir -p "$headers"
cp "$out/phi_core.h" "$out/module.modulemap" "$headers/"
slices=(-library "$out/libphi_ffi.a" -headers "$headers")
if [[ $ios -eq 1 ]]; then
  ios_out=.local/host/ios
  bash scripts/build_ios_library.sh "$ios_out"
  for name in device simulator; do
    python3 -I scripts/write_host_manifest.py --check "$ios_out/$name"
    slices+=(-library "$ios_out/$name/libphi_ffi.a" -headers "$headers")
  done
fi
xcodebuild -create-xcframework "${slices[@]}" -output "$package/PhiCore.xcframework" >/dev/null
cp "$out/manifest.json" "$package/PhiCore.xcframework/manifest.json"
if [[ $ios -eq 1 ]]; then
  cp "$ios_out/device/manifest.json" "$package/PhiCore.xcframework/manifest-ios.json"
  cp "$ios_out/simulator/manifest.json" "$package/PhiCore.xcframework/manifest-ios-simulator.json"
fi

# The checked-in Swift types are what the pinned generator makes of the schema.
generated=.local/bindings/swift-binding-gen
rm -rf "$generated"
mkdir -p "$generated"
"$protoc" -Iinclude --plugin=protoc-gen-swift="$swift_protobuf/protoc-gen-swift" \
  --swift_opt=Visibility=Public --swift_out="$generated" include/phi_host.proto
checked_in="$package/Sources/PhiDataCore/phi_host.pb.swift"
if [[ ! -f "$checked_in" ]]; then
  if [[ $record -ne 1 ]]; then
    echo "$checked_in is missing; record it with --record" >&2
    exit 1
  fi
  cp "$generated/phi_host.pb.swift" "$checked_in"
  echo "Recorded $checked_in"
elif ! cmp -s "$generated/phi_host.pb.swift" "$checked_in"; then
  echo "$checked_in differs from the generator's output for include/phi_host.proto" >&2
  exit 1
fi

swift test --package-path "$package" 2>&1 | tee .local/bindings/swift-binding-test.log | grep -E "Executed|error:|failed|warning: object file" || true
if ! grep -q "Executed .* tests, with 0 failures" .local/bindings/swift-binding-test.log; then
  echo "The Swift binding tests did not pass; see .local/bindings/swift-binding-test.log" >&2
  exit 1
fi
echo "Swift binding: generated types match the schema and the package tests passed"

if [[ $ios -eq 1 ]]; then
  # The package and its test bundle, compiled and linked against the iOS
  # slices. Nothing is signed and nothing runs.
  derived=.local/bindings/swift-binding-ios
  for destination in "generic/platform=iOS" "generic/platform=iOS Simulator"; do
    log=".local/bindings/swift-binding-ios-$(echo "$destination" | tr -c 'A-Za-z0-9\n' '-').log"
    if ! (cd "$package" && xcodebuild build-for-testing -scheme PhiDataCore \
      -destination "$destination" -derivedDataPath "../../$derived" \
      CODE_SIGNING_ALLOWED=NO ARCHS=arm64 ONLY_ACTIVE_ARCH=NO) >"$log" 2>&1; then
      echo "The Swift binding did not build for $destination; see $log" >&2
      exit 1
    fi
    if grep -q "warning: object file" "$log"; then
      echo "An object of the library was built for another iOS version; see $log" >&2
      exit 1
    fi
  done
  echo "Swift binding: the package and its tests compile and link for iOS devices and the iOS simulator"
fi
