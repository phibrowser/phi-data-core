#!/usr/bin/env bash
# Account runtime calls from Swift with generated host schema types. Needs the
# pinned generators once: bash scripts/setup_host_tools.sh
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Darwin ]]; then
  echo "This probe currently validates native macOS Swift only." >&2
  exit 1
fi
protoc=".local/tools/protoc-36.1/bin/protoc"
swift_protobuf=".local/tools/swift-protobuf-1.38.1/.build/release"
if [[ ! -x "$protoc" || ! -x "$swift_protobuf/protoc-gen-swift" ]]; then
  echo "The pinned generators are missing; run scripts/setup_host_tools.sh" >&2
  exit 1
fi
generated=.local/bindings/gen
rm -rf "$generated"
mkdir -p "$generated" .local/clang-cache
"$protoc" -Iinclude --plugin=protoc-gen-swift="$swift_protobuf/protoc-gen-swift" \
  --swift_out="$generated" include/phi_host.proto
cargo build --locked -p phi-ffi
swiftc -module-cache-path .local/clang-cache -Iinclude -I"$swift_protobuf" -L"$swift_protobuf" \
  -lSwiftProtobuf tests/bindings/runtime/main.swift "$generated/phi_host.pb.swift" \
  target/debug/libphi_ffi.a -o .local/bindings/runtime-probe-swift
.local/bindings/runtime-probe-swift "$PWD/compatibility/host/v1"
