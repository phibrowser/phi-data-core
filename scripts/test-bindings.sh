#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Darwin ]]; then
  echo "This probe currently validates native macOS C++ and Swift only." >&2
  exit 1
fi
mkdir -p .local/bindings .local/clang-cache
cargo build --locked -p phi-ffi
clang++ -std=c++17 -Wall -Wextra -Werror -pthread -Iinclude tests/bindings/probe.cc \
  target/debug/libphi_ffi.a -o .local/bindings/probe-cpp
.local/bindings/probe-cpp
swiftc -module-cache-path .local/clang-cache -Iinclude tests/bindings/probe.swift \
  target/debug/libphi_ffi.a -o .local/bindings/probe-swift
.local/bindings/probe-swift
# Account runtime calls from C++ (no generated message types).
clang++ -std=c++17 -Wall -Wextra -Werror -pthread -Iinclude tests/bindings/runtime_probe.cc \
  target/debug/libphi_ffi.a -o .local/bindings/runtime-probe-cpp
.local/bindings/runtime-probe-cpp
