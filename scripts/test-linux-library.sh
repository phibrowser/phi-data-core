#!/usr/bin/env bash
# The vendored Linux library: its manifest check, and the two C++ probes of
# tests/bindings compiled and linked against it and run. Run it on Linux, after
# `cargo test --locked --workspace`, which is the test of the core itself.
#
#   CXX  the C++ compiler, default c++
set -euo pipefail
cd "$(dirname "$0")/.."
out=.local/host/linux
bash scripts/build_linux_library.sh "$out"
python3 -I scripts/write_host_manifest.py --check "$out"
mkdir -p .local/bindings
cxx="${CXX:-c++}"
# What a Rust static library needs from the system on Linux.
system=(-lpthread -ldl -lm)
for probe in probe runtime_probe; do
  "$cxx" -std=c++17 -Wall -Wextra -Werror -pthread -I"$out" "tests/bindings/$probe.cc" \
    "$out/libphi_ffi.a" "${system[@]}" -o ".local/bindings/linux-$probe"
  ".local/bindings/linux-$probe"
done
echo "Linux library: the manifest matches and both C++ probes passed"
