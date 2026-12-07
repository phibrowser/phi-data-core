#!/usr/bin/env bash
# The vendored Mac library: its manifest check with negative controls, and the
# C++ and Swift probes linked for the client's deployment target. The library
# must not cause a deployment-version warning.
set -euo pipefail
cd "$(dirname "$0")/.."
deployment="${PHI_MAC_DEPLOYMENT_TARGET:-14.0}"
out=.local/host/mac
bash scripts/build_mac_library.sh "$out"
python3 -I scripts/write_host_manifest.py --check "$out"

# Negative controls: a changed vendored file and a manifest of another schema
# version fail the check.
control=.local/host/mac-control
refused() {
  if python3 -I scripts/write_host_manifest.py --check "$control" >/dev/null 2>&1; then
    echo "the manifest check accepted $1" >&2
    exit 1
  fi
}
rm -rf "$control" && cp -R "$out" "$control"
echo "// changed" >>"$control/phi_core.h"
refused "a changed header"
rm -rf "$control" && cp -R "$out" "$control"
printf '\0' >>"$control/libphi_ffi.a"
refused "a changed library"
rm -rf "$control" && cp -R "$out" "$control"
sed -i '' 's/"host_schema": 1,/"host_schema": 2,/' "$control/manifest.json"
refused "another host schema version"
rm -rf "$control" && cp -R "$out" "$control"
rm "$control/phi_host.proto"
refused "a missing schema"
# The pins of design §7: a wrong or missing value of each field fails the check.
altered() {
  rm -rf "$control" && cp -R "$out" "$control"
  python3 -I -c '
import json, sys
path, change = sys.argv[1], sys.argv[2]
manifest = json.load(open(path))
exec(change, {"m": manifest})
open(path, "w").write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
' "$control/manifest.json" "$1"
  refused "$2"
}
altered 'm["source_baseline"] = "0" * 64' "another source baseline"
altered 'del m["source_baseline"]' "a missing source baseline"
altered 'm["sqlite"]["rusqlite"] = "0.0.0"' "another rusqlite pin"
altered 'm["sqlite"]["libsqlite3-sys"] = "0.0.0"' "another libsqlite3-sys"
altered 'm["sqlite"]["bundled"] = "3.0.0"' "another bundled SQLite"
altered 'm["crypto"]["hpke"] = "0.0.0"' "another crypto pin"
altered 'del m["crypto"]["zeroize"]' "a missing crypto pin"
altered 'm["crypto"]["extra"] = "1.0.0"' "an extra crypto pin"
rm -rf "$control"

# The probes against the vendored files only, for the client's deployment target.
mkdir -p .local/bindings .local/clang-cache
log=.local/bindings/mac-library-link.log
: >"$log"
clang++ -std=c++17 -Wall -Wextra -Werror -pthread "-mmacosx-version-min=$deployment" -I"$out" \
  tests/bindings/probe.cc "$out/libphi_ffi.a" -o .local/bindings/mac-probe-cpp 2>>"$log"
clang++ -std=c++17 -Wall -Wextra -Werror -pthread "-mmacosx-version-min=$deployment" -I"$out" \
  tests/bindings/runtime_probe.cc "$out/libphi_ffi.a" -o .local/bindings/mac-runtime-probe-cpp 2>>"$log"
swiftc -module-cache-path .local/clang-cache -target "arm64-apple-macos$deployment" -I"$out" \
  tests/bindings/probe.swift "$out/libphi_ffi.a" -o .local/bindings/mac-probe-swift 2>>"$log"
if grep -q "was built for newer" "$log"; then
  echo "the library has an object for a newer macOS than $deployment:" >&2
  cat "$log" >&2
  exit 1
fi
.local/bindings/mac-probe-cpp
.local/bindings/mac-runtime-probe-cpp
.local/bindings/mac-probe-swift
for binary in mac-probe-cpp mac-runtime-probe-cpp mac-probe-swift; do
  minimum="$(vtool -show-build ".local/bindings/$binary" | awk '/minos/ {print $2}')"
  if [[ "$minimum" != "$deployment" ]]; then
    echo "$binary has minimum macOS $minimum, expected $deployment" >&2
    exit 1
  fi
done
echo "Mac library: manifest check, twelve negative controls and three probes linked for macOS $deployment passed"
