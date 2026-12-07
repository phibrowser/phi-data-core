#!/usr/bin/env bash
# Install the pinned host-schema generators into .local/tools (git-ignored).
# Nothing outside this checkout is changed. The versions are the ones the Mac
# client pins: protoc 36.1 and SwiftProtobuf 1.38.1 at its resolved revision.
# This needs network access once; the verification scripts never fetch.
set -euo pipefail
cd "$(dirname "$0")/.."

PROTOC_VERSION=36.1
PROTOC_ARCHIVE=protoc-36.1-osx-universal_binary.zip
# Digest published with the official release asset.
PROTOC_SHA256=09cd927fd2a132e8fa5e2663f4cb6f11168126eb62cf21da68b51d74c2107a7e
SWIFT_PROTOBUF_VERSION=1.38.1
SWIFT_PROTOBUF_REVISION=55d7a1cc5666b85c13464aea1c4b4a90feccb4c8

if [[ "$(uname -s)" != Darwin ]]; then
  echo "This script installs the macOS generators only." >&2
  exit 1
fi

tools="$PWD/.local/tools"
mkdir -p "$tools"

protoc_root="$tools/protoc-$PROTOC_VERSION"
if [[ ! -x "$protoc_root/bin/protoc" ]]; then
  download="$(mktemp -d "$tools/download.XXXXXX")"
  curl --proto '=https' --tlsv1.2 -sSfL -o "$download/$PROTOC_ARCHIVE" \
    "https://github.com/protocolbuffers/protobuf/releases/download/v$PROTOC_VERSION/$PROTOC_ARCHIVE"
  actual="$(shasum -a 256 "$download/$PROTOC_ARCHIVE" | awk '{print $1}')"
  if [[ "$actual" != "$PROTOC_SHA256" ]]; then
    echo "protoc archive digest mismatch: $actual" >&2
    exit 1
  fi
  rm -rf "$protoc_root"
  mkdir "$protoc_root"
  unzip -q "$download/$PROTOC_ARCHIVE" -d "$protoc_root"
  rm -rf "$download"
fi

swift_root="$tools/swift-protobuf-$SWIFT_PROTOBUF_VERSION"
if [[ ! -x "$swift_root/.build/release/protoc-gen-swift" ]]; then
  if [[ ! -d "$swift_root/.git" ]]; then
    git init -q "$swift_root"
    git -C "$swift_root" remote add origin https://github.com/apple/swift-protobuf.git
  fi
  git -C "$swift_root" fetch -q --depth 1 origin "$SWIFT_PROTOBUF_REVISION"
  git -C "$swift_root" checkout -q --detach "$SWIFT_PROTOBUF_REVISION"
  if [[ "$(git -C "$swift_root" rev-parse HEAD)" != "$SWIFT_PROTOBUF_REVISION" ]]; then
    echo "swift-protobuf revision mismatch" >&2
    exit 1
  fi
  swift build --package-path "$swift_root" -c release --product protoc-gen-swift
  swift build --package-path "$swift_root" -c release --product SwiftProtobuf
fi

echo "protoc: $("$protoc_root/bin/protoc" --version)"
echo "protoc-gen-swift: $("$swift_root/.build/release/protoc-gen-swift" --version)"
