# Phi Data Core

Phi Data Core is the shared Rust library for Phi Browser's local data and
account sync. It stores Profiles, Spaces, bookmarks, pinned tabs, URL rules and
synced settings in SQLite. Native clients supply the UI, networking, platform
secret storage and native Profile operations.

## Build

Use Rust 1.96.0 (selected by rust-toolchain.toml), a C compiler and Python 3.
Clone the repository with Git so the packaging scripts can record the revision.

```sh
cargo build --locked -p phi-ffi
```

| Platform | Build from the repository root |
| --- | --- |
| Windows | Run `python scripts/build_windows_library.py` with the Rust x86_64-pc-windows-msvc target, Visual Studio C++ tools, Windows SDK and llvm-nm. |
| Linux | Run `bash scripts/build_linux_library.sh` on x86_64 or arm64 Linux. Run `bash scripts/test-linux-library.sh` to link and run both C++ examples. |
| macOS | Run `bash scripts/build_mac_library.sh` on an Apple silicon Mac with Xcode. Run `bash scripts/test-mac-library.sh` to exercise the C++ and Swift interfaces. |
| iOS | On an Apple silicon Mac with Xcode, install the targets with `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`, then run `bash scripts/build_ios_library.sh`. The default deployment target is iOS 18. |
| Swift package | Run `bash scripts/setup_host_tools.sh` and `bash scripts/test-swift-binding.sh --ios` on macOS to assemble the XCFramework for the [Swift package](bindings/swift/Package.swift). |

The platform scripts write the static library, header, module map, protobuf
schema and compatibility manifest under `.local/host`. Pin the public Git
revision in the client and take these files together. The public baseline digest
and the public Git revision identify this distribution.

## Host integration

Query the ABI version, open a private per-account directory, poll for mount
readiness, submit commands and answer host effects. After an interrupted
command, use the original operation ID to query its receipt. On shutdown, begin
close and join the worker to collect outstanding events.

The [C header](include/phi_core.h) specifies buffer ownership, threading and
the secret-buffer calls. The [host schema](include/phi_host.proto) defines the
messages and compatibility rules. A [runnable C++ example](tests/bindings/runtime_probe.cc)
mounts a temporary store, submits work and closes the handle. The
[Swift session](bindings/swift/Sources/PhiDataCore/AccountSession.swift) and
[its examples](bindings/swift/Tests/PhiDataCoreTests/AccountSessionTests.swift)
show the same lifecycle with generated message types.

## Tests and license

Run `cargo test --locked --workspace` for the Rust suite. Tests use synthetic
fixtures and temporary stores. See the [fixture provenance](compatibility/README.md).

Phi Data Core is licensed under [Apache-2.0](LICENSE). See the
[third-party notices](NOTICE) for Unicode data and upstream attribution.

### Windows migration package

From a clean Git checkout, install the target with
`rustup target add x86_64-pc-windows-msvc`. The Windows builder uses the
release profile and static CRT. For a cross-build, configure the target
C compiler, archiver and SDK through the target-specific cc-rs environment
variables. Set LLVM_NM if llvm-nm is outside PATH. Choose a fresh output
directory for each build.

    python scripts/build_windows_library.py .local/host/windows
    python scripts/write_host_manifest.py --check .local/host/windows
    python scripts/test_windows_manifest.py .local/host/windows

Pin the reviewed commit and the digest of manifest.json in the client.
The package contains phi_ffi.lib, the host contracts, both Windows headers,
the dependency lock, baseline and licensing files. The manifest reports
Windows legacy import, guest merge and mapping visitation capabilities.
The host must check the extension versions, hold the writer fence, preserve
a verified full backup and confirm kernel authority before mounting. Keep
guest originals until transfer and rebinding are confirmed. Capability
metadata grants no permission to switch stores or resume online sync.
