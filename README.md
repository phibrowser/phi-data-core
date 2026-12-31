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

## Windows migration package

Use a clean checkout and install the target with
`rustup target add x86_64-pc-windows-msvc`. The builder uses the release
profile and static CRT. It rejects Cargo configuration files, compiler
wrappers and profile overrides. For a cross-build, set the target-specific
cc-rs variables for clang-cl, the archiver and SDK. Set `LLVM_NM` if
llvm-nm is outside PATH. Choose a fresh output directory for each build.

    python scripts/build_windows_library.py .local/host/windows
    python scripts/test_windows_manifest.py .local/host/windows

Pin the reviewed Git revision and the SHA-256 printed by the trusted build
in the client. To verify a downloaded package, pass that independent pin
in place of `HEX`. Computing it from the download would also trust any
replacement library accompanied by a rewritten manifest.

    python scripts/write_host_manifest.py --check .local/host/windows --manifest-sha256 HEX

The [Windows import header](include/phi_windows_import.h) describes an
offline extension to ABI 1.73. This temporary exception to the runtime's
worker model calls the store directly and only ships on Windows. Run it on
a blocking worker before mounting an account. There is no guest transfer,
online sync authorization or reverse export in this package.

### Recovery and compatibility

Use private local drive paths. UNC shares and redirected paths through
junctions are unsupported. Quiesce every writer, hold the user-data fence,
and verify a complete immutable backup first. The host supplies the raw
account ID because different IDs can map to the same folder name.

* Prepare reads LocalStore v13 and recovers its WAL on a private copy. The
  next locked read removes interrupted scratch files. The journal binds the
  account and the digest of the database, journals and relevant JSON files.
  The full backup remains the host's responsibility.
* Retry an interrupted prepare or activation with the same account, backup
  and attempt. An incomplete target is rebuilt with the recorded UUID.
  To use a changed backup before activation, abort the previous attempt
  through the shared migration interface and start with a fresh UUID.
* Use `phi_windows_import_report_v1` on the initial prepare for counts of
  repairs, discarded records and visible differences. Confirm core authority
  before mounting. A rollback to the host backup loses subsequent edits.
* Data schema 13 is unchanged. **Core 0.9.0 and older cannot safely mount a
  Windows import with Windows-provenance cursors.** Keep the reviewed core
  pinned when opening these stores. On every platform, mount now accepts
  cursor provenance 2 (Windows) alongside 1 (Mac). Payloads are checked
  using the corresponding encoding.

### Windows import rules

The common normalizer supplies missing Profiles and repairs references.
The adapter preserves signed Unix milliseconds and valid BGRA favicons.
It maps `winSpaceSaturations` percentages to the three appearance roles,
with negative values inheriting the global slider. It keeps the displayed
layout and theme. The per-account engine file cannot establish ownership of
device-wide preferences or sidecars, so these values start with stamp zero
and no pending edit.

A Space table with `formatVersion` above 2 stops import with
`PHI_CORE_INCOMPATIBLE_ENTITY` before the migration journal or target is
written. Keep the backup intact and use a core that supports that format.
Discarding a newer table could cause hidden Spaces to be published as new.

The v1 bridge does not expose `replayedKinds` or check whether the source
replayed every kind registered by the new runtime. A successful import or
a shared marker cannot establish that coverage. Keep sync writers disabled
until a separate host contract defines how to verify coverage and replay
missing kinds.

The Windows Space writer reviewed here emits `cursors`. The reader also
accepts `profileCursors` if present. Each Pin's server and reconciled
payloads are independently optional. A regression test covers a reconciled
Pin without server bytes for both legacy origins. Fresh control databases
start at generation zero. Preparation and verification use the generation
recorded in control.

The Rust suite imports, activates and mounts all 42 recorded Windows
LocalStore snapshots. The
[settings and cursor sample](crates/phi-store/tests/fixtures/windows-v13-settings-sync.json)
contains selected JSON fields recorded from the stopped Windows client
during a synthetic Windows rejoin test on 2026-12-26 (run v27). It keeps
one cursor per sampled table, replaces the device and entity identifiers,
and omits opaque payloads, owner IDs and unrelated preferences. Both Pin
cursors in that capture had server bytes. The reconciled-only regression
and malformed input cases are synthetic.
On Linux, run `python3 scripts/test_windows_import.py` to compile the C layout
probe and exercise prepare, inspect and activate on those 42 snapshots.
The bridge is linked into the test executable only. This check does not
exercise Windows file locking or NTFS durability.

For a native integration check, link
[the C smoke test](tests/bindings/windows_import_smoke.c) with the packaged
library and run it with a fenced synthetic Windows backup, its raw test
account ID and an empty private control directory. It exercises prepare,
reporting, inspection and activation. Never point this test at live data.
