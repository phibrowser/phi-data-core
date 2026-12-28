#!/usr/bin/env python3
"""Write or check the compatibility manifest of a vendored host library.

    write_host_manifest.py DIRECTORY DEPLOYMENT_TARGET [PLATFORM [ARCHITECTURE]]
                                                         write DIRECTORY/manifest.json
    write_host_manifest.py --check DIRECTORY [--manifest-sha256 HEX]  check a vendored directory

PLATFORM is `macos` (the default), `ios`, `ios-simulator`, `linux` or `windows`, and
ARCHITECTURE is `arm64` (the default) or `x86_64`. For Linux the deployment
target is the C library that the build machine links against (for example
`glibc 2.39`), which is where the library was tested, not a minimum.

The manifest names the core revision and the versions that a client and the
core must agree on, with the SHA-256 of every vendored file. `--check` fails
when a file differs from its manifest entry, and when the versions differ from
this checkout's source. A client build runs the check against its vendored
copy, so a library, header or schema of another revision fails the build.

Since 2026-12-01 (format 1, additive) it also names what design §7 asks for:
`source_baseline`, the SHA-256 of compatibility/baseline.json; `sqlite`, the
rusqlite pin, the libsqlite3-sys version of Cargo.lock and the SQLite version
of its bundled sqlite3.h; and `crypto`, the exact pins of the cryptographic
crates of the workspace. Each is read from the file that owns it (Cargo.toml,
Cargo.lock, the baseline, the bundled header), never typed here, and `--check`
reads them again, so a pin that moves without a new manifest fails the check.
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = ["libphi_ffi.a", "phi_core.h", "module.modulemap", "phi_host.proto"]


def fail(message):
    sys.exit(f"write_host_manifest: {message}")


def constant(path, name):
    """One `pub const NAME: u32 = N;` of the Rust source."""
    text = (ROOT / path).read_text()
    found = re.findall(rf"pub const {name}: u32 = (\d+);", text)
    if len(found) != 1:
        fail(f"{name} is not defined exactly once in {path}")
    return int(found[0])


def versions():
    convert = "crates/phi-runtime/src/host/convert.rs"
    return {
        "abi_major": constant(convert, "ABI_MAJOR"),
        "abi_minor": constant(convert, "ABI_MINOR"),
        "host_schema": constant(convert, "HOST_SCHEMA"),
        "data_schema": constant("crates/phi-store/src/schema.rs", "DATA_VERSION"),
    }


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


# The cryptographic crates of the workspace, by their key in Cargo.toml. Their
# versions come from Cargo.toml and Cargo.lock, not from this list.
CRYPTO = [
    "aes-gcm", "chacha20", "getrandom", "hkdf", "hmac", "hpke", "rand_core",
    "sha1", "sha2", "sha2-crypto", "subtle", "zeroize",
]


def workspace_dependency(key):
    """The package and the exact `=` version of one workspace dependency."""
    text = (ROOT / "Cargo.toml").read_text()
    if text.count("[workspace.dependencies]") != 1:
        fail("Cargo.toml has no single [workspace.dependencies] table")
    table = text.split("[workspace.dependencies]", 1)[1].split("\n[", 1)[0]
    lines = [line for line in table.splitlines() if re.match(rf"{re.escape(key)}\s*=", line)]
    if len(lines) != 1:
        fail(f"{key} is not a workspace dependency of Cargo.toml exactly once")
    value = lines[0].split("=", 1)[1].strip()
    version = re.fullmatch(r'"=([^"]+)"', value) or re.search(r'\bversion\s*=\s*"=([^"]+)"', value)
    if not version:
        fail(f"{key} is not pinned to one version with = in Cargo.toml")
    package = re.search(r'\bpackage\s*=\s*"([^"]+)"', value)
    return (package.group(1) if package else key), version.group(1), value


def locked_versions(package):
    text = (ROOT / "Cargo.lock").read_text()
    return re.findall(rf'\[\[package\]\]\nname = "{re.escape(package)}"\nversion = "([^"]+)"', text)


def pinned(key):
    """The version of a workspace dependency: its `=` pin, which Cargo.lock must hold."""
    package, version, _ = workspace_dependency(key)
    if version not in locked_versions(package):
        fail(f"Cargo.lock does not hold {package} {version}, the pin of {key}")
    return version


def bundled_sqlite(version):
    """The SQLITE_VERSION of the sqlite3.h that libsqlite3-sys `version` bundles."""
    try:
        # Only the packages of the build machine's platform: a checkout that has
        # built for one platform holds no sources of the others, and the bundled
        # SQLite is the same package on all of them.
        host = re.findall(r"^host: (\S+)$", subprocess.check_output(
            ["rustc", "-vV"], cwd=ROOT, text=True), re.MULTILINE)[0]
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--offline", "--format-version", "1",
             "--filter-platform", host],
            cwd=ROOT, text=True, stderr=subprocess.DEVNULL))
    except (OSError, IndexError, subprocess.CalledProcessError):
        fail("cargo metadata --locked --offline failed: Cargo.toml and Cargo.lock disagree, or a source is missing")
    paths = [p["manifest_path"] for p in metadata["packages"]
             if p["name"] == "libsqlite3-sys" and p["version"] == version]
    if len(paths) != 1:
        fail(f"cargo metadata does not name libsqlite3-sys {version} once")
    header = pathlib.Path(paths[0]).parent / "sqlite3" / "sqlite3.h"
    found = re.findall(r'^#define SQLITE_VERSION\s+"([^"]+)"', header.read_text(), re.MULTILINE)
    if len(found) != 1:
        fail(f"{header} does not define SQLITE_VERSION once")
    return found[0]


def pins():
    """The pins of design §7 that this checkout holds."""
    _, _, rusqlite = workspace_dependency("rusqlite")
    if '"bundled"' not in rusqlite:
        fail("rusqlite is not built with its bundled SQLite")
    sys_versions = locked_versions("libsqlite3-sys")
    if len(sys_versions) != 1:
        fail("Cargo.lock does not hold exactly one libsqlite3-sys")
    # The pins first: a pin that Cargo.lock does not hold is named before cargo
    # metadata refuses the disagreement.
    crypto = {key: pinned(key) for key in CRYPTO}
    rusqlite_version = pinned("rusqlite")
    return {
        "source_baseline": digest(ROOT / "compatibility" / "baseline.json"),
        "sqlite": {
            "rusqlite": rusqlite_version,
            "libsqlite3-sys": sys_versions[0],
            "bundled": bundled_sqlite(sys_versions[0]),
        },
        "crypto": crypto,
    }


def git(*arguments):
    return subprocess.check_output(["git", "-C", str(ROOT), *arguments], text=True).strip()


PLATFORMS = ["macos", "ios", "ios-simulator", "linux", "windows"]
WINDOWS_HEADERS = ["phi_windows_import.h"]
WINDOWS_FILES = ["phi_ffi.lib", *FILES[1:], *WINDOWS_HEADERS,
                 "Cargo.lock", "baseline.json", "LICENSE", "NOTICE"]
# Library capabilities only. Browser rollout remains a separate host decision.
WINDOWS = {
    "target": "x86_64-pc-windows-msvc",
    "crt": "static",
    "windows_legacy_import_supported": True,
    "windows_import_bridge_abi": 1,
    "windows_import_report_abi": 1,
}


def windows_revision():
    if git("status", "--porcelain", "--untracked-files=all"):
        fail("Windows packages require a clean checkout")
    if git("ls-files", "--others", "--ignored", "--exclude-standard", "--",
           "crates", "include", "compatibility", ".cargo"):
        fail("ignored files in Windows build inputs")
    return git("rev-parse", "HEAD")


def windows_environment():
    """Reject Cargo overrides outside the reviewed release profile."""
    for name in os.environ:
        if name.startswith(("CARGO_PROFILE_", "CARGO_BUILD_RUST")) or name in (
                "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
            fail(f"unexpected build override: {name}")
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    for directory in [cargo_home, *(parent / ".cargo" for parent in (ROOT, *ROOT.parents))]:
        for name in ("config", "config.toml"):
            if (directory / name).exists():
                fail(f"unexpected Cargo configuration: {directory / name}")


ARCHITECTURES = ["arm64", "x86_64"]


def write(directory, deployment, platform="macos", architecture="arm64"):
    if platform not in PLATFORMS or architecture not in ARCHITECTURES:
        fail(f"unknown platform {platform} or architecture {architecture}")
    windows = platform == "windows"
    files = WINDOWS_FILES if windows else FILES
    if windows and (architecture != "x86_64" or deployment != "msvc"):
        fail("Windows requires x86_64 MSVC")
    for name in files:
        if not (directory / name).is_file():
            fail(f"{name} is missing in {directory}")
    manifest = {
        "format": 1,
        "core_revision": windows_revision() if windows else git("rev-parse", "HEAD"),
        **(WINDOWS if windows else {}),
        # A build from changed sources is not a revision anybody can check out.
        "core_tree_clean": git("status", "--porcelain") == "",
        "platform": platform,
        "architecture": architecture,
        "deployment_target": deployment,
        "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        **versions(),
        **pins(),
        "files": {name: digest(directory / name) for name in files},
    }
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def check(directory, manifest_sha256=None):
    path = directory / "manifest.json"
    if not path.is_file():
        fail(f"no manifest in {directory}")
    data = path.read_bytes()
    if manifest_sha256 is not None and hashlib.sha256(data).hexdigest() != manifest_sha256:
        fail("manifest differs from the trusted SHA-256")
    manifest = json.loads(data)
    if manifest.get("format") != 1:
        fail("unknown manifest format")
    windows = manifest.get("platform") == "windows"
    files = WINDOWS_FILES if windows else FILES
    if windows:
        if manifest_sha256 is None:
            fail("Windows requires --manifest-sha256 from the trusted build")
        expected = dict(WINDOWS, architecture="x86_64", deployment_target="msvc",
                        core_tree_clean=True, core_revision=windows_revision())
        for key, value in expected.items():
            if type(manifest.get(key)) is not type(value) or manifest[key] != value:
                fail(f"Windows manifest mismatch for {key}")
        for name in WINDOWS_FILES[1:]:
            source = ROOT / "include" / name
            if name in ("Cargo.lock", "LICENSE", "NOTICE"):
                source = ROOT / name
            elif name == "baseline.json":
                source = ROOT / "compatibility" / name
            if digest(source) != manifest["files"].get(name):
                fail(f"Windows package source mismatch for {name}")
    if set(manifest["files"]) != set(files):
        fail("the manifest does not list exactly the vendored files")
    for name, expected in manifest["files"].items():
        if not (directory / name).is_file() or digest(directory / name) != expected:
            fail(f"{name} differs from the manifest")
    current = {**versions(), **pins()}
    for key, value in current.items():
        if manifest.get(key) != value:
            fail(f"{key} is {manifest.get(key)} in the manifest and {value} in this checkout")
    # The schema and the header are text: they must be this checkout's files.
    for name in ["phi_core.h", "module.modulemap", "phi_host.proto"]:
        if digest(ROOT / "include" / name) != manifest["files"][name]:
            fail(f"{name} of the manifest is not include/{name} of this checkout")
    print(
        f"Host manifest: core {manifest['core_revision'][:12]}, ABI {manifest['abi_major']}.{manifest['abi_minor']}, "
        f"host schema {manifest['host_schema']}, data schema {manifest['data_schema']}, "
        f"SQLite {manifest['sqlite']['bundled']}, {len(manifest['crypto'])} crypto pins, "
        f"{len(files)} files match"
    )


def main():
    arguments = sys.argv[1:]
    if len(arguments) == 4 and arguments[0] == "--check" and arguments[2] == "--manifest-sha256":
        check(pathlib.Path(arguments[1]), arguments[3])
    elif len(arguments) == 2 and arguments[0] == "--check":
        check(pathlib.Path(arguments[1]))
    elif 2 <= len(arguments) <= 4 and not arguments[0].startswith("--"):
        write(pathlib.Path(arguments[0]), *arguments[1:])
    else:
        fail("usage: write_host_manifest.py DIRECTORY DEPLOYMENT_TARGET [PLATFORM [ARCHITECTURE]] | --check DIRECTORY [--manifest-sha256 HEX]")


if __name__ == "__main__":
    main()
