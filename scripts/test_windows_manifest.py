"""Exercise Windows package checks without modifying the input."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import write_host_manifest as host


def expect_failure(case, operation, *args):
    try:
        operation(*args)
    except SystemExit as error:
        if error.code != f"write_host_manifest: {case}":
            raise AssertionError(f"wrong rejection for {case}: {error}") from error
        return
    raise AssertionError(f"accepted {case}")


def rejected(directory, case, pin):
    expect_failure(case, host.check, directory, pin)


def check_build_environment(directory):
    for name in ("RUSTC_WRAPPER", "CARGO_PROFILE_RELEASE_OPT_LEVEL"):
        with patch.dict(os.environ, {name: "override"}, clear=True):
            expect_failure(f"unexpected build override: {name}", host.windows_environment)
    config = directory / "config.toml"
    config.touch()
    with patch.dict(os.environ, {"CARGO_HOME": str(directory)}, clear=True):
        expect_failure(f"unexpected Cargo configuration: {config}", host.windows_environment)


def main(source):
    pin = host.digest(source / "manifest.json")
    host.check(source, pin)
    rejected(source, "Windows requires --manifest-sha256 from the trusted build", None)
    manifest = json.loads((source / "manifest.json").read_text())
    if manifest["platform"] != "windows":
        raise ValueError("expected Windows package")
    with tempfile.TemporaryDirectory() as tmp:
        check_build_environment(Path(tmp))
        copy = Path(tmp) / "package"
        shutil.copytree(source, copy)
        path = copy / "manifest.json"
        for key, invalid in [
            ("architecture", "arm64"), ("target", "x86_64-pc-windows-gnu"),
            ("crt", "dynamic"), ("core_revision", "0" * 40),
            ("core_tree_clean", False), ("windows_legacy_import_supported", False),
            ("windows_import_bridge_abi", True), ("windows_import_report_abi", 2),
        ]:
            path.write_text(json.dumps({**manifest, key: invalid}))
            rejected(copy, f"Windows manifest mismatch for {key}", host.digest(path))
        shutil.copyfile(source / path.name, path)
        lib = copy / "phi_ffi.lib"
        with lib.open("ab") as stream:
            stream.write(b"changed")
        rejected(copy, "phi_ffi.lib differs from the manifest", pin)
        altered = {**manifest, "files": {**manifest["files"], lib.name: host.digest(lib)}}
        path.write_text(json.dumps(altered))
        rejected(copy, "manifest differs from the trusted SHA-256", pin)
        shutil.copyfile(source / lib.name, lib)
        header = copy / "phi_windows_import.h"
        header.write_text("replaced")
        manifest["files"][header.name] = host.digest(header)
        path.write_text(json.dumps(manifest))
        rejected(copy, "Windows package source mismatch for phi_windows_import.h", host.digest(path))
    print("PASS Windows package and 15 negative checks")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
