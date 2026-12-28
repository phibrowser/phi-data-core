"""Exercise Windows package checks without modifying the input."""
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import write_host_manifest as host


def rejected(directory, case):
    try:
        host.check(directory)
    except SystemExit:
        return
    raise AssertionError(f"accepted {case}")


def main(source):
    host.check(source)
    manifest = json.loads((source / "manifest.json").read_text())
    if manifest["platform"] != "windows":
        raise ValueError("expected Windows package")
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "package"
        shutil.copytree(source, copy)
        path = copy / "manifest.json"
        for key, invalid in [
            ("architecture", "arm64"), ("target", "x86_64-pc-windows-gnu"),
            ("crt", "dynamic"), ("core_revision", "0" * 40),
            ("core_tree_clean", False), ("windows_legacy_import_supported", False),
            ("windows_import_bridge_abi", True), ("windows_guest_merge_abi", 2),
            ("windows_guest_visit_abi", 0),
        ]:
            path.write_text(json.dumps({**manifest, key: invalid}))
            rejected(copy, key)
        path.write_text(json.dumps(manifest))
        lib = copy / "phi_ffi.lib"
        with lib.open("ab") as stream:
            stream.write(b"changed")
        rejected(copy, "modified library")
        shutil.copyfile(source / lib.name, lib)
        header = copy / "phi_windows_import.h"
        header.write_text("replaced")
        manifest["files"][header.name] = host.digest(header)
        path.write_text(json.dumps(manifest))
        rejected(copy, "rehashed foreign header")
    print("PASS Windows package and 11 negative checks")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
