"""Exercise the Windows C entry points on Linux without exporting them in production."""
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def build(tmp):
    # Use the exact artifacts of this build, even with multiple Rust toolchains.
    output = subprocess.check_output(
        ["cargo", "build", "--locked", "-p", "phi-ffi", "-p", "phi-store",
         "--message-format=json"], cwd=ROOT, text=True)
    libs = {}
    for line in output.splitlines():
        event = json.loads(line)
        if event["reason"] == "compiler-artifact":
            for path in event["filenames"]:
                if path.endswith(".rlib"):
                    libs[event["target"]["name"]] = Path(path)
    source = tmp / "probe.rs"
    source.write_text('pub use phi_ffi::*;\n#[path = ' +
                      json.dumps(str(ROOT / "crates/phi-ffi/src/windows_import.rs")) +
                      '] mod windows_import;\n')
    lib = tmp / "probe.a"
    run("rustc", "--edition=2024", "--crate-type=staticlib", source,
        "-L", f"dependency={libs['phi_store'].parent}/deps",
        "--extern", f"phi_store={libs['phi_store']}",
        "--extern", f"phi_ffi={libs['phi_ffi']}", "-o", lib)
    run("cc", "-std=c11", "-Iinclude", "-fsyntax-only", "tests/bindings/windows_import_layout.c")
    run("cc", "-std=c11", "-Iinclude", "tests/bindings/windows_import_smoke.c",
        lib, "-lm", "-ldl", "-lpthread", "-o", tmp / "smoke")


def cell(value):
    if value is None:
        return None
    kind, raw = next(iter(value.items()))
    return {"text": str, "integer": int, "blob": bytes.fromhex}[kind](raw)


def main():
    events = json.loads((ROOT / "compatibility/store/windows-v13.json").read_text())
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work).resolve()
        build(tmp)
        for index, event in enumerate(events):
            base = tmp / str(index)
            folder = base / "payload/Phi/users/synthetic/localDB"
            folder.mkdir(parents=True)
            control = base / "control"
            control.mkdir()
            db = sqlite3.connect(folder / "LocalStore.sqlite")
            with db:
                db.execute("PRAGMA user_version=13")
                for name, table in event["snapshot"]["tables"].items():
                    names = ",".join(f'"{key}"' for key in table["columns"])
                    marks = ",".join("?" for _ in table["columns"])
                    db.execute(f'CREATE TABLE "{name}" ({names})')
                    db.executemany(f'INSERT INTO "{name}" VALUES ({marks})',
                                   ([cell(v) for v in row] for row in table["rows"]))
            db.close()
            if index == 0:
                sync = folder.parent / "sync"
                sync.mkdir()
                spaces = sync / "spaces.json"
                spaces.write_text('{"formatVersion":3,"cursors":{"hidden":{"hidden":true}}}')
                run(tmp / "smoke", base / "payload", "synthetic", control,
                    "--expect-unsupported")
                for name in ("control.sqlite", "data.sqlite.building", "data.sqlite"):
                    if (control / name).exists():
                        raise AssertionError(f"Unsupported import wrote {name}")
                spaces.write_text('{"formatVersion":2,"cursors":{}}')
            run(tmp / "smoke", base / "payload", "synthetic", control)
    print(f"Passed {len(events)} Windows snapshots through the C bridge")


if __name__ == "__main__":
    main()
