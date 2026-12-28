"""Package the x64 MSVC static library and its Windows host contracts."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import write_host_manifest as host

SYMBOLS = {
    "phi_core_info_v1", "phi_windows_import_abi_version_v1", "phi_windows_import_v1",
    "phi_windows_import_report_v1",
}


def build(out):
    host.windows_environment()
    revision = host.windows_revision()
    env = os.environ.copy()
    target = host.WINDOWS["target"]
    for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(name, None)
    env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"] = "-C target-feature=+crt-static"
    build_dir = Path(env.get("CARGO_TARGET_DIR", ROOT / "target" / "windows")).resolve()
    compiler = env.get("CC_x86_64_pc_windows_msvc", "cl")
    flags = env.get("CFLAGS_x86_64_pc_windows_msvc", "").split()
    subprocess.run([compiler, *flags, "/std:c11", "/Zs", "/Iinclude",
                    "tests/bindings/windows_import_layout.c"], cwd=ROOT, check=True)
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "phi-ffi",
                    "--target", target, "--target-dir", str(build_dir)], env=env,
                   cwd=ROOT, check=True)
    lib = build_dir / target / "release" / "phi_ffi.lib"
    symbols = subprocess.check_output(
        [os.environ.get("LLVM_NM", "llvm-nm"), "--defined-only", "--extern-only", str(lib)],
        text=True, errors="replace")
    missing = SYMBOLS - {row.split()[-1] for row in symbols.splitlines() if " T " in row}
    if missing:
        raise SystemExit(f"missing Windows exports: {sorted(missing)}")
    if revision != host.windows_revision():
        raise SystemExit("source changed during compilation")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as staging:
        package = Path(staging) / "windows"
        package.mkdir()
        shutil.copyfile(lib, package / lib.name)
        for name in [*host.FILES[1:], *host.WINDOWS_HEADERS]:
            shutil.copyfile(ROOT / "include" / name, package / name)
        for name in ("Cargo.lock", "LICENSE", "NOTICE", "compatibility/baseline.json"):
            shutil.copyfile(ROOT / name, package / Path(name).name)
        host.write(package, "msvc", "windows", "x86_64")
        pin = host.digest(package / "manifest.json")
        host.check(package, pin)
        if revision != host.windows_revision() or out.exists():
            raise SystemExit("source changed or output already exists")
        package.rename(out)
        print(f"Windows manifest SHA-256: {pin}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?", default=ROOT / ".local/host/windows")
    destination = parser.parse_args().output.resolve()
    if destination.exists():
        parser.error("choose a new output directory")
    build(destination)
