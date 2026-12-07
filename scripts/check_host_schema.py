#!/usr/bin/env python3
"""Check the host schema against its generated Rust types and reference bytes.

1. crates/phi-runtime/src/host/schema.rs is exactly what the schema generates.
2. Every compatibility/host/v1/*.txt case, encoded by the pinned protoc, equals
   its checked-in .bin, and decoding that .bin with protoc gives the same
   message again. The .bin files are protoc's output, never the Rust codec's.

`--record` writes the .bin of a new case. It refuses to replace an existing one.
Needs the pinned generators from scripts/setup_host_tools.sh and rustfmt.
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTOC = ROOT / ".local" / "tools" / "protoc-36.1" / "bin" / "protoc"
SCHEMA = ROOT / "include" / "phi_host.proto"
CASES = ROOT / "compatibility" / "host" / "v1"
HEADER = re.compile(r"^# message: (phi\.host\.v1\.[A-Za-z]+)\n")


def fail(message):
    sys.exit(f"check_host_schema: {message}")


def protoc(mode, message, data):
    return subprocess.run(
        [str(PROTOC), f"-I{SCHEMA.parent}", f"--{mode}={message}", str(SCHEMA)],
        input=data,
        check=True,
        capture_output=True,
    ).stdout


def main():
    record = sys.argv[1:] == ["--record"]
    if sys.argv[1:] and not record:
        fail("usage: check_host_schema.py [--record]")
    if not PROTOC.exists():
        fail("pinned protoc is missing; run scripts/setup_host_tools.sh")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "generate_host_schema.py"), "--check"],
        check=True,
    )
    texts = sorted(CASES.glob("*.txt"))
    if not texts:
        fail("no reference cases")
    recorded = 0
    for text in texts:
        source = text.read_text()
        header = HEADER.match(source)
        if not header:
            fail(f"{text.name} lacks its '# message:' header")
        message = header.group(1)
        encoded = protoc("encode", message, source.encode())
        binary = text.with_suffix(".bin")
        if not binary.exists():
            if not record:
                fail(f"{binary.name} is missing; record it with --record")
            binary.write_bytes(encoded)
            recorded += 1
        elif binary.read_bytes() != encoded:
            fail(f"{binary.name} differs from protoc's encoding of {text.name}")
        # The stored bytes must mean the same message to the reference decoder.
        decoded = protoc("decode", message, binary.read_bytes())
        if protoc("encode", message, decoded) != encoded:
            fail(f"{binary.name} does not round-trip through protoc")
    strays = sorted(p.name for p in CASES.glob("*.bin") if not p.with_suffix(".txt").exists())
    if strays:
        fail(f"reference bytes without a case: {', '.join(strays)}")
    print(f"Verified {len(texts)} host schema cases against protoc 36.1; recorded {recorded}")


if __name__ == "__main__":
    main()
