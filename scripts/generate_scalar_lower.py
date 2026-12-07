"""Generate the locale-independent scalar lowercase table from Unicode 15.0.0."""
import hashlib
import sys
from pathlib import Path
from zipfile import ZipFile

archive = Path(sys.argv[1])
expected = "5fbde400f3e687d25cc9b0a8d30d7619e76cb2f4c3e85ba9df8ec1312cb6718c"
if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
    sys.exit("Expected the official Unicode 15.0.0 UCD.zip")

mapping = {}
with ZipFile(archive) as ucd:
    for line in ucd.read("UnicodeData.txt").decode().splitlines():
        fields = line.split(";")
        if fields[13]:
            mapping[int(fields[0], 16)] = [int(fields[13], 16)]
    for line in ucd.read("SpecialCasing.txt").decode().splitlines():
        record = line.partition("#")[0].strip()
        if record:
            scalar, lower, _, _, condition, *_ = map(str.strip, record.split(";"))
            if not condition:
                mapping[int(scalar, 16)] = [int(cp, 16) for cp in lower.split()]

print("// Generated from Unicode 15.0.0 by scripts/generate_scalar_lower.py.")
print("// Unicode data terms are in licenses/Unicode.txt.")
print()
print("#[rustfmt::skip]")
print("pub(crate) const LOWER: &[(u32, &str)] = &[")
for scalar, lower in sorted(mapping.items()):
    if lower != [scalar]:
        value = "".join(r"\u{" + format(cp, "x") + "}" for cp in lower)
        print(f'    (0x{scalar:X}, "{value}"),')
print("];")
