"""Verify the expected standalone wheel inventory and RECORD hashes."""

import base64
import csv
import hashlib
import io
import sys
from pathlib import Path
from zipfile import ZipFile

DIST = "website_modernization_agent-0.1.0.dist-info"
root = Path(__file__).resolve().parents[2] / "src"
expected = {
    file.relative_to(root).as_posix()
    for file in (root / "website_modernization").rglob("*")
    if file.is_file() and file.suffix in {".py", ".typed", ".LICENSE", ".json"}
}
assert {
    "website_modernization/tools/technology_signatures.LICENSE",
    "website_modernization/tools/technology_signatures.json",
    "website_modernization/network/registry_endpoints.json",
    "website_modernization/discovery/rules-v1.1.json",
} <= expected
metadata = {f"{DIST}/{name}" for name in ("METADATA", "WHEEL", "entry_points.txt", "RECORD")}
wheel = Path(sys.argv[1])
with ZipFile(wheel) as archive:
    assert len(archive.namelist()) == len(set(archive.namelist()))
    assert set(archive.namelist()) == expected | metadata
    with archive.open(f"{DIST}/RECORD") as raw, io.TextIOWrapper(raw, encoding="utf-8") as text:
        records = list(csv.reader(text))
    assert len(records) == len(expected | metadata)
    assert {row[0] for row in records} == expected | metadata
    for name, digest, size in records:
        if name == f"{DIST}/RECORD":
            assert not digest and not size
            continue
        data = archive.read(name)
        encoded = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
        assert digest == "sha256=" + encoded.decode() and int(size) == len(data)
        if name in expected:
            assert data == (root / name).read_bytes()
print(f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}")
