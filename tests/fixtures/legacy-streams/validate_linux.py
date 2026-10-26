"""Independent decompression of fixtures / native Writer artifacts with portable tools."""
import io
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[2]
TOOLS = SOURCE.parent / "docs/archive/historical-backups/2026-10-23-f18/tools/root"
sys.path.insert(0, str(TOOLS / "usr/lib/python3/dist-packages"))
import ppmd


def decode(path):
    data = path.read_bytes()
    if path.suffix == ".z":
        result = subprocess.run([str(TOOLS / "usr/bin/compress"), "-dc"], input=data, capture_output=True)
        if result.returncode: raise RuntimeError((path, result.stderr))
        return result.stdout
    info = int.from_bytes(data[8:10], "little")
    assert info >> 12 == 8, path
    length = int.from_bytes(data[10:12], "little")
    reader = io.BytesIO(data[16 + (length & 0x3fff):])
    decoder = ppmd.Ppmd8Decoder(reader, (info & 15) + 1, (((info >> 4) & 255) + 1) << 20, length >> 14)
    result = bytearray()
    while True:
        chunk = decoder.decode(65536)
        result += chunk
        if len(chunk) < 65536: break
    decoder.close()
    return bytes(result)


def main():
    cases = json.loads((ROOT / "manifest.json").read_text())["cases"]
    for name, case in cases.items():
        assert decode(ROOT / name) == (ROOT / case["expected"]).read_bytes(), name
        print(name + ": external content OK")
    expected = (ROOT / "expected/large.bin").read_bytes()
    for path in sorted((SOURCE / "build-clean/legacy-writer-check").glob("*")):
        actual = decode(path)
        if actual != expected:
            raise AssertionError(f"{path.name}: external bytes {len(actual)} != expected {len(expected)}")
        print(path.name + ": external Writer content OK")
        if path.name == "bits-9.z":
            gzip = subprocess.run(["gzip", "-dc"], input=path.read_bytes(), capture_output=True)
            assert gzip.returncode == 0 and gzip.stdout == expected, "GNU gzip 9-bit compatibility"
            print(path.name + ": GNU gzip Writer content OK")


if __name__ == "__main__": main()
