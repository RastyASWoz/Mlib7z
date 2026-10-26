"""GNU parted creates a real 512-byte APM on a regular image file, never a device."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT.parents[2] / "docs/archive/historical-backups/2026-10-24-f19/tools/root"


def main():
    path = ROOT / "parted.apm"
    with path.open("wb") as file: file.truncate(16 << 20)
    env = dict(os.environ, LD_LIBRARY_PATH=str(TOOLS / "usr/lib/x86_64-linux-gnu"))
    command = [str(TOOLS / "usr/sbin/parted"), "-s", str(path)]
    result = subprocess.run(command + ["mklabel", "mac", "mkpart", "alpha", "hfs", "1MiB", "3MiB", "mkpart", "beta", "hfs", "5MiB", "6MiB"], env=env, capture_output=True)
    if result.returncode: raise RuntimeError(result.stdout + result.stderr)
    data = bytearray(path.read_bytes()); block = int.from_bytes(data[2:4], "big")
    count = int.from_bytes(data[block + 4:block + 8], "big")
    records = []
    for index in range(count):
        at = (index + 1) * block
        start, length = struct.unpack_from(">II", data, at + 8)
        name = bytes(data[at + 16:at + 48]).split(b"\0")[0].decode()
        kind = bytes(data[at + 48:at + 80]).split(b"\0")[0].decode()
        if name == "Extra":
            name = f"Extra{index}"
            data[at + 16:at + 48] = name.encode().ljust(32, b"\0")
        if name in ("alpha", "beta"):
            data[start * block:(start + length) * block] = bytes((i * 17 + index + i // 8192) % 256 for i in range(length * block))
        suffix = {"Apple_HFS": "hfs", "Apple_Free": "free"}.get(kind, kind)
        records.append((name + "." + suffix, start * block, length * block))
    path.write_bytes(data)
    files = {name:dict(offset=start, size=length, sha256=hashlib.sha256(data[start:start + length]).hexdigest()) for name,start,length in records}
    manifest = json.loads((ROOT / "manifest.json").read_text())
    manifest["cases"][path.name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), format="Apm", block=block, files=files)
    (ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("GNU parted APM: " + str(count) + " records")


if __name__ == "__main__": main()
