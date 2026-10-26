"""Create universal output with independent LLVM lipo, without system installation."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT.parents[2] / "docs/archive/historical-backups/2026-10-24-f20/tools/root"


def main():
    env = dict(os.environ, LD_LIBRARY_PATH=str(TOOLS / "usr/lib/x86_64-linux-gnu"))
    result = subprocess.run([str(TOOLS / "usr/lib/llvm-18/bin/llvm-lipo"), "-create", str(ROOT / "x64.macho"), str(ROOT / "arm64.macho"),
                             "-output", str(ROOT / "llvm-lipo.mub")], env=env, capture_output=True)
    if result.returncode: raise RuntimeError(result.stdout + result.stderr)
    data = (ROOT / "llvm-lipo.mub").read_bytes()
    files = {}
    for i in range(int.from_bytes(data[4:8], "big")):
        cpu, subtype, start, size, alignment = struct.unpack_from(">5I", data, 8 + i * 20)
        ext = {0x1000007:"x64", 0x100000c:"arm64"}[cpu]
        files["llvm-lipo." + ext] = dict(offset=start, size=size, sha256=hashlib.sha256(data[start:start + size]).hexdigest())
    manifest = json.loads((ROOT / "manifest.json").read_text())
    manifest["cases"]["llvm-lipo.mub"] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), format="Mub", reference=True, files=files)
    (ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Generated LLVM lipo universal Mach-O")


if __name__ == "__main__": main()
