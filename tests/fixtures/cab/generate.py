"""Regenerate independent Cabinet fixtures with Windows makecab.exe."""
from pathlib import Path
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parent
makecab = shutil.which("makecab")
if not makecab:
    raise SystemExit("Windows makecab.exe is required to regenerate these fixtures")
payloads = {
    "first.bin": b"".join(b"\xe8" + struct.pack("<I", i * 11) + b"\xe9" + struct.pack("<I", i * 7) for i in range(15000)),
    "nested/second.bin": random.Random(128).randbytes(85003) + b"previous-data" * 3000,
    "empty.txt": b"",
}
manifest = {"generator": "Windows makecab.exe", "generator_sha256": hashlib.sha256(Path(makecab).read_bytes()).hexdigest(), "cases": {}}
variants = [("stored", None, False, 21, False), ("mszip", "MSZIP", False, 21, False),
            ("lzx", "LZX", False, 21, False), ("folders", "LZX", True, 21, False),
            ("lzx-small-window", "LZX", False, 15, False), ("reserved", "MSZIP", False, 21, True)]
for name, method, folders, bits, reserve in variants:
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        for index, data in enumerate(payloads.values()):
            path = work / f"input{index}.bin"
            path.write_bytes(data); os.utime(path, (1600000000, 1600000000))
        lines = [".OPTION EXPLICIT", ".Set Cabinet=on", f".Set Compress={'on' if method else 'off'}",
                 f".Set CabinetNameTemplate={name}.cab", ".Set DiskDirectoryTemplate=output", ".Set MaxDiskSize=0",
                 ".Set RptFileName=report.rpt", ".Set InfFileName=report.inf"]
        if method: lines.append(".Set CompressionType=" + method)
        if method == "LZX": lines.append(f".Set CompressionMemory={bits}")
        if reserve: lines += [".Set ReservePerCabinetSize=17", ".Set ReservePerFolderSize=3", ".Set ReservePerDataBlockSize=5"]
        for index, destination in enumerate(payloads):
            if folders and index == 1: lines.append(".New Folder")
            lines.append(f'"input{index}.bin" "{destination.replace(chr(47), chr(92))}"')
        (work / "fixture.ddf").write_text("\n".join(lines) + "\n", encoding="ascii")
        result = subprocess.run([makecab, "/F", "fixture.ddf"], cwd=work, capture_output=True)
        if result.returncode:
            raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
        archive = work / "output" / f"{name}.cab"
        shutil.copyfile(archive, root / archive.name)
        manifest["cases"][archive.name] = {
            "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "method": method or "stored",
            "folders": 2 if folders else 1, "dictionary_bits": bits if method == "LZX" else None,
            "reserved": reserve,
            "files": {path: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for path, data in payloads.items()},
        }
(root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(f"Generated {len(variants)} independent Cabinet fixtures")
