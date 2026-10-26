"""Compile controlled NSIS executables; never execute the installers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("makensis", type=Path)
args = parser.parse_args(); tool = args.makensis.resolve()
root = Path(__file__).resolve().parent
payloads = {"first.bin": b"".join(b"\xe8" + struct.pack("<I", i * 11) for i in range(18000)),
            "nested/数据😀.bin": random.Random(42).randbytes(100003) + b"repeated-source\n" * 2000,
            "empty.txt": b"", "duplicate.bin": b"duplicate-data\n" * 4000,
            "nested/same.bin": b"duplicate-data\n" * 4000}
manifest = {"generator": subprocess.run([str(tool), "/VERSION"], capture_output=True, text=True, check=True).stdout.strip(),
            "generator_sha256": hashlib.sha256(tool.read_bytes()).hexdigest(), "cases": {}}
with tempfile.TemporaryDirectory() as temporary:
    work = Path(temporary)
    for index, data in enumerate(payloads.values()):
        path = work / f"input{index}.bin"; path.write_bytes(data); os.utime(path, (1600000000, 1600000000))
    variants = [("copy", False, False)] + [(m, s, False) for m in ("zlib", "bzip2", "lzma") for s in (False, True)] + [("zlib", True, True)]
    for method, solid, alternate in variants:
        name = method + ("-solid" if solid else "") + ("-alt" if alternate else "") + ".exe"
        lines = ["Unicode true", 'Name "Mlib7z fixture"', f'OutFile "{name}"', 'InstallDir "$TEMP\\Mlib7z-fixture"', "RequestExecutionLevel user", "CRCCheck force"]
        lines += ["SetCompress off"] if method == "copy" else ["SetCompressor " + ("/SOLID " if solid else "") + method]
        lines += ['Section "Data"']
        if alternate: lines += ['DetailPrint "Alternative compression header"']
        for index, path in enumerate(payloads):
            destination = Path(path)
            folder = "" if destination.parent == Path(".") else "\\" + destination.parent.as_posix().replace("/", "\\")
            lines += [f'SetOutPath "$INSTDIR{folder}"', f'File /oname={destination.name} "input{index}.bin"']
        lines += ["SectionEnd"]
        (work / "fixture.nsi").write_text("\n".join(lines), encoding="utf-8-sig")
        result = subprocess.run([str(tool), "/V2", "fixture.nsi"], cwd=work, capture_output=True)
        if result.returncode: raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
        shutil.copyfile(work / name, root / name)
        manifest["cases"][name] = {"archive_sha256": hashlib.sha256((root / name).read_bytes()).hexdigest(), "method": method, "solid": solid,
            "files": {path: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for path, data in payloads.items()}}
        encoded = (root / name).read_bytes()
        start = encoded.index(b"\xef\xbe\xad\xdeNullsoftInst") + 24
        # 7-Zip 26.01's detector treats byte 3 == 0x80 as a non-solid
        # header length, even when the claimed length exceeds the archive.
        if method == "zlib" and solid and encoded[start + 3] == 0x80:
            manifest["cases"][name]["reference_7z_26_01_extract"] = False
(root / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"Generated {len(manifest['cases'])} independent NSIS fixtures")
