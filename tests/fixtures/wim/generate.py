"""Regenerate WIM fixtures using an external wimlib-imagex executable."""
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
parser.add_argument("wimlib", type=Path)
args = parser.parse_args()
tool = args.wimlib.resolve()
root = Path(__file__).resolve().parent
payloads = {
    "branch.bin": b"".join(b"\xe8" + struct.pack("<I", i * 11) + b"\xe9" + struct.pack("<I", i * 7) for i in range(18000)),
    "目录😀/random.bin": random.Random(2026).randbytes(85003) + b"repeat-block-data" * 5000,
    "duplicate.bin": b"repeated data for deduplication\n" * 3000,
    "目录😀/same.bin": b"repeated data for deduplication\n" * 3000,
    "empty.txt": b"",
    "tiny/one.bin": b"\x01",
    "tiny/two.bin": b"\x00\xff",
    "tiny/short.bin": bytes(range(17)),
}
manifest = {"generator": subprocess.run([str(tool), "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[0],
            "generator_sha256": hashlib.sha256(tool.read_bytes()).hexdigest(), "cases": {}}
with tempfile.TemporaryDirectory() as temporary:
    source = Path(temporary) / "input"; source.mkdir()
    for name, data in payloads.items():
        path = source / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
        os.utime(path, (1600000000, 1600000000))
    (source / "empty-dir").mkdir()
    for method in ("none", "XPRESS", "LZX", "LZMS"):
        path = root / (method.lower() + ".wim")
        if path.exists(): path.unlink()
        command = [str(tool), "capture", str(source), str(path), "Fixture", "--compress=" + method, "--no-acls", "--check", "--threads=1"]
        if method != "none": command += ["--chunk-size=32768"]
        result = subprocess.run(command, capture_output=True)
        if result.returncode: raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
        manifest["cases"][path.name] = {"archive_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "method": method,
            "files": {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in payloads.items()},
            "directories": ["empty-dir", "目录😀", "tiny"]}
    path = root / "solid.esd"
    if path.exists(): path.unlink()
    result = subprocess.run([str(tool), "capture", str(source), str(path), "Fixture", "--solid", "--solid-compress=LZMS", "--solid-chunk-size=65536", "--no-acls", "--check", "--threads=1"], capture_output=True)
    if result.returncode: raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
    manifest["cases"][path.name] = {"archive_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "method": "solid LZMS",
        "files": {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in payloads.items()},
        "directories": ["empty-dir", "目录😀", "tiny"]}
    path = root / "multi.wim"
    shutil.copyfile(root / "xpress.wim", path)
    extra = b"second image only\n"
    (source / "image-two.txt").write_bytes(extra)
    result = subprocess.run([str(tool), "append", str(source), str(path), "Second", "--no-acls", "--check", "--threads=1"], capture_output=True)
    if result.returncode: raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
    encoded = path.read_bytes()
    xml_size = int.from_bytes(encoded[72:79], "little")
    xml_offset = struct.unpack_from("<Q", encoded, 80)[0]
    contents = {"[1].xml": encoded[xml_offset:xml_offset + xml_size]}
    contents.update({"1/" + name: data for name, data in payloads.items()})
    contents.update({"2/" + name: data for name, data in payloads.items()})
    contents["2/image-two.txt"] = extra
    manifest["cases"][path.name] = {"archive_sha256": hashlib.sha256(encoded).hexdigest(), "method": "multi XPRESS",
        "files": {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in contents.items()},
        "directories": [image + "/" + name for image in ("1", "2") for name in ("empty-dir", "目录😀", "tiny")]}
(root / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"Generated {len(manifest['cases'])} independent WIM fixtures")
