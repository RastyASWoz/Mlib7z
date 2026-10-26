"""Generate owned CHM contents with an external HTML Help Workshop compiler."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("hhc", type=Path)
parser.add_argument("reference", type=Path)
args = parser.parse_args(); tool = args.hhc.resolve(); reference = args.reference.resolve()
root = Path(__file__).resolve().parent
manifest = {"generator": "Microsoft HTML Help Workshop", "generator_sha256": hashlib.sha256(tool.read_bytes()).hexdigest(), "cases": {}}
for name, count in (("small", 3), ("multipage", 380)):
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        payloads = {"index.htm": "<html><body>Mlib7z 中文 😀 help fixture</body></html>".encode(),
                    "payload.bin": random.Random(57).randbytes(160003) + b"content across reset intervals\n" * 9000,
                    "empty.txt": b""}
        payloads.update({f"pages/topic-{i:04}.htm": (f"<html><body>Topic {i}: " + "repeated help text " * 100 + "</body></html>").encode() for i in range(count)})
        for path, data in payloads.items():
            target = work / path; target.parent.mkdir(exist_ok=True, parents=True); target.write_bytes(data)
        options = ["[OPTIONS]", "Compatibility=1.1 or later", "Compiled file=fixture.chm", "Default topic=index.htm",
                   "Display compile progress=No", "Full-text search=No", "Language=0x409 English (United States)",
                   "Title=Mlib7z fixture", "[FILES]", *payloads]
        (work / "fixture.hhp").write_text("\n".join(options), encoding="ascii")
        result = subprocess.run([str(tool), "fixture.hhp"], cwd=work, capture_output=True, timeout=30)
        if not (work / "fixture.chm").is_file(): raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
        output = work / "reference"
        result = subprocess.run([str(reference), "x", "-y", f"-o{output}", str(work / "fixture.chm")], capture_output=True, timeout=20)
        if result.returncode: raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
        for path, expected in payloads.items():
            if (output / path).read_bytes() != expected: raise RuntimeError("Compiler/reference changed source: " + path)
        archive = root / (name + ".chm"); shutil.copyfile(work / "fixture.chm", archive)
        manifest["cases"][archive.name] = {"archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            "files": {path.relative_to(output).as_posix(): {"bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                      for path in sorted(output.rglob("*")) if path.is_file()},
            "source_files": {path: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for path, data in payloads.items()}}
(root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(f"Generated {len(manifest['cases'])} independent CHM fixtures")
