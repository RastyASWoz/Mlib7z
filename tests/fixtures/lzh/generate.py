"""Create LHA archives with independent jLHA; requires the extracted portable jars."""
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT.parents[2] / "docs/archive/historical-backups/2026-10-23-f17/tools/root/usr/share/java"


def main():
    tree = ROOT / "expected"
    (tree / "nested").mkdir(parents=True, exist_ok=True)
    (tree / "empty-dir").mkdir(exist_ok=True)
    (tree / "odd.txt").write_bytes(b"LHA odd payload\x00\xff")
    (tree / "empty.bin").write_bytes(b"")
    data = (bytes(range(256)) * 23 + random.Random(157).randbytes(66001) + b"repeat" * 10000) * 8
    (tree / "nested/large.bin").write_bytes(data)
    expected = {}
    for path in tree.rglob("*"):
        os.utime(path, (1600000000, 1600000000))
        if path.is_file():
            expected[path.relative_to(tree).as_posix()] = dict(size=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    cp = os.pathsep.join(str(TOOLS / name) for name in ("jlhafrontend-0.1.6.jar", "jlha-0.0.20050504.jar"))
    cases = {}
    for level in (0, 1, 2):
        for method, option in (("lh0", "z"), ("lh5", "o5"), ("lh6", "o6"), ("lh7", "o7")):
            name = f"{method}-level{level}.lzh"
            result = subprocess.run(["java", "-cp", cp, "org.jlhafrontend.JLHAFrontEnd", f"c{level}{option}", str(ROOT / name),
                                     "odd.txt", "empty.bin", "nested", "empty-dir"], cwd=tree, capture_output=True)
            if result.returncode:
                raise RuntimeError(result.stdout + result.stderr)
            data = (ROOT / name).read_bytes()
            cases[name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), level=level, method=method, files=expected)
    (ROOT / "manifest.json").write_text(json.dumps(dict(generator="jLHA 20050504 / frontend 0.1.6", cases=cases), indent=2) + "\n", encoding="utf-8")
    print(f"Generated {len(cases)} LHA archives")


if __name__ == "__main__": main()
