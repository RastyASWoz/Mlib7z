"""Run extracted Lhasa against fixture and Writer archives; no system installation."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[2]
TOOLS = SOURCE.parent / "docs/archive/historical-backups/2026-10-23-f17/tools/root"


def call(*args, cwd=None):
    env = dict(os.environ, LD_LIBRARY_PATH=str(TOOLS / "usr/lib/x86_64-linux-gnu"))
    result = subprocess.run([str(TOOLS / "usr/bin/lhasa"), *map(str, args)], cwd=cwd, env=env, capture_output=True)
    if result.returncode: raise RuntimeError(result.stdout + result.stderr)
    return result.stdout


def files(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def main():
    expected = files(ROOT / "expected")
    for path in sorted(ROOT.glob("*.lzh")):
        with tempfile.TemporaryDirectory() as temporary:
            call("xf", path, cwd=temporary)
            assert files(Path(temporary)) == expected, path
        print(path.name + ": independent Lhasa contents OK")
    for path in sorted((SOURCE / "build-clean/lzh-writer-check").glob("*.lzh")):
        call("t", path)
        if path.name == "long-name.lzh":
            assert ("n" * 300 + ".bin").encode() in call("lv", path)
        else:
            with tempfile.TemporaryDirectory() as temporary:
                call("xf", path, cwd=temporary)
                assert list(files(Path(temporary)).values()) == [expected["nested/large.bin"]], path
        print(path.name + ": independent Lhasa CRC / names / contents OK")


if __name__ == "__main__": main()
