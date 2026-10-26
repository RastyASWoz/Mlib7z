"""LLVM lipo verifies constructed FAT32/FAT64 and both universal Writer outputs."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[2]
TOOLS = SOURCE.parent / "docs/archive/historical-backups/2026-10-24-f20/tools/root"


def main():
    env = dict(os.environ, LD_LIBRARY_PATH=str(TOOLS / "usr/lib/x86_64-linux-gnu"))
    tool = str(TOOLS / "usr/lib/llvm-18/bin/llvm-lipo")
    paths = [ROOT / name for name in ("fat-be.mub", "fat64.mub", "llvm-lipo.mub")]
    paths += sorted((SOURCE / "build-clean/macho-writer-check").glob("*.mub"))
    for path in paths:
        result = subprocess.run([tool, "-archs", str(path)], env=env, capture_output=True)
        assert result.returncode == 0, result.stderr
        architectures = result.stdout.decode().split()
        assert "x86_64" in architectures and "arm64" in architectures
        for arch, name in (("x86_64", "x64.macho"), ("arm64", "arm64.macho"), ("ppc", "ppc-be.macho")):
            if arch not in architectures: continue
            with tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "slice"
                result = subprocess.run([tool, "-thin", arch, str(path), "-output", str(output)],env=env,capture_output=True)
                assert result.returncode == 0, result.stderr
                assert output.read_bytes() == (ROOT / name).read_bytes(), path
        print(path.name + ": LLVM architectures / complete slice bytes OK")


if __name__ == "__main__": main()
