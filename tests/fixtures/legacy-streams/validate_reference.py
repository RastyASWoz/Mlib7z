"""Reference 7-Zip verifies every native Writer output independently of the modern Reader."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[2]


def main():
    expected = (ROOT / "expected/large.bin").read_bytes()
    for path in sorted((SOURCE / "build-clean/legacy-writer-check").glob("*")):
        fmt = "Z" if path.suffix == ".z" else "Ppmd"
        with tempfile.TemporaryDirectory() as output:
            result = subprocess.run([str(SOURCE / "tools/reference-bin/7z.exe"), "x", "-y", "-t" + fmt, "-o" + output, str(path)], capture_output=True)
            assert result.returncode == 0, result.stdout + result.stderr
            assert [p.read_bytes() for p in Path(output).rglob("*") if p.is_file()] == [expected], path
        print(path.name + ": reference Writer content OK")


if __name__ == "__main__": main()
