"""LLVM readobj / objcopy and reference 7-Zip verify thin Writer metadata and bytes."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[2]
LLVM = Path("C:/Program Files/Microsoft Visual Studio/18/Enterprise/VC/Tools/Llvm/x64/bin")


def main():
    directory = SOURCE / "build-clean/macho-writer-check"
    expected = bytes((i * 29 + i // 8192) % 256 for i in range(1300123))
    for path in sorted(directory.glob("*.macho")):
        result = subprocess.run([str(LLVM / "llvm-readobj.exe"), "--file-headers", "--sections", str(path)], capture_output=True)
        assert result.returncode == 0, result.stderr
        assert b"MachHeader" in result.stdout, result.stdout
        if path.name != "empty.macho":
            with tempfile.TemporaryDirectory() as temporary:
                dump = Path(temporary) / "payload"
                result = subprocess.run([str(LLVM / "llvm-objcopy.exe"), "--dump-section=__DATA,payload=" + str(dump), str(path)],capture_output=True)
                assert result.returncode == 0, result.stderr
                assert dump.read_bytes() == expected, path
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run([str(SOURCE / "tools/reference-bin/7z.exe"), "x", "-y", "-tMachO", "-o" + temporary, str(path)], capture_output=True)
            assert result.returncode == 0, result.stdout + result.stderr
            values = [p.read_bytes() for p in Path(temporary).rglob("*") if p.is_file()]
            assert values == ([b""] if path.name == "empty.macho" else [expected]), path
        print(path.name + ": LLVM metadata / section bytes / reference OK")
    path = directory / "writer-fat.mub"
    with tempfile.TemporaryDirectory() as temporary:
        result = subprocess.run([str(SOURCE / "tools/reference-bin/7z.exe"), "x", "-y", "-tMub", "-o" + temporary, str(path)],capture_output=True)
        assert result.returncode == 0, result.stdout + result.stderr
        assert (Path(temporary) / "writer-fat.x64").read_bytes() == (ROOT / "x64.macho").read_bytes()
        assert (Path(temporary) / "writer-fat.arm64").read_bytes() == (ROOT / "arm64.macho").read_bytes()
    print("writer-fat.mub: reference slice bytes OK")


if __name__ == "__main__": main()
