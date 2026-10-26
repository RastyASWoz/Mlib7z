"""Check native Writer artifacts with independent liblzma and reference 7-Zip."""
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[2]


def main():
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else SOURCE / "build-clean/lzma-writer-check"
    expected = (ROOT / "expected/x86.bin").read_bytes()
    for path in sorted(directory.glob("*.lzma*")):
        encoded = path.read_bytes()
        variant86 = path.suffix == ".lzma86"
        offset = int(variant86)
        props = encoded[offset:offset + 5]
        lc, rest = props[0] % 9, props[0] // 9
        filters = ([dict(id=lzma.FILTER_X86)] if variant86 and encoded[0] else []) + [
            dict(id=lzma.FILTER_LZMA1, lc=lc, lp=rest % 5, pb=rest // 5, dict_size=int.from_bytes(props[1:], "little"))]
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
        decoded = decoder.decompress(encoded[offset + 13:], max_length=len(expected) + 1)
        assert decoded == expected, path
        if path.name.startswith("no-eos"):
            assert not decoder.eof, path
        else:
            assert decoder.eof and not decoder.unused_data, path
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([str(SOURCE / "tools/reference-bin/7z.exe"), "x", "-y", "-t" + ("lzma86" if variant86 else "lzma"),
                                     "-o" + directory, str(path.resolve())], capture_output=True)
            assert result.returncode == 0, result.stdout + result.stderr
            assert [p.read_bytes() for p in Path(directory).rglob("*") if p.is_file()] == [expected], path
        print(path.name + ": liblzma + reference bytes OK")


if __name__ == "__main__": main()
