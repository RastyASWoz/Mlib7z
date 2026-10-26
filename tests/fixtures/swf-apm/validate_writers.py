"""Independent Python zlib/liblzma + field checks and reference 7-Zip extraction."""
import hashlib
import lzma
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parents[2]


def main():
    directory = SOURCE / "build-clean/swf-apm-writer-check"
    expected_swf = (ROOT / "expected/tags.swf").read_bytes()
    expected_partition = (ROOT / "expected/tags-2.bin").read_bytes()
    for path in sorted(directory.glob("*")):
        data = path.read_bytes()
        expected_files = {}
        if path.suffix == ".swf":
            fmt = "Swf" if data[0] == ord("F") else "Swfc"
            if data[0] == ord("F"): decoded = data
            elif data[0] == ord("C"):
                decoder = zlib.decompressobj()
                body = decoder.decompress(data[8:]) + decoder.flush()
                assert decoder.eof and not decoder.unused_data
                decoded = b"F" + data[1:8] + body
            else:
                props = data[12:17]; lc, rest = props[0] % 9, props[0] // 9
                filters = [dict(id=lzma.FILTER_LZMA1, lc=lc, lp=rest % 5, pb=rest // 5, dict_size=int.from_bytes(props[1:], "little"))]
                decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
                body = decoder.decompress(data[17:]); assert decoder.eof and not decoder.unused_data
                assert int.from_bytes(data[8:12], "little") == len(data) - 17
                decoded = b"F" + data[1:8] + body
            assert decoded == expected_swf
        else:
            fmt = "Apm"
            block = int.from_bytes(data[2:4], "big")
            assert data[:2] == b"ER" and int.from_bytes(data[4:8], "big") * block == len(data)
            count = int.from_bytes(data[block + 4:block + 8], "big")
            assert count == 2
            for i in range(count):
                at = (i + 1) * block
                assert data[at:at + 2] == b"PM" and int.from_bytes(data[at + 4:at + 8], "big") == count
                start, blocks = struct.unpack_from(">II", data, at + 8)
                name = data[at + 16:at + 48].split(b"\0")[0].decode()
                kind = data[at + 48:at + 80].split(b"\0")[0].decode()
                expected_files[name + "." + kind] = data[start * block:(start + blocks) * block]
                if i == 1: assert expected_files[name + "." + kind] == expected_partition + b"\0" * (-len(expected_partition) % block)
        with tempfile.TemporaryDirectory() as out:
            result = subprocess.run([str(SOURCE / "tools/reference-bin/7z.exe"), "x", "-y", "-t" + fmt, "-o" + out, str(path)], capture_output=True)
            assert result.returncode == 0, result.stdout + result.stderr
            files = {p.relative_to(out).as_posix(): p.read_bytes() for p in Path(out).rglob("*") if p.is_file()}
            if fmt == "Apm": assert files == expected_files
            elif fmt == "Swfc": assert list(files.values()) == [expected_swf]
            else:
                tags = {"0.9": "tags-0.bin", "1.77": "tags-1.bin", "2.87": "tags-2.bin", "3.999": "tags-3.bin", "4.1": "tags-4.bin"}
                assert files == {k: (ROOT / "expected" / v).read_bytes() for k,v in tags.items()}
        print(path.name + ": independent bytes / header / reference OK, SHA256 " + hashlib.sha256(data).hexdigest())


if __name__ == "__main__": main()
