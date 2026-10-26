"""Independent Flash containers / APM table constructors; no Mlib7z calls."""
import hashlib
import json
import lzma
from pathlib import Path
import random
import struct
import zlib

ROOT = Path(__file__).resolve().parent


def digest(data): return dict(size=len(data), sha256=hashlib.sha256(data).hexdigest())


def flash():
    expected = ROOT / "expected"
    expected.mkdir(exist_ok=True)
    cases = {}
    for label, tags in (("empty", [(1, b"")]), ("tags", [(9, b"\x12\x34\x56"), (77, b"metadata\x00"), (87, random.Random(199).randbytes(1300123)),
                                                (999, b"unknown tag"), (1, b"")])):
        # RECT: Nbits=1, all coordinates zero; 24fps, one frame.
        body = bytearray(b"\x08\x00\x00\x18\x01\x00")
        files = {}
        for index, (kind, value) in enumerate(tags):
            body += struct.pack("<H", (kind << 6) | (len(value) if len(value) < 63 else 63))
            if len(value) >= 63: body += struct.pack("<I", len(value))
            body += value
            files[f"{index}.{kind}"] = digest(value)
            (expected / f"{label}-{index}.bin").write_bytes(value)
        body += b"\x00\x00"
        header = b"FWS\x0d" + struct.pack("<I", 8 + len(body))
        full = header + body
        (expected / f"{label}.swf").write_bytes(full)
        for variant in ("fws", "cws", "zws"):
            if variant == "fws": data = full
            elif variant == "cws": data = b"C" + header[1:] + zlib.compress(body)
            else:
                compressed = lzma.compress(body, format=lzma.FORMAT_RAW, filters=[dict(id=lzma.FILTER_LZMA1, dict_size=1 << 20, lc=3, lp=0, pb=2)])
                # Reference SWFc treats compressed length as the bytes after the 17-byte header.
                data = b"Z" + header[1:] + struct.pack("<I", len(compressed)) + b"\x5d" + struct.pack("<I", 1 << 20) + compressed
            name = f"{label}-{variant}.swf"
            (ROOT / name).write_bytes(data)
            cases[name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), format="Swf" if variant == "fws" else "Swfc",
                               uncompressed=f"expected/{label}.swf", files=files if variant == "fws" else {}, variant=variant)
    return cases


def apm():
    cases = {}
    for block in (512, 1024, 2048, 4096):
        total, count = 2048, 3
        data = bytearray(block * total)
        struct.pack_into(">2sHI", data, 0, b"ER", block, total)
        partitions = [("Apple", "Apple_partition_map", 1, count), ("alpha", "Apple_HFS", 16, 257), ("beta", "Apple_File", 700, 129)]
        files = {}
        for index, (name, kind, start, length) in enumerate(partitions):
            at = (index + 1) * block
            struct.pack_into(">2sHIII", data, at, b"PM", 0, count, start, length)
            data[at + 16:at + 16 + len(name)] = name.encode()
            data[at + 48:at + 48 + len(kind)] = kind.encode()
            struct.pack_into(">III", data, at + 80, 0, length, 0x33)
            if index:
                value = bytes((i * 31 + index * 7 + i // 1024) % 256 for i in range(length * block))
                data[start * block:(start + length) * block] = value
        for name, kind, start, length in partitions:
            suffix = "hfs" if kind == "Apple_HFS" else kind
            files[name + "." + suffix] = dict(offset=start * block, **digest(data[start * block:(start + length) * block]))
        name = f"apm-{block}.apm"
        (ROOT / name).write_bytes(data)
        cases[name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), format="Apm", block=block, files=files)
    hybrid = bytearray((ROOT / "apm-512.apm").read_bytes())
    struct.pack_into(">HI", hybrid, 2, 2048, len(hybrid) // 2048)
    name = "apm-hybrid.apm"
    (ROOT / name).write_bytes(hybrid)
    cases[name] = dict(cases["apm-512.apm"], archive_sha256=hashlib.sha256(hybrid).hexdigest(), declared_block=2048)
    return cases


if __name__ == "__main__":
    cases = flash() | apm()
    (ROOT / "manifest.json").write_text(json.dumps(dict(generator="Python zlib / liblzma and independent APM constructor", cases=cases), indent=2) + "\n", encoding="utf-8")
    print(f"Generated {len(cases)} SWF / APM fixtures; GNU parted fixture is generated separately")
