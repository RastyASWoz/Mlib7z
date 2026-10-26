"""Deterministic LZMA-alone / LZMA86 streams made by Python's independent liblzma."""
import hashlib
import json
import lzma
import random
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    (ROOT / "expected").mkdir(exist_ok=True)
    data = {
        "empty": b"",
        "small": b"LZMA streams\x00\xff odd",
        "large": (random.Random(917).randbytes(65537) + b"repeat" * 10000) * 17,
        "x86": b"".join(b"\x90\xe8" + struct.pack("<I", (i * 37) & 65535) + b"\xe9\x00\x00\x00\x00" for i in range(14000)),
    }
    for name, payload in data.items():
        (ROOT / "expected" / (name + ".bin")).write_bytes(payload)
    cases = {}
    for name, payload in data.items():
        for variant in ("lzma", "lzma86"):
            for known in (False, True):
                props = dict(id=lzma.FILTER_LZMA1, dict_size=1 << 20, lc=3, lp=0, pb=2)
                filters = ([{"id": lzma.FILTER_X86}] if variant == "lzma86" else []) + [props]
                encoded = lzma.compress(payload, format=lzma.FORMAT_RAW, filters=filters)
                header = bytes([93]) + struct.pack("<IQ", 1 << 20, len(payload) if known else (1 << 64) - 1)
                stream = (b"\x01" if variant == "lzma86" else b"") + header + encoded
                filename = f"{name}-{'known' if known else 'unknown'}.{variant}"
                (ROOT / filename).write_bytes(stream)
                cases[filename] = dict(archive_sha256=hashlib.sha256(stream).hexdigest(),
                                      expected=f"expected/{name}.bin", format=variant,
                                      filter=variant == "lzma86", size=len(payload),
                                      sha256=hashlib.sha256(payload).hexdigest())
    for lc in (0, 1):
        payload = data["large"]
        props = dict(id=lzma.FILTER_LZMA1, dict_size=1 << 20, lc=lc, lp=0, pb=0)
        encoded = lzma.compress(payload, format=lzma.FORMAT_ALONE, filters=[props])
        assert encoded[0] == lc
        filename = f"property-{lc}.lzma"
        (ROOT / filename).write_bytes(encoded)
        cases[filename] = dict(archive_sha256=hashlib.sha256(encoded).hexdigest(), expected="expected/large.bin",
                              format="lzma", filter=False, size=len(payload), sha256=hashlib.sha256(payload).hexdigest())
    (ROOT / "manifest.json").write_text(json.dumps(dict(generator="Python liblzma raw / alone", cases=cases), indent=2) + "\n", encoding="utf-8")
    print(f"Generated {len(cases)} streams with independent liblzma")


if __name__ == "__main__":
    main()
