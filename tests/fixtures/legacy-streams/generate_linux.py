"""Independent ncompress / Ubuntu ppmd-cffi PPMdI fixtures, no system installation."""
import hashlib
import io
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT.parents[2] / "docs/archive/historical-backups/2026-10-23-f18/tools/root"
sys.path.insert(0, str(TOOLS / "usr/lib/python3/dist-packages"))
import ppmd


def main():
    (ROOT / "expected").mkdir(exist_ok=True)
    payloads = {"empty": b"", "tiny": b"HelloZ", "kwkwk": b"A" * 50000,
                "large": random.Random(511).randbytes(180000) + b"dictionary reset" * 60000 + random.Random(512).randbytes(650000)}
    for name, value in payloads.items(): (ROOT / "expected" / (name + ".bin")).write_bytes(value)
    cases = {}

    def save(archive_name, data, kind, payload, **details):
        (ROOT / archive_name).write_bytes(data)
        cases[archive_name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), format=kind, expected=f"expected/{payload}.bin",
                           size=len(payloads[payload]), sha256=hashlib.sha256(payloads[payload]).hexdigest(), **details)

    for name in payloads:
        for bits in ((9, 16) if name in ("empty", "tiny") else (10, 16) if name == "kwkwk" else (10, 12, 14, 16)):
            result = subprocess.run([str(TOOLS / "usr/bin/compress"), "-cf", "-b", str(bits)], input=payloads[name], capture_output=True)
            if result.returncode not in (0, 2): raise RuntimeError(result.stderr)
            save(f"z-{name}-{bits}.z", result.stdout, "Z", name, maxbits=bits, block=True)
    # Independent literal-only, non-block 9-bit stream: no dictionary width transition.
    for payload in ("empty", "tiny"):
        bits = sum(byte << (9 * index) for index, byte in enumerate(payloads[payload]))
        body = bits.to_bytes((len(payloads[payload]) * 9 + 7) // 8, "little")
        save(f"z-nonblock-{payload}.z", b"\x1f\x9d\x09" + body, "Z", payload, maxbits=9, block=False)
    for payload in ("empty", "tiny", "kwkwk", "large"):
        for order, memory, restore in ((2, 1, 0), (6, 1, 1), (16, 4, 0)):
            destination = io.BytesIO()
            encoder = ppmd.Ppmd8Encoder(destination, order, memory << 20, restore)
            encoder.encode(payloads[payload]); encoder.flush(); encoder.close()
            filename = f"{payload}.bin".encode()
            info = 0x8000 | ((memory - 1) << 4) | (order - 1)
            # Standard DOS timestamp is time in low 16 bits, date in high 16 bits.
            dos = ((2020 - 1980) << 25) | (9 << 21) | (13 << 16) | (12 << 11) | (26 << 5) | 20
            header = struct.pack("<IIHHI", 0x84acaf8f, 0x20, info, len(filename) | (restore << 14), dos)
            save(f"ppmd-{payload}-o{order}-r{restore}.pmd", header + filename + destination.getvalue(), "PPMd", payload,
                 version=8, order=order, memory=memory, restore=restore, name=filename.decode())
    (ROOT / "manifest.json").write_text(json.dumps(dict(generator="ncompress 5.0 / ppmd-cffi 0.3.3", cases=cases), indent=2) + "\n", encoding="utf-8")
    print(f"Generated {len(cases)} Z / PPMdI streams")


if __name__ == "__main__": main()
