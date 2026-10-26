"""Independent ARJ methods 0-4 and Microsoft SZDD/LZSS samples."""
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT.parents[2] / "docs/archive/historical-backups/2026-10-24-f21/tools/root/usr/bin"


def digest(data): return dict(size=len(data), sha256=hashlib.sha256(data).hexdigest())


def records(data):
    position = 0
    result = []
    while position < len(data):
        assert data[position:position + 2] == b"\x60\xea"
        size = int.from_bytes(data[position + 2:position + 4], "little")
        if not size: break
        block = data[position + 4:position + 4 + size]
        extended = position + 8 + size
        after = extended
        while True:
            count = int.from_bytes(data[after:after + 2], "little"); after += 2
            if not count: break
            after += count + 4
        result.append(dict(header=position, size=size, extended=extended, data=after, method=block[5],
                           kind=block[6], packed=int.from_bytes(block[12:16], "little"),
                           name=block[block[0]:].split(b"\0")[0].decode()))
        position = after if len(result) == 1 else after + result[-1]["packed"]
    return result


def main():
    expected = ROOT / "expected"
    (expected / "nested").mkdir(parents=True, exist_ok=True)
    (expected / "empty-dir").mkdir(exist_ok=True)
    large = (random.Random(624).randbytes(32771) + b"repeat phrase" * 3000) * 13
    payloads = {"large.bin":large,"compressible.bin":b"ARJ method four dictionary test! " * 40000,
                "tiny.txt":b"ARJ / SZDD\x00 odd\xff", "empty.bin":b"", "nested/child.bin":bytes(range(256)) * 43}
    for name,data in payloads.items():
        path = expected / name; path.write_bytes(data); os.utime(path,(1600000000,1600000000))
    cases = {}
    files = {name:digest(data) for name,data in payloads.items()}
    for method in range(5):
        path = ROOT / f"method-{method}.arj"
        path.unlink(missing_ok=True)
        command = [str(TOOLS / "arj"),"a","-y","-r","-a1",f"-m{method}",str(path),"large.bin","compressible.bin","tiny.txt","empty.bin","nested"]
        result = subprocess.run(command,cwd=expected,capture_output=True)
        if result.returncode: raise RuntimeError(result.stdout + result.stderr)
        data = path.read_bytes(); entries = records(data)
        assert any(e["method"] == method and e["name"] == "compressible.bin" for e in entries[1:]), entries
        cases[path.name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="Arj",method=method,files=files,records=entries)
    # Valid separately checksummed extended headers, not an invented in-block type chain.
    original = (ROOT / "method-1.arj").read_bytes()
    for label, index in (("main-extended",0),("file-extended",1)):
        entry = records(original)[index]
        payload = b"independent extended metadata\x00" * 3
        ext = struct.pack("<H",len(payload)) + payload + struct.pack("<I",zlib.crc32(payload)) + b"\x00\x00"
        at = entry["extended"]
        assert original[at:at+2] == b"\x00\x00"
        data = original[:at] + ext + original[at+2:]
        path = ROOT / (label + ".arj");path.write_bytes(data)
        cases[path.name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="Arj",method=1,files=files,records=records(data))
    data = original[:records(original)[0]["data"]] + b"\x60\xea\x00\x00"
    path = ROOT / "empty.arj";path.write_bytes(data)
    cases[path.name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="Arj",method=1,files={},records=records(data))
    header = bytearray(30)
    header[0:7] = bytes([30,3,1,2,0x10,0,3])
    struct.pack_into("<H",header,26,0x2000 | 0o755)
    header += b"empty-dir\x00independent directory\x00"
    directory = b"\x60\xea" + struct.pack("<H",len(header)) + header + struct.pack("<I",zlib.crc32(header)) + b"\x00\x00"
    data = original[:-4] + directory + original[-4:]
    path = ROOT / "directory.arj";path.write_bytes(data)
    cases[path.name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="Arj",method=1,files=files,records=records(data))
    for label,payload in (("empty",b""),("one",b"x"),("spaces",b" "*7000),("large",large),("bytes",bytes(range(256))*100)):
        with tempfile.TemporaryDirectory() as temporary:
            source_path = Path(temporary) / "input.bin";source_path.write_bytes(payload)
            result = subprocess.run([str(TOOLS / "mscompress"),str(source_path)],capture_output=True)
            if result.returncode:raise RuntimeError(result.stderr)
            encoded = source_path.with_name("input.bin_").read_bytes()
        if label in ("empty","one"):
            bad = ROOT.parents[2] / "docs/archive/historical-backups/2026-10-24-f21/tool-output"
            bad.mkdir(exist_ok=True)
            (bad / ("mscompress-" + label + ".szdd")).write_bytes(encoded)
            # The tool emits extra bytes for empty input and zero instead of the
            # one-byte source. Keep these failures separate from valid fixtures.
            encoded = b"SZDD\x88\xf0\x27\x33A\x00" + struct.pack("<I",len(payload)) + (b"\x01" + payload if payload else b"")
        path = ROOT / (label + ".szdd");path.write_bytes(encoded)
        source = "expected/mslz-" + label + ".bin";(ROOT/source).write_bytes(payload)
        cases[path.name] = dict(archive_sha256=hashlib.sha256(encoded).hexdigest(),format="MsLZ",expected=source,**digest(payload))
    for name,replace in (("restored.ex_",ord('e')),("guessed.dl_",0)):
        data = bytearray((ROOT/"one.szdd").read_bytes());data[9]=replace
        (ROOT/name).write_bytes(data)
        cases[name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="MsLZ",expected="expected/mslz-one.bin",**digest(b"x"))
    (ROOT/"manifest.json").write_text(json.dumps(dict(generator="ARJ 3.10.22 / mscompress 0.4 plus independent extended headers",cases=cases),indent=2)+"\n",encoding="utf-8")
    print(f"Generated {len(cases)} ARJ / MsLZ samples")


if __name__ == "__main__":main()
