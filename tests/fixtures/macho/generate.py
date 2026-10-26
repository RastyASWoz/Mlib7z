"""Clang / LLD Mach-O files plus independent endian / universal constructors."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parent
LLVM = Path("C:/Program Files/Microsoft Visual Studio/18/Enterprise/VC/Tools/Llvm/x64/bin")


def digest(data): return dict(size=len(data), sha256=hashlib.sha256(data).hexdigest())


def thin(data):
    endian = "<" if data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    wide = data[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    get = lambda fmt, at: struct.unpack_from(endian + fmt, data, at)
    result = {}
    offset = 32 if wide else 28
    for _ in range(get("I", 16)[0]):
        command, size = get("II", offset)
        if command in (1, 25):
            seg = data[offset + 8:offset + 24].split(b"\0")[0].decode()
            base, entry = (72, 80) if command == 25 else (56, 68)
            count = get("I", offset + base - 8)[0]
            if not count:
                start, length = get("QQ" if command == 25 else "II", offset + (40 if command == 25 else 32))
                result[seg] = dict(offset=start, **digest(data[start:start + length]))
            for index in range(count):
                at = offset + base + index * entry
                name = data[at:at + 16].split(b"\0")[0].decode()
                length = get("Q" if command == 25 else "I", at + (40 if command == 25 else 36))[0]
                start = get("I", at + (48 if command == 25 else 40))[0]
                flags = get("I", at + (64 if command == 25 else 56))[0]
                if flags & 255 == 1: length = 0
                result[seg + name] = dict(offset=start, **digest(data[start:start + length]))
        offset += size
    return result


def custom(wide, endian):
    cpu = (0x01000000 if wide else 0) | 18
    base, section, header = (72,80,32) if wide else (56,68,28)
    size = base + section * 2
    start = 4096
    payload = bytes((i * 13 + i // 1024) % 256 for i in range(300123))
    data = bytearray(start + len(payload))
    struct.pack_into(endian + "7I", data, 0, 0xfeedfacf if wide else 0xfeedface, cpu, 0, 1, 1, size, 0)
    struct.pack_into(endian + "II16s", data, header, 25 if wide else 1, size, b"__DATA")
    struct.pack_into(endian + ("4Q4I" if wide else "8I"), data, header + 24, 0, len(payload) + 4000, start, len(payload), 7, 3, 2, 0)
    at = header + base
    struct.pack_into(endian + "16s16s", data, at, b"__blob", b"__DATA")
    struct.pack_into(endian + ("2Q8I" if wide else "9I"), data, at + 32, 0, len(payload), start, 0, 0, 0, 0, 0, 0, *([0] if wide else []))
    at += section
    struct.pack_into(endian + "16s16s", data, at, b"__bss", b"__DATA")
    struct.pack_into(endian + ("2Q8I" if wide else "9I"), data, at + 32, len(payload), 4000, 0, 0, 0, 0, 1, 0, 0, *([0] if wide else []))
    data[start:] = payload
    return data


def fat(slices, endian=">", wide=False, legacy=False):
    header = bytearray(struct.pack(endian + "II", 0xcafebabf if wide else 0xcafebabe, len(slices)))
    if legacy: header[:4] = b"\xb9\xfa\xf1\x0e"
    offset = 4096
    records = []
    for data in slices:
        little = data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
        cpu, subtype = struct.unpack_from(("<" if little else ">") + "II", data, 4)
        records.append((cpu,subtype,offset,len(data)))
        header += struct.pack(endian + ("IIQQII" if wide else "5I"), cpu, subtype, offset, len(data), 12, *([0] if wide else []))
        offset = (offset + len(data) + 4095) & ~4095
    for (cpu,subtype,offset,size), data in zip(records,slices):
        header += b"\0" * (offset - len(header)); header += data
    return bytes(header), records


def main():
    source = ROOT / "source.c"
    source.write_text('const unsigned char blob[1000123] = {1,2,3,4};\nint initialized=17;\nint zeros[4096];\nint entry(void) {return blob[0]+initialized+zeros[0];}\n')
    cases = {}
    for arch, target in (("x64","x86_64-apple-macos11"),("x86","i386-apple-macos10.9"),("arm64","arm64-apple-macos11")):
        path = ROOT / (arch + ".macho")
        result = subprocess.run([str(LLVM / "clang.exe"), "-target", target, "-c", "-fno-stack-protector", str(source), "-o", str(path)],capture_output=True)
        if result.returncode: raise RuntimeError(result.stdout + result.stderr)
        data = path.read_bytes(); cases[path.name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), format="MachO", files=thin(data))
        if arch != "x86":
            output = ROOT / (arch + "-exec.macho")
            command = [str(LLVM / "ld64.lld.exe"), "-arch", "x86_64" if arch=="x64" else arch, "-platform_version", "macos", "11.0", "11.0", "-e", "_entry", str(path), "-o", str(output)]
            result = subprocess.run(command,capture_output=True)
            if result.returncode: raise RuntimeError(result.stdout + result.stderr)
            data = output.read_bytes(); cases[output.name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), format="MachO", files=thin(data))
    for wide in (False,True):
        path = ROOT / ("ppc64-be.macho" if wide else "ppc-be.macho")
        data = custom(wide, ">"); path.write_bytes(data)
        cases[path.name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(), format="MachO", files=thin(data))
    slices = [(ROOT / name).read_bytes() for name in ("x64.macho","arm64.macho","ppc-be.macho")]
    for name, endian, wide, legacy in (("fat-be.mub",">",False,False),("fat-le.mub","<",False,False),
                                      ("fat64.mub",">",True,False),("legacy-le.mub","<",False,True)):
        data, records = fat(slices,endian,wide,legacy); (ROOT / name).write_bytes(data)
        files = {Path(name).stem + "." + ext:dict(offset=record[2], **digest(payload)) for record,payload,ext in zip(records,slices,("x64","arm64","ppc"))}
        cases[name] = dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="Mub",reference=not wide and name!="fat-le.mub",files=files)
    (ROOT / "manifest.json").write_text(json.dumps(dict(generator="Clang/LLD 20.1.8 and independent endian / fat constructors",cases=cases),indent=2)+"\n",encoding="utf-8")
    print(f"Generated {len(cases)} Mach-O / universal fixtures")


if __name__ == "__main__": main()
