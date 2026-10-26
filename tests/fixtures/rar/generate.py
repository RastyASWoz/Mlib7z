"""Generate owned RAR4/RAR5 compatibility fixtures with an external RAR CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("rar", type=Path)
args = parser.parse_args(); tool = args.rar.resolve(); root = Path(__file__).resolve().parent
payloads = {"branch.bin": b"".join(b"\xe8" + struct.pack("<I", i * 11) + b"\xe9" + struct.pack("<I", i * 7) for i in range(25000)),
            "nested/数据😀.bin": random.Random(73).randbytes(170037) + b"previous-dictionary-data\n" * 5000,
            "empty.txt": b"", "duplicate.txt": b"solid archive repeated contents\n" * 3000,
            "nested/same.txt": b"solid archive repeated contents\n" * 3000}
version = subprocess.run([str(tool), "-?"], capture_output=True, text=True, errors="replace").stdout.splitlines()
manifest = {"generator": next(line.strip() for line in version if "RAR " in line),
            "generator_sha256": hashlib.sha256(tool.read_bytes()).hexdigest(), "cases": {}}
with tempfile.TemporaryDirectory() as temporary:
    source = Path(temporary)
    for name, data in payloads.items():
        path = source / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data); os.utime(path, (1600000000,1600000000))
    (source / "empty-dir").mkdir()
    for version in (4, 5):
        for level, solid, encryption in ((0, False, ""), (5, False, ""), (5, True, ""), (5, True, "data"), (5, True, "headers")):
            name = f"rar{version}-m{level}" + ("-solid" if solid else "") + ("-" + encryption if encryption else "") + ".rar"
            archive = root / name
            if archive.exists(): archive.unlink()
            command = [str(tool), "a", f"-ma{version}", f"-m{level}", "-s" if solid else "-s-", "-ep1", "-r", "-idq", str(archive), "."]
            password = "密钥😀-rar" if encryption else ""
            if password: command.insert(-2, ("-hp" if encryption == "headers" else "-p") + password)
            result = subprocess.run(command, cwd=source, capture_output=True, timeout=30)
            if result.returncode: raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
            manifest["cases"][name] = {"archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "version": version,
                "level": level, "solid": solid, "files": {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name,data in payloads.items()},
                "directories": ["empty-dir", "nested"]}
            if password: manifest["cases"][name].update(password=password, encrypted_headers=encryption=="headers")
    forced = [(4,"ppm",["-mc10:8t+"],False),(4,"ppm-solid",["-mc10:8t+"],True),
              (4,"e8",["-mce+"],False),(4,"delta3",["-mc3d+"],False),(4,"audio1",["-mc1a+"],False),
              (5,"e8",["-mce+"],False),(5,"delta3",["-mc3d+"],False),
              (5,"blake2sp",["-htb"],False),
              (4,"long-password",["-p"+"Long-密"*12],False),
              (4,"long-password-headers",["-hp"+"Long-密"*12],True),
              (5,"blake-encrypted",["-htb","-p密钥😀-rar"],True)]
    for version,label,switches,solid in forced:
        archive = root / f"rar{version}-{label}.rar"
        if archive.exists(): archive.unlink()
        result = subprocess.run([str(tool),"a",f"-ma{version}","-m5","-s" if solid else "-s-","-ep1","-r","-idq",*switches,str(archive),"."],cwd=source,capture_output=True,timeout=30)
        if result.returncode: raise RuntimeError(result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
        manifest["cases"][archive.name] = {"archive_sha256":hashlib.sha256(archive.read_bytes()).hexdigest(),"version":version,"level":5,"solid":solid,"forced":switches,
            "files":{name:{"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()} for name,data in payloads.items()},"directories":["empty-dir","nested"]}
        for switch in switches:
            if switch.startswith("-hp"): manifest["cases"][archive.name].update(password=switch[3:],encrypted_headers=True)
            elif switch.startswith("-p"): manifest["cases"][archive.name].update(password=switch[2:],encrypted_headers=False)
(root / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"Generated {len(manifest['cases'])} independent RAR fixtures")
