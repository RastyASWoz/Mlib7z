"""Owned compatibility inputs generated with a vendor RAR 7.x CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile

parser=argparse.ArgumentParser();parser.add_argument("rar",type=Path);args=parser.parse_args();tool=args.rar.resolve();root=Path(__file__).resolve().parent
base=random.Random(991).randbytes(600037)
payloads={"long.bin":base+b"gap"*50000+base,"nested/分支😀.bin":b"".join(b"\xe8"+struct.pack("<I",i*13) for i in range(20000)),"same.bin":base,"empty.txt":b""}
manifest={"generator":subprocess.run([str(tool),"-?"],capture_output=True,text=True,errors="replace").stdout.splitlines()[1].strip(),"generator_sha256":hashlib.sha256(tool.read_bytes()).hexdigest(),"cases":{}}
variants=[("default",[]),("solid",["-s"]),
          ("encrypted",["-s","-p密钥😀-rar"]),("headers",["-hp密钥😀-rar"]),("blake",["-htb"]),("stored",["-m0"])]
with tempfile.TemporaryDirectory() as temporary:
    source=Path(temporary)
    for name,data in payloads.items():
        path=source/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data);os.utime(path,(1600000000,1600000000))
    (source/"empty-dir").mkdir()
    for name,switches in variants:
        archive=root/(name+".rar")
        if archive.exists():archive.unlink()
        result=subprocess.run([str(tool),"a","-ma5","-m5","-mt2","-ep1","-r",*switches,str(archive),"."],cwd=source,capture_output=True,timeout=60)
        if result.returncode:raise RuntimeError(f"case={name} exit={result.returncode}: "+result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
        manifest["cases"][archive.name]={"archive_sha256":hashlib.sha256(archive.read_bytes()).hexdigest(),"switches":switches,"files":{name:{"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()} for name,data in payloads.items()},"directories":["empty-dir","nested"]}
        if name in ("encrypted","headers"):manifest["cases"][archive.name]["password"]="密钥😀-rar"
(root/"manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
print(f"Generated {len(manifest['cases'])} latest-encoder compatibility fixtures")
