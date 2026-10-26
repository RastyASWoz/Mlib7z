"""Independent ISO/UDF encoders; tools are extracted packages, no OS mounts."""
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent;TOOLS=ROOT.parents[2]/"docs/archive/historical-backups/2026-10-23-f15/tools/root"
def command(*args,stdin=None,cwd=None):
    result=subprocess.run(list(map(str,args)),input=stdin,encoding="utf-8" if stdin is not None else None,capture_output=True,cwd=cwd,timeout=90)
    if result.returncode:raise RuntimeError(str(args)+"\n"+str(result.stdout)+str(result.stderr))
    if stdin is not None and result.stderr:print("udfclient stderr:",result.stderr[:3000])
    return result.stdout
def digest(data):return hashlib.sha256(data).hexdigest()
def files(folder):return {p.relative_to(folder).as_posix():{"bytes":p.stat().st_size,"sha256":digest(p.read_bytes())} for p in folder.rglob("*") if p.is_file()}
manifest={"generator":"genisoimage 1.1.11; mkudffs 2.3 + udfclient 0.8.11; no OS mounts","cases":{}}
def emit(name,image,source,fmt,prefix="",extra=None):
    data=image.read_bytes();encoded=lzma.compress(data);(ROOT/(name+".xz")).write_bytes(encoded)
    manifest["cases"][name+".xz"]={"archive_sha256":digest(encoded),"image_sha256":digest(data),"image_bytes":len(data),"format":fmt,"files":{prefix+k:v for k,v in files(source).items()},"directories":[prefix+p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_dir()]+([prefix[:-1]] if prefix else []),**(extra or {})}
with tempfile.TemporaryDirectory(prefix="mlib7z-optical-") as temporary:
    folder=Path(temporary);plain=folder/"plain";modern=folder/"source"
    for source in (plain,modern):
        (source/"NESTED/EMPTYDIR").mkdir(parents=True);(source/"MANY").mkdir()
        (source/"EMPTY.TXT").write_bytes(b"");(source/"NESTED/README.TXT").write_bytes(b"Optical filesystem payload\n")
        (source/"LARGE.BIN").write_bytes(bytes((i*31+i//8192)%256 for i in range(1400123)))
        for i in range(110):(source/"MANY"/f"F{i:07d}.TXT").write_bytes(f"optical file {i}\n".encode())
    (modern/"Unicode-文件.txt").write_bytes("已知光盘内容\n".encode());(modern/"café.txt").write_bytes(b"latin1 dstring name\n")
    (modern/("Long-"+"abcdef"*14+".txt")).write_bytes(b"long filename content\n")
    for source in (plain,modern):
        for path in [source,*source.rglob("*")]:os.utime(path,(1600000000,1600000000))
    for name,source,options in [("iso-plain.iso",plain,[]),("iso-joliet.iso",modern,["-J","-joliet-long"]),("iso-rockridge.iso",modern,["-R"]),("iso-both.iso",modern,["-R","-J","-joliet-long"]),("udf-bridge.udf",modern,["-udf","-J","-joliet-long"])]:
        continuation=None
        if name=="iso-rockridge.iso":
            continuation=source/("CE-"+"abcdef"*29+".txt");continuation.write_bytes(b"Rock Ridge CE content\n");os.utime(continuation,(1600000000,1600000000))
        image=folder/name;command(TOOLS/"usr/bin/genisoimage","-quiet","-input-charset","utf-8","-iso-level","3",*options,"-o",image,source)
        emit(name,image,source,"Udf" if name.startswith("udf") else "Iso")
        if continuation is not None:continuation.unlink()
        if name=="iso-plain.iso":
            # Independent wire mutation: split one genuine file into two
            # legal consecutive directory records, retaining original bytes.
            data=bytearray(image.read_bytes());root=struct.unpack_from("<I",data,16*2048+158)[0]*2048;offset=root
            while data[offset]:
                size=data[offset];length=data[offset+32];identifier=data[offset+33:offset+33+length]
                if identifier.startswith(b"LARGE.BIN"):
                    record=bytearray(data[offset:offset+size]);tail=bytearray(record);first=1<<20;location=struct.unpack_from("<I",record,2)[0];total=struct.unpack_from("<I",record,10)[0]
                    record[25]|=128;struct.pack_into("<I",record,10,first);struct.pack_into(">I",record,14,first)
                    struct.pack_into("<I",tail,2,location+first//2048);struct.pack_into(">I",tail,6,location+first//2048);struct.pack_into("<I",tail,10,total-first);struct.pack_into(">I",tail,14,total-first)
                    end=root+2048;data[offset+size:end]=data[offset:end-size];data[offset:offset+size]=record;data[offset+size:offset+2*size]=tail;break
                offset+=size
            multi=folder/"iso-multi.iso";multi.write_bytes(data);emit(multi.name,multi,plain,"Iso",extra={"multi_record_offset":offset})
    udfsource=folder/"udfsource";shutil.copytree(plain,udfsource,ignore=lambda path,names:[name for name in names if name.startswith("F") and name.endswith(".TXT") and int(name[1:8])>=4])
    for name,revision,block,ad in [("udf-102.udf","1.02",2048,"short"),("udf-201.udf","2.01",2048,"long"),("udf-512.udf","1.50",512,"inicb")]:
        image=folder/name;command(TOOLS/"usr/sbin/mkudffs","--new-file","--media-type=hd","--fullvsid=1111111111111111Mlib7z","--label=MLIB7Z","--udfrev="+revision,"--ad="+ad,"-b",block,image,str((64<<20)//block))
        probe=command(TOOLS/"usr/bin/udfclient","-b",block,image,stdin="ls\nquit\n")
        volume=re.findall(r"^d[^\n]*\s([^\s]+:[^\s]+:[^\s]+:[^\s]+)$",probe,re.M)[-1]
        output=folder/(name+"-out");commands=f'cd {volume}\nlcd {folder}\nput udfsource payload\nget payload {output.name}\nsync\nquit\n'
        log=command(TOOLS/"usr/bin/udfclient","-W","-b",block,image,stdin=commands)
        if files(output)!=files(udfsource):
            actual,expected=files(output),files(udfsource)
            raise RuntimeError("udfclient byte mismatch: "+name+" missing="+str(expected.keys()-actual.keys())+" extra="+str(actual.keys()-expected.keys())+" mismatched="+str([k for k in actual.keys()&expected.keys() if actual[k]!=expected[k]])+"\n"+log[-1500:])
        emit(name,image,udfsource,"Udf","payload/",{"block_size":block,"revision":revision})
    empty=folder/"empty";empty.mkdir();image=folder/"udf-empty.udf"
    command(TOOLS/"usr/sbin/mkudffs","--new-file","--media-type=hd","--udfrev=2.01","-b","2048",image,"4096");emit(image.name,image,empty,"Udf",extra={"block_size":2048})
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
print("Generated",len(manifest["cases"]),"ISO/UDF fixtures")
