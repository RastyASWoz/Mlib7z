"""Build real NTFS images using isolated ntfs-3g; no OS mount or package install."""
import hashlib
import json
import lzma
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent
TOOLS=ROOT.parents[2]/"docs/archive/historical-backups/2026-10-23-f14/tools"
PACKAGE=TOOLS/"root"
ENV=dict(os.environ,LD_LIBRARY_PATH=str(PACKAGE/"lib/x86_64-linux-gnu"))
def command(*args):
    result=subprocess.run(list(map(str,args)),env=ENV,capture_output=True)
    if result.returncode:raise RuntimeError(str(args)+"\n"+result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
    return result.stdout
def digest(data):return hashlib.sha256(data).hexdigest()
command("cc","-std=gnu11","-D_GNU_SOURCE","-DHAVE_TIME_H","-DHAVE_SYS_STAT_H","-DHAVE_STDINT_H","-DHAVE_STDDEF_H","-I"+str(PACKAGE/"usr/include"),ROOT/"populate_linux.c",PACKAGE/"lib/x86_64-linux-gnu/libntfs-3g.so.89","-o",TOOLS/"populate")
manifest={"generator":"Isolated Ubuntu ntfs-3g 2022.10.3; mkntfs and external libntfs-3g; no OS mount","cases":{}}
with tempfile.TemporaryDirectory(prefix="mlib7z-ntfs-") as temporary:
    folder=Path(temporary);source=folder/"source";(source/"nested/empty-dir").mkdir(parents=True);(source/"many").mkdir()
    (source/"empty.txt").write_bytes(b"");(source/"nested/readme.txt").write_bytes(b"NTFS resident payload\n")
    (source/"Unicode-文件-🚀.txt").write_bytes("已知 NTFS 内容\n".encode())
    (source/"large.bin").write_bytes(bytes((i*31+i//8192)%256 for i in range(1400123)))
    with (source/"sparse.bin").open("wb") as file:file.seek(524288);file.write(b"sparse island\n");file.truncate(1048597)
    for i in range(180):(source/"many"/f"entry-{i:04d}-long-file-name.txt").write_bytes(f"NTFS file {i}\n".encode())
    files={p.relative_to(source).as_posix():{"bytes":p.stat().st_size,"sha256":digest(p.read_bytes())} for p in source.rglob("*") if p.is_file()}
    files["hardlink.bin"]=files["large.bin"]
    for name,sector,cluster,options in [("ntfs-4k",512,4096,[]),("ntfs-512",512,512,[]),("ntfs-compressed",512,4096,["-C"]),("ntfs-4kn",4096,4096,[])]:
        image=folder/(name+".img")
        with image.open("wb") as file:file.truncate(64*1024*1024)
        command(PACKAGE/"sbin/mkntfs","-F","-Q","-q","-T","-s",sector,"-c",cluster,"-L","Mlib7z",*options,image)
        command(TOOLS/"populate",image,source)
        for path,expected in files.items():
            raw=command(PACKAGE/"bin/ntfscat",image,"/"+path)
            if len(raw)!=expected["bytes"] or digest(raw)!=expected["sha256"]:
                (TOOLS/"generator-debug.img").write_bytes(image.read_bytes())
                raise RuntimeError(f"independent content mismatch: {name}/{path}, actual {len(raw)} / {digest(raw)}, expected {expected}")
        expected_files=dict(files)
        for path in ("$MFT","$MFTMirr","$LogFile","$AttrDef","$Bitmap","$Boot","$UpCase"):
            content=command(TOOLS/"populate","--raw",image,"/"+path) if path in ("$MFT","$MFTMirr") else command(PACKAGE/"bin/ntfscat",image,"/"+path)
            expected_files["[SYSTEM]/"+path]={"bytes":len(content),"sha256":digest(content)}
        for path in ("$Volume","$BadClus","$Secure","$Extend/$Quota","$Extend/$ObjId","$Extend/$Reparse"):
            expected_files["[SYSTEM]/"+path]={"bytes":0,"sha256":digest(b"")}
        streams={}
        for path,stream in (("large.bin","notes"),("hardlink.bin","notes"),("$Secure","$SDS"),("$UpCase","$Info")):
            content=command(PACKAGE/"bin/ntfscat","-n",stream,image,"/"+path)
            streams[("[SYSTEM]/" if path.startswith("$") else "")+path+":"+stream]={"bytes":len(content),"sha256":digest(content)}
        for i in range(20):
            content=command(PACKAGE/"bin/ntfscat","-n",f"extra-{i:02d}",image,"/large.bin")
            if content!=f"NTFS extra stream {i:02d}\n".encode():raise RuntimeError("named stream mismatch")
            for path in ("large.bin","hardlink.bin"):streams[path+f":extra-{i:02d}"]={"bytes":len(content),"sha256":digest(content)}
        raw=image.read_bytes();encoded=lzma.compress(raw);filename=name+".img.xz";(ROOT/filename).write_bytes(encoded)
        manifest["cases"][filename]={"archive_sha256":digest(encoded),"image_sha256":digest(raw),"image_bytes":len(raw),"sector_size":sector,"cluster_size":cluster,"files":expected_files,"streams":streams,"directories":["nested","nested/empty-dir","many","[SYSTEM]","[SYSTEM]/$Extend"],"reference_supported":sector==512,"reference_unsupported":["sparse.bin"] if sector==512 and not options else []}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
print("Generated and independently read",len(manifest["cases"]),"real NTFS images")
