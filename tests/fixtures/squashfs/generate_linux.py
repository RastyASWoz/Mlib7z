"""WSL mksquashfs 4.6.1 fixtures; independently verify with unsquashfs."""
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent
def digest(data):return hashlib.sha256(data).hexdigest()
def command(*args):return subprocess.run(list(map(str,args)),check=True,capture_output=True,text=True).stdout
def files(directory):return {p.relative_to(directory).as_posix():{"bytes":p.stat().st_size,"sha256":digest(p.read_bytes())} for p in directory.rglob("*") if p.is_file()}
manifest={"generator":"WSL Ubuntu mksquashfs / unsquashfs 4.6.1; known source bytes","cases":{}}
with tempfile.TemporaryDirectory(prefix="mlib7z-squashfs-") as temporary:
    folder=Path(temporary);source=folder/"source";source.mkdir();(source/"nested/empty-dir").mkdir(parents=True);(source/"many").mkdir()
    (source/"empty.txt").write_bytes(b"");(source/"nested/readme.txt").write_bytes(b"SquashFS payload\n")
    (source/"Unicode-文件-U0001f680.txt").write_bytes("已知 UTF-8 内容\n".encode())
    (source/"large.bin").write_bytes(bytes((i*31+i//8192)%256 for i in range(1400123)))
    (source/"random.bin").write_bytes(random.Random(123).randbytes(300123))
    code=bytearray()
    for i in range(4096):
        address=len(code);code.extend(b"\xE8"+struct.pack("<i",0x20000-address-5)+b"\x90"*11)
    (source/"code.bin").write_bytes(code)
    with (source/"sparse.bin").open("wb") as file:file.seek(524288);file.write(b"sparse island\n");file.truncate(1048597)
    os.link(source/"large.bin",source/"hardlink.bin")
    for i in range(350):(source/"many"/f"entry-{i:04d}-with-a-long-name-to-cross-metadata.txt").write_bytes(f"file {i}\n".encode())
    expected=files(source);directories=[p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_dir()]
    cases=[(name,["-comp",name,"-tailends"]) for name in ("gzip","xz","zstd","lzma","lzo","lz4")]
    cases += [("stored",["-no-compression","-tailends"]),("no-fragments",["-comp","gzip","-no-fragments","-no-exports"]),("gzip-4k",["-comp","gzip","-b","4096","-tailends"]),("xz-bcj",["-comp","xz","-Xbcj","x86","-tailends"])]
    for name,options in cases:
        path=ROOT/(name+".squashfs")
        log=command("mksquashfs",source,path,"-noappend","-processors","1","-no-progress","-mkfs-time","1600000000","-all-time","1600000000","-force-uid","1234","-force-gid","5678",*options)
        destination=folder/(name+"-out");command("unsquashfs","-no-progress","-d",destination,path)
        if files(destination)!=expected:raise RuntimeError("Independent output mismatch: "+name)
        raw=path.read_bytes();manifest["cases"][path.name]={"archive_sha256":digest(raw),"archive_bytes":len(raw),"method":struct.unpack_from("<H",raw,20)[0],"block_size":struct.unpack_from("<I",raw,12)[0],"files":expected,"directories":directories,"mksquashfs_output":log,"reference_supported":name!="lz4"}
    empty=folder/"empty-source";empty.mkdir();path=ROOT/"empty.squashfs"
    command("mksquashfs",empty,path,"-noappend","-processors","1","-no-progress","-no-exports","-mkfs-time","1600000000","-all-time","1600000000")
    command("unsquashfs","-no-progress","-d",folder/"empty-out",path)
    raw=path.read_bytes();manifest["cases"][path.name]={"archive_sha256":digest(raw),"archive_bytes":len(raw),"method":1,"block_size":131072,"files":{},"directories":[],"reference_supported":False}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
print("Generated and independently extracted",len(manifest["cases"]),"SquashFS images")
