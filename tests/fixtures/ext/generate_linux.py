"""Run in WSL Ubuntu: build real Ext filesystems using e2fsprogs, no mounts."""
import hashlib
import json
import lzma
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent
def command(*args):
    return subprocess.run(list(map(str,args)),check=True,capture_output=True,text=True).stdout
def digest(data):return hashlib.sha256(data).hexdigest()
manifest={"generator":"WSL Ubuntu e2fsprogs mke2fs/debugfs 1.47.0 (no mounts)","cases":{}}
with tempfile.TemporaryDirectory(prefix="mlib7z-ext-") as temporary:
    folder=Path(temporary);source=folder/"source";source.mkdir()
    (source/"nested/empty-dir").mkdir(parents=True)
    (source/"empty.txt").write_bytes(b"")
    (source/"nested/readme.txt").write_bytes(b"Ext filesystem payload\n")
    (source/"Unicode-文件-U0001f680.txt").write_bytes("known UTF-8 content\n你好\n".encode())
    (source/"large.bin").write_bytes(bytes((i*31+i//4096)%256 for i in range(1400000)))
    with (source/"sparse.bin").open("wb") as file:
        file.seek(8192);file.write(b"first island\n");file.seek(196608);file.write(b"last island\n");file.truncate(2097152)
    # Many separate islands force an extent index node in ext4.
    with (source/"islands.bin").open("wb") as file:
        for i in range(16):file.seek(i*16384);file.write(bytes([65+i])*1024)
        file.truncate(262144)
    for path in [source,*source.rglob("*")]:os.utime(path,(1600000000,1600000000))
    files={p.relative_to(source).as_posix():{"bytes":p.stat().st_size,"sha256":digest(p.read_bytes())} for p in source.rglob("*") if p.is_file()}
    directories=["lost+found",*[p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_dir()]]
    cases=[("ext2-1k", "ext2",1024,[]),("ext2-4k","ext2",4096,[]),("ext3-1k","ext3",1024,[]),("ext4-1k","ext4",1024,[]),("ext4-4k","ext4",4096,[]),
           ("ext2-rev0-1k","ext2",1024,["-r","0","-I","128","-O","none"]),
           ("ext4-gdt-1k","ext4",1024,["-O","^metadata_csum,^64bit,uninit_bg"]),
           ("ext4-seed-4k","ext4",4096,["-O","metadata_csum_seed"])]
    for name,fmt,block,extra in cases:
        image=folder/(name+".img")
        command("mke2fs","-q","-F","-t",fmt,"-b",block,"-d",source,"-U","11111111-2222-3333-4444-555555555555",*extra,image,"32M")
        # Reserved unwritten extents must read as zeros rather than physical bytes.
        if fmt=="ext4":
            command("debugfs","-w","-R","fallocate /sparse.bin 96 111",image)
        metadata={file:command("debugfs","-R","stat /"+file,image) for file in ("large.bin","sparse.bin","islands.bin","nested/readme.txt")}
        # Independently dump the sparse file, including absent whole indirect
        # subtrees, and compare against the actual source (7-Zip cannot decode
        # that particular sparse layout for 1 KiB Ext2/3 images).
        dumped=folder/"sparse-dump";command("debugfs","-R",f"dump /sparse.bin {dumped}",image)
        if dumped.read_bytes()!=(source/"sparse.bin").read_bytes():raise RuntimeError("debugfs sparse mismatch")
        data=image.read_bytes();encoded=lzma.compress(data);filename=name+".img.xz";(ROOT/filename).write_bytes(encoded)
        expected=dict(files);dirs=list(directories)
        if fmt!="ext2":
            journal=folder/"journal";command("debugfs","-R",f"dump <8> {journal}",image)
            raw=journal.read_bytes();expected["[SYS]/Journal"]={"bytes":len(raw),"sha256":digest(raw)};dirs.append("[SYS]")
        manifest["cases"][filename]={"archive_sha256":digest(encoded),"image_sha256":digest(data),"image_bytes":len(data),"block_size":block,"format":fmt,"files":expected,"directories":dirs,"debugfs_stat":metadata,
                                    "debugfs_sparse_sha256":digest(dumped.read_bytes()),"reference_unsupported":["sparse.bin"] if fmt!="ext4" and block==1024 else []}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
print("Generated",len(manifest["cases"]),"real Ext images")
