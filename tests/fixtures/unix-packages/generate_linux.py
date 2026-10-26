"""GNU ar/cpio and rpmbuild fixtures using isolated tools; no package install."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent;TOOLS=ROOT.parents[2]/"docs/archive/historical-backups/2026-10-23-f16/tools/root"
ENV=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/"usr/lib/x86_64-linux-gnu"),RPM_CONFIGDIR=str(TOOLS/"usr/lib/rpm"),LC_ALL="C.UTF-8")
CPIO=TOOLS/"usr/bin/cpio"
if not CPIO.exists():CPIO=TOOLS/"bin/cpio"
def command(*args,input=None,cwd=None):
    result=subprocess.run(list(map(str,args)),env=ENV,cwd=cwd,input=input,capture_output=True,timeout=120)
    if result.returncode:raise RuntimeError(str(args)+"\n"+result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
    return result.stdout
def sha(data):return hashlib.sha256(data).hexdigest()
def tree(root):return {p.relative_to(root).as_posix():{"bytes":p.stat().st_size,"sha256":sha(p.read_bytes())} for p in root.rglob("*") if p.is_file()}
manifest={"generator":"GNU ar; GNU cpio 2.15; rpmbuild 4.18.2; isolated packages","cases":{}}
def emit(name,data,fmt,files,dirs=None,extra=None):
    (ROOT/name).write_bytes(data);manifest["cases"][name]={"archive_sha256":sha(data),"format":fmt,"files":files,"directories":dirs or [],**(extra or {})}
def rpm_payload(data):
    def header(offset):
        count,size=struct.unpack_from(">II",data,offset+8);return offset+16+count*16+size
    offset=(header(96)+7)&~7;offset=header(offset);return data[offset:]
with tempfile.TemporaryDirectory(prefix="mlib7z-packages-") as temporary:
    folder=Path(temporary);source=folder/"source";(source/"nested/empty-dir").mkdir(parents=True)
    (source/"empty.txt").write_bytes(b"");(source/"odd.txt").write_bytes(b"odd");(source/"nested/readme.txt").write_bytes(b"Unix package payload\n")
    (source/"a-very-long-unix-archive-file-name.txt").write_bytes(b"long archive name\n")
    (source/"Unicode-文件.txt").write_bytes("UTF-8 文件\n".encode())
    (source/"large.bin").write_bytes(bytes((i*31+i//8192)%256 for i in range(1400123)))
    os.link(source/"large.bin",source/"hardlink.bin")
    for i in range(40):(source/f"small-{i:03d}.txt").write_bytes(f"small file {i}\n".encode())
    for path in [source,*source.rglob("*")]:os.utime(path,(1600000000,1600000000))
    paths=sorted(p.relative_to(source).as_posix() for p in source.rglob("*"));names=("\0".join(paths)+"\0").encode();expected=tree(source);dirs=[p for p in paths if (source/p).is_dir()]
    for fmt in ("newc","crc","odc","bin"):
        data=command(CPIO,"--null","-o","-H",fmt,input=names,cwd=source);emit(fmt+".cpio",data,"Cpio",expected,dirs)
        out=folder/(fmt+"-out");out.mkdir();command(CPIO,"-idm","--quiet",input=data,cwd=out)
        if tree(out)!=expected:raise RuntimeError("independent cpio mismatch")
    # Opposite byte order of the old binary CPIO headers (file bytes unchanged).
    data=bytearray((ROOT/"bin.cpio").read_bytes());offset=0
    while True:
        header=bytearray(data[offset:offset+26]);name_size=struct.unpack_from("<H",header,20)[0];size=(struct.unpack_from("<H",header,22)[0]<<16)|struct.unpack_from("<H",header,24)[0]
        name=data[offset+26:offset+26+name_size]
        for i in range(0,26,2):header[i],header[i+1]=header[i+1],header[i]
        data[offset:offset+26]=header
        if name.startswith(b"TRAILER!!!"):break
        offset=((offset+26+name_size+1)&~1)+((size+1)&~1)
    emit("bin-be.cpio",data,"Cpio",expected,dirs)
    flat=folder/"flat";flat.mkdir()
    for name in ("empty.txt","odd.txt","large.bin","a-very-long-unix-archive-file-name.txt","Unicode-文件.txt"):shutil.copy2(source/name,flat/name)
    archive=folder/"gnu.ar";command("ar","rcU",archive,*sorted(p.name for p in flat.iterdir()),cwd=flat);emit("gnu.ar",archive.read_bytes(),"Ar",tree(flat))
    data=bytearray(b"!<arch>\n")
    for path in sorted(flat.iterdir()):
        name=path.name.encode();name=name.ljust((len(name)+7)&~7,b"\0");payload=path.read_bytes();label=f"#1/{len(name)}";header=f"{label:<16}{1600000000:<12}{0:<6}{0:<6}{'100644':<8}{len(name)+len(payload):<10}`\n".encode();assert len(header)==60;data.extend(header+name+payload)
        if (len(name)+len(payload))%2:data.extend(b"\n")
    emit("bsd.ar",data,"Ar",tree(flat))
    # Real unsigned binary RPMs, built only from our known local sources.
    top=folder/"rpm";top.mkdir();spec=top/"sample.spec";spec.write_text(f"""Name: mlib7z-fixture
Version: 1.0
Release: 1
Summary: Mlib7z independent test fixture
License: MIT
BuildArch: noarch
AutoReqProv: no
%description
Known archive test bytes only.
%install
mkdir -p %{{buildroot}}/usr/share/mlib7z
cp -a {source}/. %{{buildroot}}/usr/share/mlib7z/
%files
/usr/share/mlib7z
""")
    for compressor,mode in (("gzip","w9.gzdio"),("bzip2","w9.bzdio"),("xz","w9.xzdio"),("zstd","w9.zstdio")):
        command(TOOLS/"usr/bin/rpmbuild","-bb","--define",f"_topdir {top}","--define",f"_binary_payload {mode}","--define","__os_install_post %{nil}","--define","__check_files %{nil}",spec)
        rpm=next((top/"RPMS").rglob("*.rpm"));data=rpm.read_bytes();cpio=command(TOOLS/"usr/bin/rpm2cpio",rpm);out=folder/(compressor+"-out");out.mkdir();command(CPIO,"-idm","--quiet",input=cpio,cwd=out)
        prefixed={"usr/share/mlib7z/"+k:v for k,v in expected.items()}
        if tree(out)!=prefixed:raise RuntimeError("independent RPM mismatch")
        emit(compressor+".rpm",data,"Rpm",prefixed,["usr/share/mlib7z",*["usr/share/mlib7z/"+p for p in dirs]],{"compressor":compressor,"payload_sha256":sha(rpm_payload(data)),"cpio_sha256":sha(cpio)})
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
print("Generated",len(manifest["cases"]),"independent Unix archives / RPMs")
