"""Independent util-linux CramFS and libarchive XAR fixtures; no modern engine calls."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zlib

ROOT=Path(__file__).resolve().parent
TOOLS=ROOT.parents[2]/"docs/archive/historical-backups/2026-10-24-f22/tools/root"


def digest(data):return dict(size=len(data),sha256=hashlib.sha256(data).hexdigest())


def main():
    (ROOT/"expected").mkdir(exist_ok=True)
    large=bytes((i*31+i//8192)%256 for i in range(1400123))
    payloads={"large.bin":large,"copy.bin":large,"zero.bin":b"\0"*8193,"empty.bin":b"", "nested/child.txt":b"nested bytes\x00\xff"}
    for name,data in payloads.items():
        p=ROOT/"expected"/name;p.parent.mkdir(exist_ok=True,parents=True);p.write_bytes(data)
    cases={}
    with tempfile.TemporaryDirectory() as temporary:
        source=Path(temporary)/"tree";source.mkdir()
        for name,data in payloads.items():
            p=source/name;p.parent.mkdir(exist_ok=True,parents=True);p.write_bytes(data);os.utime(p,(1600000000,1600000000))
        (source/"empty-dir").mkdir()
        for label,options in (("little",["-N","little"]),("big",["-N","big"]),("holes",["-z"]),("padded",["-p"])):
            path=ROOT/(label+".cramfs")
            r=subprocess.run(["/usr/sbin/mkfs.cramfs",*options,str(source),str(path)],capture_output=True)
            if r.returncode:raise RuntimeError(r.stdout+r.stderr)
            data=path.read_bytes();cases[path.name]=dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="CramFS",files={k:digest(v) for k,v in payloads.items()})
        empty=Path(temporary)/"empty";empty.mkdir();path=ROOT/"empty.cramfs"
        subprocess.run(["/usr/sbin/mkfs.cramfs",str(empty),str(path)],check=True,capture_output=True)
        cases[path.name]=dict(archive_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),format="CramFS",files={})
        data=bytearray((ROOT/"little.cramfs").read_bytes());struct.pack_into("<I",data,8,int.from_bytes(data[8:12],"little")&~1);data[32:36]=b"\0"*4
        path=ROOT/"version1.cramfs";path.write_bytes(data)
        cases[path.name]=dict(cases["little.cramfs"],archive_sha256=hashlib.sha256(data).hexdigest())
        unicode_files={"a & b.txt":b"XML entities", "unicode-测试🚀.txt":b"UTF-8 name bytes"}
        for name,data in unicode_files.items():
            (source/name).write_bytes(data);(ROOT/"expected"/name).write_bytes(data)
        payloads.update(unicode_files)
        env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/"usr/lib/x86_64-linux-gnu"))
        for method in ("none","gzip","bzip2","lzma","xz"):
            path=ROOT/(method+".xar")
            r=subprocess.run([str(TOOLS/"usr/bin/bsdtar"),"--format=xar","--options=xar:compression="+method,"-cf",str(path),*sorted(payloads),"empty-dir"],cwd=source,env=env,capture_output=True)
            if r.returncode:raise RuntimeError(r.stdout+r.stderr)
            data=path.read_bytes();packed=int.from_bytes(data[8:16],"big");xml=zlib.decompress(data[28:28+packed])
            xmlpath=ROOT/(method+".toc.xml");xmlpath.write_bytes(xml)
            cases[path.name]=dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="Xar",method=method,reference=method in ("none","gzip","bzip2"),
                                 toc=xmlpath.name,files={**{k:digest(v) for k,v in payloads.items()},"[TOC].xml":digest(xml)})
        # SHA256 TOC and per-file digests, built independently with ElementTree.
        original=(ROOT/"gzip.xar").read_bytes();packed=int.from_bytes(original[8:16],"big");heap=original[28+packed:]
        tree=ET.fromstring(zlib.decompress(original[28:28+packed]));toc=tree.find("toc");checksum=toc.find("checksum")
        checksum.set("style","sha256");checksum.find("size").text="32"
        for file in toc.iter("file"):
            entry=file.find("data")
            if entry is None:continue
            start=int(entry.findtext("offset"));length=int(entry.findtext("length"));payload=heap[start:start+length]
            entry.find("offset").text=str(start+12)
            for tag,value in (("archived-checksum",payload),("extracted-checksum",zlib.decompress(payload))):
                node=entry.find(tag);node.set("style","sha256");node.text=hashlib.sha256(value).hexdigest()
        xml=ET.tostring(tree,encoding="utf-8",xml_declaration=True);compressed=zlib.compress(xml)
        data=struct.pack(">4sHHQQI",b"xar!",28,1,len(compressed),len(xml),3)+compressed+hashlib.sha256(compressed).digest()+heap[20:]
        path=ROOT/"sha256.xar";path.write_bytes(data);(ROOT/"sha256.toc.xml").write_bytes(xml)
        cases[path.name]=dict(cases["gzip.xar"],archive_sha256=hashlib.sha256(data).hexdigest(),toc="sha256.toc.xml",files={**{k:digest(v) for k,v in payloads.items()},"[TOC].xml":digest(xml)})
        tree=ET.fromstring(zlib.decompress(original[28:28+packed]));toc=tree.find("toc");checksum=toc.find("checksum")
        checksum.set("style","none");checksum.find("size").text="0"
        for entry in toc.iter("data"):entry.find("offset").text=str(int(entry.findtext("offset"))-20)
        xml=ET.tostring(tree,encoding="utf-8",xml_declaration=True);compressed=zlib.compress(xml)
        data=struct.pack(">4sHHQQI",b"xar!",28,1,len(compressed),len(xml),0)+compressed+heap[20:]
        path=ROOT/"no-toc-hash.xar";path.write_bytes(data);(ROOT/"no-toc-hash.toc.xml").write_bytes(xml)
        cases[path.name]=dict(cases["gzip.xar"],archive_sha256=hashlib.sha256(data).hexdigest(),toc="no-toc-hash.toc.xml",files={**{k:digest(v) for k,v in payloads.items()},"[TOC].xml":digest(xml)})
        path=ROOT/"empty.xar"
        r=subprocess.run([str(TOOLS/"usr/bin/bsdtar"),"--format=xar","-cf",str(path),"--files-from","/dev/null"],env=env,capture_output=True)
        if r.returncode:raise RuntimeError(r.stdout+r.stderr)
        unused=ROOT.parents[2]/"docs/archive/historical-backups/2026-10-24-f22/tool-output";unused.mkdir(exist_ok=True)
        (unused/"bsdtar-empty.xar").write_bytes(path.read_bytes())
        xml=b'<?xml version="1.0" encoding="UTF-8"?><xar><toc><checksum style="sha1"><offset>0</offset><size>20</size></checksum></toc></xar>'
        compressed=zlib.compress(xml);data=struct.pack(">4sHHQQI",b"xar!",28,1,len(compressed),len(xml),1)+compressed+hashlib.sha1(compressed).digest();path.write_bytes(data)
        (ROOT/"empty.toc.xml").write_bytes(xml)
        cases[path.name]=dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="Xar",method="gzip",empty=True,toc="empty.toc.xml",files={"[TOC].xml":digest(xml)})
    (ROOT/"manifest.json").write_text(json.dumps(dict(generator="util-linux mkfs.cramfs / libarchive bsdtar plus SHA256 constructor",cases=cases),indent=2)+"\n",encoding="utf-8")
    print(f"Generated {len(cases)} CramFS / XAR fixtures")


if __name__=="__main__":main()
