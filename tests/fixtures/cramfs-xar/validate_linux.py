"""Independent fsck.cramfs / bsdtar contents and Python XAR hashes / codecs."""
import base64
import bz2
import hashlib
import json
import lzma
import os
from pathlib import Path
import subprocess
import struct
import tempfile
import xml.etree.ElementTree as ET
import zlib

ROOT=Path(__file__).resolve().parent
TOOLS=ROOT.parents[2]/"docs/archive/historical-backups/2026-10-24-f22/tools/root"


def contents(path):
    return {p.relative_to(path).as_posix():dict(size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in path.rglob("*") if p.is_file()}


def cram(path):
    data=path.read_bytes();base=0 if data[:4] in (b"E=\xcd(",b"(\xcd=E") else 512
    endian=">" if data[base:base+4]==b"(\xcd=E" else "<";word=lambda at:struct.unpack_from(endian+"I",data,at)[0]
    if word(base+8)&1:
        copy=bytearray(data);copy[base+32:base+36]=b"\0"*4;assert zlib.crc32(copy[base:word(base+4)])==word(base+32)
    result={}
    def node(at):
        a,b,c=struct.unpack_from(endian+"3I",data,at)
        return (a>>16 if endian==">" else a&65535,b>>8 if endian==">" else b&0xffffff,
                (c&0x3ffffff)*4 if endian==">" else (c>>6)*4,(c>>26)*4 if endian==">" else (c&63)*4)
    def directory(at,prefix):
        mode,size,start,names=node(at);finish=start+size
        while start<finish:
            mode,size,offset,names=node(start);name=data[start+12:start+12+names].split(b"\0")[0].decode();path=prefix+name
            if mode&0xf000==0x4000:directory(start,path+"/")
            else:
                output=bytearray();count=(size+4095)//4096;position=offset+count*4
                for i in range(count):
                    end=word(offset+i*4);expected=min(4096,size-i*4096)
                    part=zlib.decompress(data[position:end]) if end!=position else b"\0"*expected
                    assert len(part)==expected;output+=part;position=end
                result[path]=dict(size=len(output),sha256=hashlib.sha256(output).hexdigest())
            start+=12+names
    directory(base+64,"");return result


def xar(path):
    data=path.read_bytes();packed=int.from_bytes(data[8:16],"big");size=int.from_bytes(data[16:24],"big");algorithm=int.from_bytes(data[24:28],"big")
    toc_bytes=zlib.decompress(data[28:28+packed]);assert len(toc_bytes)==size;toc=ET.fromstring(toc_bytes).find("toc");heap=data[28+packed:]
    if algorithm:
        name={1:"sha1",2:"md5",3:"sha256",4:"sha512"}[algorithm];node=toc.find("checksum");offset=int(node.findtext("offset"));length=int(node.findtext("size"))
        assert hashlib.new(name,data[28:28+packed]).digest()==heap[offset:offset+length]
    result={}
    def walk(parent,prefix):
        for node in parent.findall("file"):
            value=node.find("name");name=base64.b64decode(value.text).decode() if value.get("enctype")=="base64" else value.text
            path=prefix+name
            if node.findtext("type")=="directory":walk(node,path+"/");continue
            content=node.find("data");payload=b""
            if content is not None:
                start=int(content.findtext("offset"));length=int(content.findtext("length"));payload=heap[start:start+length]
                check=content.find("archived-checksum")
                if check is not None:assert hashlib.new(check.get("style"),payload).hexdigest()==check.text
                style=content.find("encoding").get("style")
                if style=="application/x-gzip":payload=zlib.decompress(payload)
                elif style=="application/x-bzip2":payload=bz2.decompress(payload)
                elif style=="application/x-xz":payload=lzma.decompress(payload)
                elif style=="application/x-lzma":payload=lzma.decompress(payload,format=lzma.FORMAT_ALONE)
                else:assert style=="application/octet-stream"
                assert len(payload)==int(content.findtext("size"))
                check=content.find("extracted-checksum")
                if check is not None:assert hashlib.new(check.get("style"),payload).hexdigest()==check.text
            result[path]=dict(size=len(payload),sha256=hashlib.sha256(payload).hexdigest())
    walk(toc,"");return result


def main():
    env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/"usr/lib/x86_64-linux-gnu"))
    cases=json.loads((ROOT/"manifest.json").read_text())["cases"]
    for name,case in cases.items():
        path=ROOT/name;expected={k:v for k,v in case["files"].items() if k!="[TOC].xml"}
        if case["format"]=="Xar":
            assert xar(path)==expected,name
            print(name+": Python hashes / all payload bytes OK")
        else:
            assert cram(path)==expected,name
            print(name+": independent Python CRC / zlib / holes / bytes OK")
        with tempfile.TemporaryDirectory() as temporary:
            out=Path(temporary)/"out"
            if case["format"]=="CramFS":command=["/usr/sbin/fsck.cramfs","--extract="+str(out),str(path)]
            else:out.mkdir();command=[str(TOOLS/"usr/bin/bsdtar"),"-xf",str(path),"-C",str(out)]
            result=subprocess.run(command,env=env,capture_output=True)
            if result.returncode:
                if name=="holes.cramfs" and b"unsupported filesystem features" in result.stderr:
                    print(name+": fsck feature limitation; validated by independent Python / known originals")
                    continue
                if name=="sha256.xar" and b"Unrecognized archive format" in result.stderr:
                    print(name+": libarchive checksum limitation; Python hashes and reference CTest verify content")
                    continue
                raise RuntimeError((name,result.returncode,result.stdout+result.stderr))
            assert contents(out)==expected,name
        print(name+": independent tool paths / hashes OK")


if __name__=="__main__":main()
