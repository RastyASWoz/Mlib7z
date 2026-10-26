"""Packaged LZFSE encoder, separate upstream v1 adapter, and valid UDIF frames."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import random
import struct
import subprocess
import zlib

ROOT=Path(__file__).resolve().parent
WORKSPACE=ROOT.parents[2]
TOOLS=WORKSPACE/"docs/archive/historical-backups/2026-10-24-f24/tools"


def blocks(data):
    result=[];at=0
    while at<len(data):
        magic=data[at:at+4];raw=0;size=4;header=4
        if magic==b"bvx$":result.append(dict(magic="bvx$",offset=at,header=4,raw=0,packed=0));break
        raw=int.from_bytes(data[at+4:at+8],"little")
        if magic==b"bvx-":header=8;size=raw
        elif magic==b"bvxn":header=12;size=int.from_bytes(data[at+8:at+12],"little")
        elif magic==b"bvx1":header=772;size=int.from_bytes(data[at+8:at+12],"little")
        elif magic==b"bvx2":
            a,b,c=struct.unpack_from("<3Q",data,at+8);header=c&0xffffffff;size=((a>>20)&0xfffff)+((b>>40)&0xfffff)
        else:raise ValueError(magic)
        result.append(dict(magic=magic.decode(),offset=at,header=header,raw=raw,packed=size));at+=header+size
    return result


def dmg(encoded,raw):
    table=bytearray(204);struct.pack_into(">4sIQQQII",table,0,b"mish",1,0,len(raw)//512,0,2048,0)
    struct.pack_into(">III",table,64,2,32,zlib.crc32(raw));struct.pack_into(">I",table,200,2)
    table+=struct.pack(">IIQQQQ",0x80000007,0,0,len(raw)//512,0,len(encoded));table+=struct.pack(">IIQQQQ",0xffffffff,0,len(raw)//512,0,0,0)
    xml=plistlib.dumps({"resource-fork":{"blkx":[dict(Name="Apple_HFS" if raw[1024:1026] in (b"H+",b"HX") else "Apple_Free",Data=bytes(table))]}})
    trailer=bytearray(512);struct.pack_into(">4sIII",trailer,0,b"koly",4,512,1);struct.pack_into(">QQ",trailer,24,0,len(encoded))
    struct.pack_into(">II",trailer,56,1,1);struct.pack_into(">III",trailer,80,2,32,zlib.crc32(encoded));struct.pack_into(">QQ",trailer,216,len(encoded),len(xml))
    struct.pack_into(">III",trailer,352,2,32,zlib.crc32(struct.pack(">I",zlib.crc32(raw))));struct.pack_into(">IQ",trailer,488,1,len(raw)//512)
    return encoded+xml+trailer


def main():
    (ROOT/"expected").mkdir(exist_ok=True)
    env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/"root/usr/lib/x86_64-linux-gnu"))
    tool=TOOLS/"root/usr/bin/lzfse";source=next((TOOLS/"source").iterdir())/"src"
    converter=TOOLS/"v2_to_v1"
    result=subprocess.run(["cc","-O2","-I"+str(source),str(ROOT/"v2_to_v1.c"),str(source/"lzfse_fse.c"),str(source/"lzvn_decode_base.c"),"-o",str(converter)],capture_output=True)
    if result.returncode:raise RuntimeError(result.stdout+result.stderr)
    payloads={"empty":b"","tiny":b"abc","lzvn":bytes(range(16))*128,"v2":(b"Modern LZFSE repeat "*40)[:512]*256,
              "raw":random.Random(240).randbytes(32768),"large":random.Random(241).randbytes(65536)*40,
              "hfs":(ROOT.parent/"hfs-dmg/plus.hfs").read_bytes()}
    encoded={}
    for name,data in payloads.items():
        raw=ROOT/"expected"/(name+".bin");raw.write_bytes(data);path=ROOT/(name+".lzfse")
        if name in ("empty","raw"):path.write_bytes(b"bvx-"+struct.pack("<I",len(data))+data+b"bvx$")
        else:
            r=subprocess.run([str(tool),"-encode","-i",str(raw),"-o",str(path)],env=env,capture_output=True)
            if r.returncode:raise RuntimeError(r.stdout+r.stderr)
        encoded[name]=path.read_bytes()
    r=subprocess.run([str(converter),str(ROOT/"large.lzfse"),str(ROOT/"v1.lzfse")],capture_output=True)
    if r.returncode:raise RuntimeError(r.stdout+r.stderr)
    encoded["v1"]=(ROOT/"v1.lzfse").read_bytes();payloads["v1"]=payloads["large"]
    prefix=bytes(range(256))*2
    encoded["mixed"]=b"bvx-"+struct.pack("<I",len(prefix))+prefix+encoded["v2"][:-4]+encoded["lzvn"]
    payloads["mixed"]=prefix+payloads["v2"]+payloads["lzvn"]
    original=encoded["v2"];layout=blocks(original);assert len(layout)==2 and layout[0]["magic"]=="bvx2",layout
    header=bytearray(original[:32]);struct.pack_into("<I",header,24,32)
    encoded["reuse"]=original[:-4]+header+original[layout[0]["header"]:-4]+b"bvx$";payloads["reuse"]=payloads["v2"]*2
    cases={}
    for name,data in encoded.items():
        path=ROOT/(name+".lzfse");path.write_bytes(data);(ROOT/"expected"/(name+".bin")).write_bytes(payloads[name])
        cases[path.name]=dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="codec",expected="expected/"+name+".bin",size=len(payloads[name]),blocks=blocks(data))
        if payloads[name] and len(payloads[name])%512==0:
            archive=dmg(data,payloads[name]);path=ROOT/(name+".dmg");path.write_bytes(archive)
            cases[path.name]=dict(archive_sha256=hashlib.sha256(archive).hexdigest(),format="Dmg",expected="expected/"+name+".bin",files={"0.hfs" if name=="hfs" else "0.free":dict(size=len(payloads[name]),sha256=hashlib.sha256(payloads[name]).hexdigest())})
    assert blocks(encoded["lzvn"])[0]["magic"]=="bvxn"
    assert blocks(encoded["v1"])[0]["magic"]=="bvx1"
    (ROOT/"manifest.json").write_text(json.dumps(dict(generator="independent packaged LZFSE 1.0 plus separate upstream v1 / frame constructors",cases=cases),indent=2)+"\n",encoding="utf-8")
    print(f"Generated {len(encoded)} raw frames and {sum(c['format']=='Dmg' for c in cases.values())} DMGs")


if __name__=="__main__":main()
