"""Tool-formatted HFS+ volumes with independently built catalogs / data extents and UDIF."""
import bz2
import hashlib
import json
import math
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import unicodedata
import zlib

ROOT=Path(__file__).resolve().parent
TOOLS=ROOT.parents[2]/"docs/archive/historical-backups/2026-10-24-f23/tools/root"


def digest(data):return dict(size=len(data),sha256=hashlib.sha256(data).hexdigest())


def node(size,kind,height,records,previous=0,next=0):
    data=bytearray(size);struct.pack_into(">IIBBHH",data,0,next,previous,kind&255,height,len(records),0)
    at=14
    for index,record in enumerate(records):
        struct.pack_into(">H",data,size-(index+1)*2,at);data[at:at+len(record)]=record;at+=len(record)
    struct.pack_into(">H",data,size-(len(records)+1)*2,at)
    assert at<=size-(len(records)+1)*2
    return data


def btree(template,records):
    size=int.from_bytes(template[32:34],"big");total=int.from_bytes(template[36:40],"big")
    groups=[];current=[];used=14
    for key,record in records:
        if used+len(record)>size-2*(len(current)+2):groups.append(current);current=[];used=14
        current.append((key,record));used+=len(record)
    if current:groups.append(current)
    leaves=len(groups);count=1+leaves+(leaves>1);assert count<=total
    header=bytearray(template[14:120]);struct.pack_into(">HIIII",header,0,2 if leaves>1 else 1 if leaves else 0,
        leaves+1 if leaves>1 else 1 if leaves else 0,len(records),1 if leaves else 0,leaves)
    struct.pack_into(">I",header,26,total-count)
    bitmap=bytearray(size-14-106-128-8)
    for i in range(count):bitmap[i//8]|=1<<(7-i%8)
    output=bytearray(len(template));output[:size]=node(size,1,0,[header,b"\0"*128,bitmap])
    for i,group in enumerate(groups,1):output[i*size:(i+1)*size]=node(size,-1,1,[record for key,record in group],i-1 if i>1 else 0,i+1 if i<leaves else 0)
    if leaves>1:
        index=[key+struct.pack(">I",i) for i,group in enumerate(groups,1) for key in [group[0][0]]]
        output[(leaves+1)*size:(leaves+2)*size]=node(size,0,2,index)
    return output


def populate(data,label):
    volume=bytearray(data[1024:1536]);block=int.from_bytes(volume[40:44],"big");total=int.from_bytes(volume[44:48],"big")
    def fork(at):
        size,clump,blocks=struct.unpack_from(">QII",volume,at);start,count=struct.unpack_from(">II",volume,at+16)
        assert count==blocks;return size,start,blocks
    allocsize,allocstart,_=fork(112);bitmap=bytearray(data[allocstart*block:allocstart*block+allocsize])
    cursor=1
    def allocate(payload,fragmented=False):
        nonlocal cursor
        required=(len(payload)+block-1)//block;extents=[];used=0
        parts=10 if fragmented else 1
        for part in range(parts):
            amount=(required-used+parts-part-1)//(parts-part)
            if not amount:continue
            while True:
                while cursor<total and bitmap[cursor//8]&(1<<(7-cursor%8)):cursor+=1
                if cursor+amount>=total:raise RuntimeError("full volume")
                if all(not(bitmap[i//8]&(1<<(7-i%8))) for i in range(cursor,cursor+amount)):break
                cursor+=1
            start=cursor
            for i in range(start,start+amount):bitmap[i//8]|=1<<(7-i%8)
            chunk=payload[used*block:(used+amount)*block];data[start*block:start*block+len(chunk)]=chunk
            extents.append((start,amount));used+=amount;cursor+=amount+(1 if fragmented else 0)
        encoded=bytearray(80);struct.pack_into(">QII",encoded,0,len(payload),0,required)
        for i,entry in enumerate(extents[:8]):struct.pack_into(">II",encoded,16+i*8,*entry)
        return encoded,extents
    stamp=2082844800+1600000000
    entries=[dict(id=2,parent=1,name=label,dir=True),dict(id=16,parent=2,name="nested",dir=True),dict(id=17,parent=2,name="empty-dir",dir=True)]
    large=bytes((i*31+i//8192)%256 for i in range(1400123))
    payloads={"large.bin":large,"overflow.bin":large,"empty.bin":b"","old.txt":b"before Unix epoch","nested/unicode-测试🚀.txt":b"unicode data","forked.bin":b"data fork"}
    payloads.update({f"leaf{i:02}.txt":f"record {i}".encode() for i in range(35)})
    expected={};overflow=[]
    for cnid,(path,payload) in enumerate(payloads.items(),32):
        parent=16 if path.startswith("nested/") else 2;name=unicodedata.normalize("NFD",path.split("/")[-1])
        datafork,extents=allocate(payload,path=="overflow.bin");resource=b"resource fork bytes"*31 if path=="forked.bin" else b""
        resourcefork,_=allocate(resource)
        entries.append(dict(id=cnid,parent=parent,name=name,dir=False,data=datafork,resource=resourcefork,old=path=="old.txt"))
        key=f"{label}/"+("nested/" if parent==16 else "")+name;expected[key]=digest(payload)
        if resource:expected[key+":rsrc"]=digest(resource)
        if len(extents)>8:
            start=sum(count for _,count in extents[:8]);key=struct.pack(">HBBII",10,0,0,cnid,start);body=bytearray(64)
            for i,pair in enumerate(extents[8:]):struct.pack_into(">II",body,i*8,*pair)
            overflow.append((key,key+body))
    records=[]
    for entry in entries:
        name=entry["name"].encode("utf-16be");key=struct.pack(">HIH",6+len(name),entry["parent"],len(name)//2)+name
        record=bytearray(88 if entry["dir"] else 248);struct.pack_into(">H",record,0,1 if entry["dir"] else 2)
        if entry["dir"]:struct.pack_into(">I",record,4,sum(e["parent"]==entry["id"] for e in entries))
        struct.pack_into(">I",record,8,entry["id"])
        for at in (12,16,20,24):struct.pack_into(">I",record,at,1 if entry.get("old") else stamp)
        struct.pack_into(">II",record,32,1000,1000);struct.pack_into(">H",record,42,0o40755 if entry["dir"] else 0o100644)
        if not entry["dir"]:record[88:168]=entry["data"];record[168:248]=entry["resource"]
        records.append(((entry["parent"],entry["name"].casefold()),key,key+record))
        tkey=struct.pack(">HIH",6,entry["id"],0)
        thread=struct.pack(">HHIH",3 if entry["dir"] else 4,0,entry["parent"],len(name)//2)+name
        records.append(((entry["id"],""),tkey,tkey+thread))
    records.sort(key=lambda entry:entry[0]);size,start,_=fork(272);original=data[start*block:start*block+size]
    data[start*block:start*block+size]=btree(original,[(key,record) for _,key,record in records])
    size,start,_=fork(192);data[start*block:start*block+size]=btree(data[start*block:start*block+size],overflow)
    data[allocstart*block:allocstart*block+allocsize]=bitmap
    struct.pack_into(">II",volume,32,len(payloads),len(entries)-len(payloads)-1)
    free=sum(not(bitmap[i//8]&(1<<(7-i%8))) for i in range(total));struct.pack_into(">I",volume,48,free)
    struct.pack_into(">I",volume,64,max(e["id"] for e in entries)+1)
    data[1024:1536]=volume;data[len(data)-1024:len(data)-512]=volume
    return expected


def adc(payload):
    # Deliberately exercise literal, 1-byte distance and 2-byte distance tokens.
    result=bytearray();result.append(0xff);result+=payload[:128];result+=bytes([60,127]);at=146
    while at<len(payload):
        length=min(67,len(payload)-at)
        if length>=4:result+=bytes([0x40+length-4,0,127])
        elif length>=3:result+=bytes([(length-3)<<2,127])
        else:result+=bytes([0x80+length-1])+payload[at:at+length]
        at+=length
    return bytes(result)


def dmg(payload,method,name="Apple_HFS",prefix=0,front=False):
    block=bytearray(204);struct.pack_into(">4sIQQQII",block,0,b"mish",1,0,len(payload)//512,0,2048,0)
    struct.pack_into(">III",block,64,2,32,zlib.crc32(payload))
    encoded=payload if method==1 else zlib.compress(payload) if method==0x80000005 else bz2.compress(payload) if method==0x80000006 else adc(payload)
    struct.pack_into(">I",block,200,2);block+=struct.pack(">IIQQQQ",method,0,0,len(payload)//512,0,len(encoded))
    block+=struct.pack(">IIQQQQ",0xffffffff,0,len(payload)//512,0,0,0)
    xml=plistlib.dumps({"resource-fork":{"blkx":[{"Name":name,"ID":"0","Data":bytes(block)}]}})
    trailer=bytearray(512);struct.pack_into(">4sIII",trailer,0,b"koly",4,512,1);struct.pack_into(">QQ",trailer,24,prefix,len(encoded))
    struct.pack_into(">II",trailer,56,1,1);struct.pack_into(">III",trailer,80,2,32,zlib.crc32(encoded))
    struct.pack_into(">QQ",trailer,216,prefix+len(encoded),len(xml));struct.pack_into(">III",trailer,352,2,32,zlib.crc32(struct.pack(">I",zlib.crc32(payload))))
    struct.pack_into(">IQ",trailer,488,1,len(payload)//512)
    return trailer+encoded+xml if front else b"\0"*prefix+encoded+xml+trailer


def multi_dmg(image):
    free=bytes(range(256))*4+b"\0"*3072
    data=bytearray();tables=[];checks=[];startsector=0
    for index,(name,payload,chunks) in enumerate((("Apple_HFS",image,[(0x80000005,image)]),("Apple_Free",free,[(1,free[:1024]),(0,free[1024:2048]),(2,free[2048:])]))):
        table=bytearray(204);struct.pack_into(">4sIQQQII",table,0,b"mish",1,startsector,len(payload)//512,0,2048,index)
        checksum=zlib.crc32(payload) if index==0 else 0;checks.append(checksum)
        if index==0:struct.pack_into(">III",table,64,2,32,checksum)
        struct.pack_into(">I",table,200,len(chunks)+1);sector=0
        for method,chunk in chunks:
            encoded=zlib.compress(chunk) if method==0x80000005 else chunk if method==1 else b""
            table+=struct.pack(">IIQQQQ",method,0,sector,len(chunk)//512,len(data),len(encoded));data+=encoded;sector+=len(chunk)//512
        table+=struct.pack(">IIQQQQ",0xffffffff,0,sector,0,0,0)
        tables.append(dict(Name=name,ID=str(index),Data=bytes(table)));startsector+=len(payload)//512
    xml=plistlib.dumps({"resource-fork":{"blkx":tables}});trailer=bytearray(512)
    struct.pack_into(">4sIII",trailer,0,b"koly",4,512,1);struct.pack_into(">QQ",trailer,24,0,len(data));struct.pack_into(">II",trailer,56,1,1)
    struct.pack_into(">III",trailer,80,2,32,zlib.crc32(data));struct.pack_into(">QQ",trailer,216,len(data),len(xml));struct.pack_into(">IQ",trailer,488,1,startsector)
    return data+xml+trailer,free


def main():
    ROOT.mkdir(exist_ok=True);cases={};env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/"usr/lib/x86_64-linux-gnu"))
    for label,options in (("plus",[]),("hfsx",["-s"]),("small-block",["-b","512"]),("empty",[])):
        path=ROOT/(label+".hfs")
        with path.open("wb") as file:file.truncate(16<<20)
        result=subprocess.run([str(TOOLS/"sbin/mkfs.hfsplus"),*options,"-v","MlibPlus",str(path)],env=env,capture_output=True)
        if result.returncode:raise RuntimeError(result.stdout+result.stderr)
        data=bytearray(path.read_bytes());files={} if label=="empty" else populate(data,"MlibPlus");path.write_bytes(data)
        cases[path.name]=dict(archive_sha256=hashlib.sha256(data).hexdigest(),format="HFS",files=files)
    data=(ROOT/"plus.hfs").read_bytes();base=17408;wrapped=bytearray(base+len(data)+4096);wrapped[base:base+len(data)]=data
    struct.pack_into(">H",wrapped,1024,0x4244);struct.pack_into(">H",wrapped,1024+18,(len(wrapped)-1024)//4096)
    struct.pack_into(">I",wrapped,1024+20,4096);struct.pack_into(">H",wrapped,1024+28,2);struct.pack_into(">HHH",wrapped,1024+124,0x482b,4,len(data)//4096)
    path=ROOT/"wrapped.hfs";path.write_bytes(wrapped);cases[path.name]=dict(cases["plus.hfs"],archive_sha256=hashlib.sha256(wrapped).hexdigest())
    for method,label in ((1,"copy"),(0x80000005,"zlib"),(0x80000006,"bzip2")):
        encoded=dmg(data,method,prefix=4096 if label=="zlib" else 0);path=ROOT/(label+".dmg");path.write_bytes(encoded)
        cases[path.name]=dict(archive_sha256=hashlib.sha256(encoded).hexdigest(),format="Dmg",files={"0.hfs":digest(data)},image="plus.hfs")
    encoded=dmg(data,0x80000005,prefix=512,front=True);path=ROOT/"front.dmg";path.write_bytes(encoded)
    cases[path.name]=dict(archive_sha256=hashlib.sha256(encoded).hexdigest(),format="Dmg",files={"0.hfs":digest(data)},image="plus.hfs")
    encoded,free=multi_dmg(data);path=ROOT/"multi.dmg";path.write_bytes(encoded);(ROOT/"free.raw").write_bytes(free)
    cases[path.name]=dict(archive_sha256=hashlib.sha256(encoded).hexdigest(),format="Dmg",files={"0.hfs":digest(data),"1.free":digest(free)},image="plus.hfs")
    payload=bytes(range(128))*4096;encoded=dmg(payload,0x80000004,"Apple_Free");path=ROOT/"adc.dmg";path.write_bytes(encoded)
    (ROOT/"adc.raw").write_bytes(payload);cases[path.name]=dict(archive_sha256=hashlib.sha256(encoded).hexdigest(),format="Dmg",files={"0.free":digest(payload)},image="adc.raw")
    (ROOT/"manifest.json").write_text(json.dumps(dict(generator="hfsprogs formatter + independent catalogs / extents / UDIF constructor",cases=cases),indent=2)+"\n",encoding="utf-8")
    print(f"Generated {len(cases)} HFS / DMG images")


if __name__=="__main__":main()
