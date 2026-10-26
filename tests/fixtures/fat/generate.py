"""Build standard FAT images independently, then validate with reference 7-Zip."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import random
import struct
import subprocess
import tempfile

parser=argparse.ArgumentParser();parser.add_argument("reference",type=Path);args=parser.parse_args();reference=args.reference.resolve();root=Path(__file__).resolve().parent
payloads={"PAYLOAD.BIN":random.Random(181).randbytes(180037),"nested/长文件名😀-data.bin":random.Random(818).randbytes(100003)+b"fat cluster data\n"*2000,
          "nested/readme.txt":b"lowercase short name\n","empty.txt":b"","Long Root Name.txt":b"long root filename\n"}
manifest={"generator":"Independent Python BPB / FAT / VFAT builder; reference-validated", "cases":{}}
def checksum(name):
    value=0
    for byte in name:value=(((value&1)<<7)+(value>>1)+byte)&255
    return value
def lfn(name,alias):
    raw=name.encode("utf-16le");units=list(struct.unpack("<"+"H"*(len(raw)//2),raw))+[0]
    while len(units)%13:units.append(0xFFFF)
    result=[];count=len(units)//13
    for sequence in range(count,0,-1):
        record=bytearray(32);record[0]=sequence|(0x40 if sequence==count else 0);record[11]=15;record[13]=checksum(alias)
        for offset,value in zip([1,3,5,7,9,14,16,18,20,22,24,28,30],units[(sequence-1)*13:sequence*13]):struct.pack_into("<H",record,offset,value)
        result.append(bytes(record))
    return result
for bits in (12,16,32):
    total,reserved,fat_sectors,root_entries,media={12:(2880,1,9,224,0xF0),16:(16384,1,64,512,0xF8),32:(70000,32,600,0,0xF8)}[bits]
    sectors_per_cluster=1;root_sectors=(root_entries*32+511)//512;first_data=reserved+2*fat_sectors+root_sectors
    clusters=(total-first_data)//sectors_per_cluster
    image=bytearray(total*512);boot=memoryview(image)[:512];boot[:3]=b"\xeb\x3c\x90";boot[3:11]=b"MLIB7Z  "
    struct.pack_into("<HBHBHHBHHHII",boot,11,512,1,reserved,2,root_entries,total if total<65536 else 0,media,fat_sectors if bits!=32 else 0,18,2,0,total if total>=65536 else 0)
    if bits==32:
        boot[1]=0x58
        struct.pack_into("<IHHIHH",boot,36,fat_sectors,0,0,2,1,6);boot[64]=0x80;boot[66]=0x29;struct.pack_into("<I",boot,67,0x12345678);boot[71:82]=b"MLIB7ZTEST ";boot[82:90]=b"FAT32   "
        fs=memoryview(image)[512:1024];struct.pack_into("<I",fs,0,0x41615252);struct.pack_into("<III",fs,484,0x61417272,0xFFFFFFFF,0xFFFFFFFF);struct.pack_into("<I",fs,508,0xAA550000)
    else:
        boot[36]=0x80;boot[38]=0x29;struct.pack_into("<I",boot,39,0x12345678);boot[43:54]=b"MLIB7ZTEST ";boot[54:62]=f"FAT{bits:<5}".encode()
    boot[510:512]=b"\x55\xaa"
    if bits==32:image[6*512:7*512]=boot;image[7*512:8*512]=fs
    table=bytearray(fat_sectors*512);eof={12:0xFFF,16:0xFFFF,32:0x0FFFFFFF}[bits]
    def fat(cluster,value):
        if bits==12:
            offset=cluster*3//2;previous=struct.unpack_from("<H",table,offset)[0];value=((previous&15)|(value<<4)) if cluster&1 else ((previous&0xF000)|value);struct.pack_into("<H",table,offset,value)
        elif bits==16:struct.pack_into("<H",table,cluster*2,value)
        else:struct.pack_into("<I",table,cluster*4,value)
    fat(0,(eof&~255)|media);fat(1,eof)
    # Odd-numbered clusters first, then even: files are intentionally fragmented.
    available=iter(list(range(3,clusters+2,2))+list(range(4,clusters+2,2)))
    allocations={};chains={}
    def allocate(name,data,first=None):
        count=(len(data)+511)//512
        chain=([first] if first is not None else [])+[next(available) for _ in range(count-(1 if first is not None else 0))]
        for index,cluster in enumerate(chain):
            fat(cluster,chain[index+1] if index+1<len(chain) else eof)
            start=(first_data+cluster-2)*512;image[start:start+min(512,len(data)-index*512)]=data[index*512:(index+1)*512]
        allocations[name]=chain[0] if chain else 0;chains[name]=chain
    for name,data in payloads.items():allocate(name,data)
    aliases={"PAYLOAD.BIN":(b"PAYLOAD BIN",0,False),"empty.txt":(b"EMPTY   TXT",24,False),"Long Root Name.txt":(b"LONGRO~1TXT",0,True),
             "nested":(b"NESTED     ",8,False),"empty-dir":(b"EMPTYD~1   ",0,True),"长文件名😀-data.bin":(b"LONGFI~1BIN",0,True),"readme.txt":(b"README  TXT",24,False)}
    date=((2020-1980)<<9)|(9<<5)|13;clock=(20<<11)|(26<<5)|(40//2)
    def entry(name,cluster,size,directory=False):
        alias,case,long=aliases[name];record=bytearray(32);record[:11]=alias;record[11]=16 if directory else 32;record[12]=case
        struct.pack_into("<HH",record,22,clock,date);struct.pack_into("<H",record,26,cluster&65535);struct.pack_into("<H",record,20,cluster>>16);struct.pack_into("<I",record,28,size)
        return b"".join(lfn(name,alias) if long else [])+record
    nested=entry("长文件名😀-data.bin",allocations["nested/长文件名😀-data.bin"],len(payloads["nested/长文件名😀-data.bin"]))+entry("readme.txt",allocations["nested/readme.txt"],len(payloads["nested/readme.txt"]))+bytes(32)
    allocate("nested",nested);allocate("empty-dir",bytes(32))
    def dot(name,cluster):
        record=bytearray(32);record[:11]=name.ljust(11,b" ");record[11]=16;struct.pack_into("<H",record,26,cluster&65535);struct.pack_into("<H",record,20,cluster>>16);struct.pack_into("<HH",record,22,clock,date);return bytes(record)
    for name,body in (("nested",nested),("empty-dir",bytes(32))):
        cluster=allocations[name];start=(first_data+cluster-2)*512
        directory=dot(b".",cluster)+dot(b"..",2 if bits==32 else 0)+body
        image[start:start+len(directory)]=directory
    listing=b"".join(entry(name,allocations[name],len(data)) for name,data in payloads.items() if "/" not in name)+entry("nested",allocations["nested"],0,True)+entry("empty-dir",allocations["empty-dir"],0,True)+bytes(32)
    if bits==32:allocate("/",listing,2)
    else:image[(reserved+2*fat_sectors)*512:(reserved+2*fat_sectors)*512+len(listing)]=listing
    for index in range(2):image[(reserved+index*fat_sectors)*512:(reserved+(index+1)*fat_sectors)*512]=table
    encoded=lzma.compress(image);name=f"fat{bits}.img.xz";(root/name).write_bytes(encoded)
    with tempfile.TemporaryDirectory() as temporary:
        path=Path(temporary)/"image.fat";path.write_bytes(image);destination=Path(temporary)/"out"
        result=subprocess.run([str(reference),"x","-y",f"-o{destination}",str(path)],capture_output=True,timeout=20)
        if result.returncode:raise RuntimeError(result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
        actual={p.relative_to(destination).as_posix():p.read_bytes() for p in destination.rglob("*") if p.is_file()}
        if actual!=payloads:raise RuntimeError(f"Reference tree mismatch for FAT{bits}: {list(actual)}")
    manifest["cases"][name]={"archive_sha256":hashlib.sha256(encoded).hexdigest(),"image_sha256":hashlib.sha256(image).hexdigest(),"image_bytes":len(image),"fat_bits":bits,
        "first_data_sector":first_data,"fat_sectors":fat_sectors,"reserved":reserved,"cluster_chains":chains,
        "files":{name:{"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()} for name,data in payloads.items()},"directories":["nested","empty-dir"]}
    if bits==32:
        active=bytearray(image);struct.pack_into("<H",active,40,0x81);struct.pack_into("<H",active,6*512+40,0x81)
        active[reserved*512+8:(reserved+fat_sectors)*512]=bytes(fat_sectors*512-8)
        name="fat32-active.img.xz";encoded=lzma.compress(active);(root/name).write_bytes(encoded)
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/"active.fat";path.write_bytes(active);destination=Path(temporary)/"out"
            result=subprocess.run([str(reference),"x","-y",f"-o{destination}",str(path)],capture_output=True,timeout=20)
            if result.returncode:raise RuntimeError(result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
            if {p.relative_to(destination).as_posix():p.read_bytes() for p in destination.rglob("*") if p.is_file()}!=payloads:raise RuntimeError("Active FAT reference mismatch")
        manifest["cases"][name]={**manifest["cases"]["fat32.img.xz"],"archive_sha256":hashlib.sha256(encoded).hexdigest(),"image_sha256":hashlib.sha256(active).hexdigest(),"active_fat":1}
(root/"manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
print("Generated and reference-validated FAT12 / FAT16 / FAT32 images")
