"""Independent VHD/VDI/VMDK/QCOW2 builders, reference-validated raw images."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid
import zlib

parser=argparse.ArgumentParser();parser.add_argument("reference",type=Path);args=parser.parse_args();reference=args.reference.resolve();root=Path(__file__).resolve().parent
small=lzma.decompress((root.parent/"fat/fat12.img.xz").read_bytes());large=lzma.decompress((root.parent/"fat/fat16.img.xz").read_bytes())
manifest={"generator":"Independent Python virtual disk builders; known FAT payloads and reference extraction","cases":{}}
def emit(name,encoded,image,fmt,metadata=None):
    compressed=lzma.compress(encoded);(root/(name+".xz")).write_bytes(compressed)
    with tempfile.TemporaryDirectory() as temporary:
        folder=Path(temporary);path=folder/("disk."+name.rsplit(".",1)[1]);path.write_bytes(encoded);destination=folder/"out"
        result=subprocess.run([str(reference),"x","-y","-t"+fmt,f"-o{destination}",str(path)],capture_output=True,timeout=20)
        if result.returncode:raise RuntimeError(name+": "+result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
        files={p.relative_to(destination).as_posix():{"bytes":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()} for p in destination.rglob("*") if p.is_file()}
        if len(files)!=1 or next(iter(files.values()))!={"bytes":len(image),"sha256":hashlib.sha256(image).hexdigest()}:raise RuntimeError(f"Raw disk mismatch {name}: {files}")
    manifest["cases"][name+".xz"]={"archive_sha256":hashlib.sha256(compressed).hexdigest(),"container_sha256":hashlib.sha256(encoded).hexdigest(),"container_bytes":len(encoded),"format":fmt,"files":files,**(metadata or {})}
def checksum(data,offset):
    result=bytearray(data);result[offset:offset+4]=bytes(4);struct.pack_into(">I",result,offset,(~sum(result))&0xFFFFFFFF);return result
def footer(image,dynamic):
    data=bytearray(512);data[:8]=b"conectix";struct.pack_into(">IIQI",data,8,2,0x10000,512 if dynamic else 0xFFFFFFFFFFFFFFFF,0)
    data[28:32]=b"pyth";struct.pack_into(">I",data,32,0x10000);data[36:40]=b"Wi2k";struct.pack_into(">QQII",data,40,len(image),len(image),(16<<16)|(16<<8)|63,3 if dynamic else 2);data[68:84]=uuid.UUID(int=42).bytes
    return checksum(data,64)
emit("fixed.vhd",small+footer(small,False),small,"VHD")
block=2*1024*1024;count=(len(large)+block-1)//block;head=footer(large,True);dynamic=bytearray(1024);dynamic[:8]=b"cxsparse";struct.pack_into(">QQIII",dynamic,8,0xFFFFFFFFFFFFFFFF,1536,0x10000,count,block);dynamic=checksum(dynamic,36)
encoded=bytearray(head+dynamic+bytes(512));bat=[0xFFFFFFFF]*count;allocated=[]
for index in range(count):
    data=large[index*block:(index+1)*block].ljust(block,b"\0")
    if not any(data):continue
    bat[index]=len(encoded)//512;bitmap=bytearray(512)
    for sector in range(block//512):
        if any(data[sector*512:(sector+1)*512]):bitmap[sector//8]|=1<<(7-sector%8)
    encoded.extend(bitmap+data);allocated.append(index)
for index,value in enumerate(bat):struct.pack_into(">I",encoded,1536+index*4,value)
encoded.extend(head);emit("dynamic.vhd",encoded,large,"VHD",{"allocated_blocks":allocated,"block_size":block,"bat_offset":1536})
for fixed,image in ((True,small),(False,large)):
    block=1<<20;count=(len(image)+block-1)//block;header=bytearray(4096);banner=b"<<< Oracle VM VirtualBox Disk Image >>>\n";header[:len(banner)]=banner
    struct.pack_into("<IIII",header,64,0xBEDA107F,0x10001,400,2 if fixed else 1);struct.pack_into("<II",header,340,512,4096);struct.pack_into("<I",header,360,512)
    struct.pack_into("<QIIII",header,368,len(image),block,0,count,0);header[392:408]=uuid.UUID(int=43).bytes_le;header[408:424]=uuid.UUID(int=44).bytes_le
    encoded=header;allocated=0
    for index in range(count):
        data=image[index*block:(index+1)*block].ljust(block,b"\0")
        if fixed or any(data):value=allocated;allocated+=1;encoded.extend(data)
        else:value=0xFFFFFFFE if index&1 else 0xFFFFFFFF
        struct.pack_into("<I",encoded,512+index*4,value)
    struct.pack_into("<I",encoded,388,allocated);emit("fixed.vdi" if fixed else "dynamic.vdi",encoded,image,"VDI",{"block_size":block,"map_offset":512})
# A standalone monolithic sparse extent, with unallocated zero grains.
grain=128*512;entries=512;count=(len(small)+grain-1)//grain;encoded=bytearray(128*512)
struct.pack_into("<IIIQQQQIQQQ",encoded,0,0x564D444B,1,1,len(small)//512,128,0,0,entries,0,1,128);encoded[73:77]=b"\n \r\n";struct.pack_into("<I",encoded,512,2)
for index in range(count):
    data=small[index*grain:(index+1)*grain].ljust(grain,b"\0")
    if any(data):struct.pack_into("<I",encoded,1024+index*4,len(encoded)//512);encoded.extend(data)
emit("sparse.vmdk",encoded,small,"VMDK",{"grain_size":grain,"directory_offset":512,"table_offset":1024})
for version,compressed in ((2,False),(3,False),(3,True)):
    cluster=4096;encoded=bytearray(cluster*5);l2=bytearray(cluster);compressed_count=0
    for index in range((len(small)+cluster-1)//cluster):
        data=small[index*cluster:(index+1)*cluster].ljust(cluster,b"\0")
        if not any(data):
            if version==3 and index&1:struct.pack_into(">Q",l2,index*8,1)
            continue
        position=len(encoded);value=(1<<63)|position;packed=data
        if compressed:
            compressor=zlib.compressobj(wbits=-12);candidate=compressor.compress(data)+compressor.flush()
            if len(candidate)<cluster:
                sectors=(len(candidate)+511)//512;value=(1<<62)|((sectors-1)<<(70-12))|position;packed=candidate;compressed_count+=1
        struct.pack_into(">Q",l2,index*8,value);encoded.extend(packed.ljust(cluster,b"\0"))
    struct.pack_into(">IIQIIQIIQQIIQ",encoded,0,0x514649FB,version,0,0,12,len(small),0,1,cluster*3,cluster,1,0,0)
    if version==3:struct.pack_into(">QQQII",encoded,72,0,0,0,4,104)
    struct.pack_into(">Q",encoded,cluster,cluster*2);struct.pack_into(">Q",encoded,cluster*3,(1<<63)|cluster*4);encoded[cluster*4:cluster*5]=l2
    for index in range(len(encoded)//cluster):struct.pack_into(">H",encoded,cluster*2+index*2,1)
    name=f"qcow{version}"+("-compressed" if compressed else "")+".qcow2";emit(name,encoded,small,"QCOW",{"cluster_size":cluster,"compressed_clusters":compressed_count,"l1_offset":cluster*3,"l2_offset":cluster*4})
(root/"manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
print(f"Generated and reference-validated {len(manifest['cases'])} virtual disks")
