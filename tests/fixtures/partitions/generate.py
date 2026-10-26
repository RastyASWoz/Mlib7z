"""Independent MBR/EBR/GPT builders wrapping reference-validated FAT volumes."""
import argparse
from collections import Counter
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
fat=root.parent/"fat";small=lzma.decompress((fat/"fat12.img.xz").read_bytes());large=lzma.decompress((fat/"fat16.img.xz").read_bytes())
manifest={"generator":"Independent Python partition tables, known FAT payloads, reference-validated","cases":{}}
def part(kind,start,sectors):return struct.pack("<B3sB3sII",0,b"\xfe\xff\xff",kind,b"\xfe\xff\xff",start,sectors)
def emit(name,image,payloads,metadata):
    encoded=lzma.compress(image);(root/name).write_bytes(encoded)
    with tempfile.TemporaryDirectory() as temporary:
        folder=Path(temporary);path=folder/"disk.img";path.write_bytes(image);destination=folder/"out"
        result=subprocess.run([str(reference),"x","-y","-t"+metadata["format"],f"-o{destination}",str(path)],capture_output=True,timeout=20)
        if result.returncode:raise RuntimeError(name+": "+result.stdout.decode(errors="replace")+result.stderr.decode(errors="replace"))
        files={p.relative_to(destination).as_posix():{"bytes":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()} for p in destination.rglob("*") if p.is_file()}
        actual=Counter((v["bytes"],v["sha256"]) for v in files.values());expected=Counter((len(v),hashlib.sha256(v).hexdigest()) for v in payloads)
        if actual!=expected:raise RuntimeError(f"Partition byte mismatch {name}: {files}")
    manifest["cases"][name]={"archive_sha256":hashlib.sha256(encoded).hexdigest(),"image_sha256":hashlib.sha256(image).hexdigest(),"image_bytes":len(image),"files":files,**metadata}
for sector in (512,4096):
    first=1048576//sector;second=((first+len(small)//sector+first-1)//first)*first;total=second+len(large)//sector
    image=bytearray(total*sector);image[510:512]=b"\x55\xaa";image[446:462]=part(1,first,len(small)//sector);image[462:478]=part(6,second,len(large)//sector)
    image[first*sector:first*sector+len(small)]=small;image[second*sector:second*sector+len(large)]=large
    emit(f"mbr-{sector}.img.xz",image,[small,large],{"format":"MBR","sector_size":sector})
# Extended container ends exactly at the final logical partition, avoiding
# an additional unallocated-tail item in reference 7-Zip's representation.
extended=6144;ebr2=12288;logical1=8192;logical2=14336;total=logical2+len(large)//512
image=bytearray(total*512);image[510:512]=b"\x55\xaa";image[446:462]=part(1,2048,len(small)//512);image[462:478]=part(15,extended,total-extended)
for table,first,payload in ((extended,logical1,small),(ebr2,logical2,large)):
    image[table*512+510:table*512+512]=b"\x55\xaa";image[table*512+446:table*512+462]=part(1 if payload is small else 6,first-table,len(payload)//512);image[first*512:first*512+len(payload)]=payload
image[extended*512+462:extended*512+478]=part(15,ebr2-extended,total-ebr2);image[2048*512:2048*512+len(small)]=small
emit("mbr-extended.img.xz",image,[small,small,large],{"format":"MBR","sector_size":512,"extended_lba":extended,"second_ebr_lba":ebr2})
basic=uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
for sector in (512,4096):
    count=128;entry_size=128;table_size=count*entry_size;table_sectors=(table_size+sector-1)//sector
    first=1048576//sector;second=((first+len(small)//sector+first-1)//first)*first;total=second+len(large)//sector+table_sectors+1
    image=bytearray(total*sector);image[510:512]=b"\x55\xaa";image[446:462]=part(0xEE,1,total-1)
    table=bytearray(table_size)
    for index,(start,payload,label) in enumerate(((first,small,"System😀"),(second,large,"Data"))):
        offset=index*entry_size;table[offset:offset+16]=basic;table[offset+16:offset+32]=uuid.UUID(int=index+2).bytes_le
        struct.pack_into("<QQQ",table,offset+32,start,start+len(payload)//sector-1,0);name=label.encode("utf-16le");table[offset+56:offset+56+len(name)]=name
        image[start*sector:start*sector+len(payload)]=payload
    crc=zlib.crc32(table)
    def header(current,alternate,table_lba):
        data=bytearray(sector);data[:8]=b"EFI PART";struct.pack_into("<IIIIQQQQ",data,8,0x10000,92,0,0,current,alternate,2+table_sectors,total-table_sectors-2)
        data[56:72]=uuid.UUID(int=123).bytes_le;struct.pack_into("<QIII",data,72,table_lba,count,entry_size,crc);struct.pack_into("<I",data,16,zlib.crc32(data[:92]));return data
    image[2*sector:2*sector+table_size]=table;image[(total-table_sectors-1)*sector:(total-1)*sector]=table
    image[sector:2*sector]=header(1,total-1,2);image[(total-1)*sector:]=header(total-1,1,total-table_sectors-1)
    emit(f"gpt-{sector}.img.xz",image,[small,large],{"format":"GPT","sector_size":sector,"primary_table_lba":2,"backup_lba":total-1})
(root/"manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
print(f"Generated and reference-validated {len(manifest['cases'])} partition images")
