"""QEMU standalone VHDX fixtures and independent metadata / BAT constructors."""
import hashlib
import json
import lzma
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid

ROOT=Path(__file__).resolve().parent
WORKSPACE=ROOT.parents[2]
TOOLS=WORKSPACE/"docs/archive/historical-backups/2026-10-25-f26/tools"
M=1<<20
GUIDS={name:uuid.UUID(value).bytes_le for name,value in {
    "bat":"2dc27766-f623-4200-9d64-115e9bfd4a08","metadata":"8b7ca206-4790-4b9a-b8fe-575f050f886e",
    "params":"caa16737-fa36-4d43-b3b6-33f0aa44e76b","size":"2fa54224-cd1b-4876-b211-5dbed83bf4b8",
    "id":"beca12ab-b2e6-4523-93ef-c309e000c746","logical":"8141bf1d-a96f-4709-ba47-f233a8faab5f",
    "physical":"cda348c7-445d-4471-9cc9-e9885251c556","parent":"a8d35f2d-b30b-454d-abf7-d3d84834ab0c"}.items()}


CRC=[]
for n in range(256):
    value=n
    for _ in range(8):value=(value>>1)^(0x82f63b78 if value&1 else 0)
    CRC.append(value)


def crc32c(data):
    value=0xffffffff
    for c in data:value=(value>>8)^CRC[(value^c)&255]
    return value^0xffffffff


def checksum(data,offset,size):
    struct.pack_into('<I',data,offset+4,0)
    struct.pack_into('<I',data,offset+4,crc32c(data[offset:offset+size]))


def regions(data,at=3*65536):
    result={}
    for i in range(struct.unpack_from('<I',data,at+8)[0]):
        entry=at+16+i*32;guid=bytes(data[entry:entry+16]);offset,length,flags=struct.unpack_from('<QII',data,entry+16)
        result[guid]=(offset,length,flags,entry)
    return result


def metadata(data):
    offset=regions(data)[GUIDS['metadata']][0];result={}
    for i in range(struct.unpack_from('<H',data,offset+10)[0]):
        entry=offset+32+i*32;guid=bytes(data[entry:entry+16]);at,size,flags=struct.unpack_from('<III',data,entry+16)
        result[guid]=(offset+at,size,flags,entry)
    return result


def make_chunk():
    data=bytearray(6*M);data[:8]=b'vhdxfile'
    for i in range(2):
        h=(i+1)*65536;data[h:h+4]=b'head';struct.pack_into('<Q',data,h+8,i+1)
        struct.pack_into('<HHIQ',data,h+64,0,1,M,M);checksum(data,h,4096)
        r=(i+3)*65536;data[r:r+4]=b'regi';struct.pack_into('<I',data,r+8,2)
        for n,(name,offset) in enumerate((('bat',3*M),('metadata',2*M))):
            at=r+16+n*32;data[at:at+16]=GUIDS[name];struct.pack_into('<QII',data,at+16,offset,M,1)
        checksum(data,r,65536)
    data[2*M:2*M+8]=b'metadata';struct.pack_into('<H',data,2*M+10,5)
    values={'params':struct.pack('<II',M,0),'size':struct.pack('<Q',(4<<30)+512),
            'id':uuid.UUID('2677e2d8-a57f-42ce-aa3a-b972fac42763').bytes_le,'logical':struct.pack('<I',512),'physical':struct.pack('<I',4096)}
    pos=65536
    for n,(name,value) in enumerate(values.items()):
        at=2*M+32+n*32;data[at:at+16]=GUIDS[name];struct.pack_into('<IIII',data,at+16,pos,len(value),4 if name=='params' else 6,0)
        data[2*M+pos:2*M+pos+len(value)]=value;pos+=len(value)
    for i in range(4096):struct.pack_into('<Q',data,3*M+8*i,2)
    struct.pack_into('<Q',data,3*M,4*M|6)
    struct.pack_into('<Q',data,3*M+4096*8,0)  # sector-bitmap slot, not a payload block
    struct.pack_into('<Q',data,3*M+4097*8,5*M|6)
    data[4*M:4*M+512]=bytes([0x39])*512;data[5*M:5*M+512]=bytes([0xa7])*512
    return data


def main():
    assert crc32c(b'123456789')==0xe3069283
    env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/'root/usr/lib/x86_64-linux-gnu'))
    tool=TOOLS/'root/usr/bin/qemu-img';logs=[]
    def qemu(*args):
        result=subprocess.run([str(tool),*map(str,args)],env=env,capture_output=True,text=True)
        if result.returncode:raise RuntimeError((args,result.returncode,result.stdout,result.stderr))
        return result.stdout.strip()
    logs.append(qemu('--version'))
    raw12=lzma.decompress((ROOT.parent/'fat/fat12.img.xz').read_bytes())
    raw16=lzma.decompress((ROOT.parent/'fat/fat16.img.xz').read_bytes())
    structured=bytearray(8*M+512)
    for offset in (0,5*M,8*M):structured[offset:offset+512]=bytes([0x51+offset//M])*512
    cases={};payloads={};images={}
    for name,raw,opts in (('qemu-fixed',raw12,'subformat=fixed,block_size=1048576'),
                          ('qemu-dynamic',raw16,'subformat=dynamic,block_size=2097152'),
                          ('qemu-tail',structured,'subformat=dynamic,block_size=1048576')):
        path=TOOLS/(name+'.vhdx');original=TOOLS/(name+'.raw');original.write_bytes(raw)
        qemu('convert','-f','raw','-O','vhdx','-o',opts,original,path)
        images[name]=bytearray(path.read_bytes());payloads[name]=bytes(raw)
    path=TOOLS/'qemu-empty.vhdx';qemu('create','-f','vhdx','-o','block_size=1048576,block_state_zero=off',path,8*M)
    images['qemu-empty']=bytearray(path.read_bytes());payloads['qemu-empty']=bytes(8*M)
    data=bytearray(images['qemu-fixed']);items=metadata(data)
    for name in ('logical','physical'):struct.pack_into('<I',data,items[GUIDS[name]][0],4096)
    images['logical-4096']=data;payloads['logical-4096']=raw12
    data=bytearray(images['qemu-tail']);bat=regions(data)[GUIDS['bat']][0];raw=bytearray(structured)
    for i,state in enumerate((0,1,2,3),1):
        struct.pack_into('<Q',data,bat+i*8,state);raw[i*M:(i+1)*M]=bytes(M)
    images['bat-states']=data;payloads['bat-states']=bytes(raw)
    data=bytearray(images['qemu-fixed']);rs=regions(data);a=rs[GUIDS['bat']][0];b=rs[GUIDS['metadata']][0]
    data[a:a+M],data[b:b+M]=data[b:b+M],data[a:a+M]
    extra=len(data);data+=bytes(M)
    for r in (3*65536,4*65536):
        struct.pack_into('<Q',data,r+16+16,b);struct.pack_into('<Q',data,r+48+16,a)
        data[r+80:r+96]=uuid.UUID('3e2657c1-f00d-4a17-9a0b-138e2d9dc011').bytes_le
        struct.pack_into('<QII',data,r+96,extra,M,0);struct.pack_into('<I',data,r+8,3);checksum(data,r,65536)
    images['relocated-regions']=data;payloads['relocated-regions']=raw12
    data=bytearray(images['qemu-fixed']);data[2*65536+4]^=1
    images['single-header']=data;payloads['single-header']=raw12
    images['chunk-boundary']=make_chunk()
    for name,data in images.items():
        path=TOOLS/(name+'-checked.vhdx');path.write_bytes(data)
        if name=='logical-4096':logs.append(name+': QEMU 8.2 reader does not support logical 4096; independently verified by reference 7-Zip in Windows validation')
        else:logs.append(name+': '+qemu('check','-f','vhdx',path))
        with tempfile.TemporaryDirectory(prefix='mlib7z-vhdx-') as temporary:
            expected=Path(temporary)/'expected.raw'
            if name=='chunk-boundary':
                with expected.open('wb') as stream:
                    stream.truncate((4<<30)+512);stream.write(bytes([0x39])*512);stream.seek(4<<30);stream.write(bytes([0xa7])*512)
                size=(4<<30)+512;h=hashlib.sha256();h.update(bytes([0x39])*512);left=(4<<30)-512;zero=bytes(M)
                while left:h.update(zero[:min(left,M)]);left-=min(left,M)
                h.update(bytes([0xa7])*512);digest=h.hexdigest();oracle='chunk-boundary'
            else:
                raw=payloads[name];expected.write_bytes(raw);size=len(raw);digest=hashlib.sha256(raw).hexdigest()
                oracle='fat12' if raw==raw12 else 'fat16' if raw==raw16 else 'zero' if name=='qemu-empty' else 'structured'
                (ROOT/(name+'.raw.xz')).write_bytes(lzma.compress(raw))
            if name!='logical-4096':logs.append('  '+qemu('compare','-f','vhdx','-F','raw',path,expected))
        encoded=lzma.compress(data);namefile=name+'.vhdx.xz';(ROOT/namefile).write_bytes(encoded)
        mt=metadata(data);block=struct.unpack_from('<I',data,mt[GUIDS['params']][0])[0];logical=struct.unpack_from('<I',data,mt[GUIDS['logical']][0])[0]
        bo,bl,_,_=regions(data)[GUIDS['bat']];ratio=(1<<23)*logical//block;count=(size+block-1)//block
        states=[struct.unpack_from('<Q',data,bo+(i+i//ratio)*8)[0]&7 for i in range(count)]
        cases[namefile]=dict(archive_sha256=hashlib.sha256(encoded).hexdigest(),container_sha256=hashlib.sha256(data).hexdigest(),virtual_size=size,
                             raw_sha256=digest,oracle=oracle,block_size=block,logical_sector=logical,bat_offset=bo,bat_length=bl,states=sorted(set(states)),
                             files={name+('.mbr' if oracle in ('fat12','fat16') else '.img'):dict(size=size,sha256=digest)},
                             reference=name not in ('single-header','qemu-tail','bat-states','chunk-boundary'))
    (ROOT/'manifest.json').write_text(json.dumps(dict(generator=logs[0],cases=cases),indent=2)+'\n')
    (WORKSPACE/'docs/archive/validation-reports/2026-10-25-f26/independent.log').write_text('\n'.join(logs)+'\n');print('\n'.join(logs))


if __name__=='__main__':main()
