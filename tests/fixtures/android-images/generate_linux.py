"""Independent Android sparse/LP fixtures, known payloads and native libsparse."""
import hashlib
import json
import lzma
import os
from pathlib import Path
import struct
import subprocess
import zlib
ROOT=Path(__file__).resolve().parent
WORKSPACE=ROOT.parents[2]
TOOLS=WORKSPACE/'docs/archive/historical-backups/2026-10-25-f30/tools'


def sparse(chunks,block=4096,file_header=28,chunk_header=12,crc=True):
    encoded=bytearray(file_header);raw=bytearray();count=0;blocks=0
    for kind,value in chunks:
        if kind=='raw':assert len(value)%block==0;units=len(value)//block;payload=value;magic=0xcac1;raw+=value
        elif kind=='fill':units,word=value;payload=word;magic=0xcac2;raw+=word*(units*block//4)
        elif kind=='hole':units=value;payload=b'';magic=0xcac3;raw+=bytes(units*block)
        else:units=0;payload=struct.pack('<I',zlib.crc32(raw));magic=0xcac4
        header=bytearray(chunk_header);struct.pack_into('<HHII',header,0,magic,0,units,chunk_header+len(payload));encoded+=header+payload;count+=1;blocks+=units
    struct.pack_into('<IHHHHIIII',encoded,0,0xed26ff3a,1,0,file_header,chunk_header,block,blocks,count,zlib.crc32(raw) if crc else 0)
    return encoded,bytes(raw)


def lp(parts,payloads,minor=0,slots=2,slot1=None):
    maximum=4096;logical=4096;total=4<<20;first=64;image=bytearray(total)
    for at,value in payloads:image[at:at+len(value)]=value
    geo=bytearray(52);struct.pack_into('<II',geo,0,0x616c4467,52);struct.pack_into('<III',geo,40,maximum,slots,logical);geo[8:40]=hashlib.sha256(geo).digest()
    image[4096:4096+52]=geo;image[8192:8192+52]=geo
    def metadata(partitions):
        p=bytearray();ext=bytearray();expected={};index=0
        for name,attributes,extents in partitions:
            record=bytearray(52);record[:len(name)]=name.encode();struct.pack_into('<IIII',record,36,attributes,index,len(extents),0);p+=record;raw=bytearray()
            for units,kind,data in extents:
                ext+=struct.pack('<QIQI',units,kind,data,0);index+=1
                raw+=image[data*512:data*512+units*512] if kind==0 else bytes(units*512)
            expected[name+('.img' if extents else '')]=bytes(raw)
        group=bytearray(48);group[:7]=b'default'
        device=bytearray(64);struct.pack_into('<QIIQ',device,0,first,4096,0,total);device[24:29]=b'super'
        tables=p+ext+group+device;header=bytearray(256 if minor>=2 else 128);struct.pack_into('<IHHI',header,0,0x414c5030,10,minor,len(header));struct.pack_into('<I',header,44,len(tables));header[48:80]=hashlib.sha256(tables).digest()
        offset=0
        for at,value,stride in ((80,p,52),(92,ext,24),(104,group,48),(116,device,64)):
            struct.pack_into('<III',header,at,offset,len(value)//stride,stride);offset+=len(value)
        if minor>=2:struct.pack_into('<I',header,128,1)
        header[12:44]=hashlib.sha256(header).digest();return header+tables,expected
    expected_slots={}
    for slot in range(slots):
        data,expected=metadata(slot1 if slot and slot1 is not None else parts);expected_slots[str(slot)]=expected
        for at in (12288+maximum*slot,12288+maximum*slots+maximum*slot):image[at:at+len(data)]=data
    return image,expected_slots


def main():
    (ROOT/'expected').mkdir(exist_ok=True);env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/'root/usr/lib/x86_64-linux-gnu/android')+':'+str(TOOLS/'root/usr/lib/x86_64-linux-gnu'))
    def tool(name,*args):
        result=subprocess.run([str(TOOLS/'root/usr/bin'/name),*map(str,args)],env=env,capture_output=True)
        if result.returncode:raise RuntimeError((name,args,result.returncode,result.stderr))
    fat=lzma.decompress((ROOT.parent/'fat/fat12.img.xz').read_bytes());images={};oracles={}
    raw=TOOLS/'fat.raw';raw.write_bytes(fat)
    for block in (4096,1024):
        path=TOOLS/f'tool-{block}.simg';tool('img2simg',raw,path,block);name=f'tool-{block}.simg'
        images[name]=dict(data=path.read_bytes(),format='Sparse',reference=True);oracles[name]={name.split('.')[0]+'.mbr':fat}
    pattern=bytes((i*17+i//512)%256 for i in range(8192))
    chunks=[('raw',pattern),('crc',None),('fill',(3,b'\x44\x33\x22\x11')),('hole',2),('raw',pattern[:4096]),('crc',None)]
    for name,fh,ch in (('mixed.simg',28,12),('extended-headers.simg',40,20)):
        data,raw=sparse(chunks,file_header=fh,chunk_header=ch);images[name]=dict(data=data,format='Sparse',reference=name=='mixed.simg');oracles[name]={name.split('.')[0]+'.img':raw}
    for name,chunks in (('zero.simg',[('hole',8),('crc',None)]),('empty.simg',[('crc',None)])):
        data,raw=sparse(chunks);images[name]=dict(data=data,format='Sparse',reference=True);oracles[name]={name.split('.')[0]+'.img':raw}
    half=len(fat)//2;half=half//512*512;payloads=[(1<<20,fat[:half]),(3<<20,fat[half:]),(2<<20,(b'vendor payload\n'*600)[:8192])]
    vendor_units=len(payloads[2][1])//512;assert len(payloads[2][1])%512==0
    parts=[('system_a',1,[(half//512,0,(1<<20)//512),((len(fat)-half)//512,0,(3<<20)//512)]),('vendor',0,[(8,1,0),(vendor_units,0,(2<<20)//512)]),('empty',0,[])]
    for name,minor in (('lp-basic.img',0),('lp-v12.img',2)):
        data,slots=lp(parts,payloads,minor);images[name]=dict(data=data,format='LP',reference=True,slots=slots);oracles[name]=slots['0']
    second=[('system_b',1,parts[0][2]),('zero',0,[(16,1,0)])]
    data,slots=lp(parts,payloads,slot1=second);images['lp-slots.img']=dict(data=data,format='LP',reference=True,slots=slots);oracles['lp-slots.img']=slots['0']
    data,slots=lp([],[],slots=1);images['lp-empty.img']=dict(data=data,format='LP',reference=True,slots=slots);oracles['lp-empty.img']={}
    for name,where in (('lp-geometry-backup.img',4096+8),('lp-metadata-backup.img',12288+12)):
        data=bytearray(images['lp-basic.img']['data']);data[where]^=1;images[name]=dict(data=data,format='LP',reference=False,slots=images['lp-basic.img']['slots']);oracles[name]=oracles['lp-basic.img']
    raw=TOOLS/'super.raw';raw.write_bytes(images['lp-basic.img']['data']);path=TOOLS/'sparse-super.simg';tool('img2simg',raw,path)
    images[path.name]=dict(data=path.read_bytes(),format='Sparse',reference=True);oracles[path.name]={'sparse-super.img':raw.read_bytes()}
    cases={};logs=[]
    for name,entry in images.items():
        data=bytes(entry.pop('data'));encoded=lzma.compress(data);(ROOT/(name+'.xz')).write_bytes(encoded);files={}
        def save(value):
            digest=hashlib.sha256(value).hexdigest();path=ROOT/'expected'/(digest+'.xz')
            if not path.exists():path.write_bytes(lzma.compress(value))
            return dict(size=len(value),sha256=digest)
        for file,value in oracles[name].items():files[file]=save(value)
        slots=entry.pop('slots',None)
        if slots is not None:entry['slots']={slot:{n:save(v) for n,v in contents.items()} for slot,contents in slots.items()}
        if slots is not None:
            for slot,contents in entry['slots'].items():(ROOT/(name+'.slot'+slot+'.tsv')).write_text('\n'.join('F\t'+n+'\t'+v['sha256']+'.xz' for n,v in contents.items()))
        entry.update(archive_sha256=hashlib.sha256(encoded).hexdigest(),container_sha256=hashlib.sha256(data).hexdigest(),files=files)
        cases[name+'.xz']=entry
        (ROOT/(name+'.items.tsv')).write_text('\n'.join('F\t'+n+'\t'+v['sha256']+'.xz' for n,v in files.items()))
        if entry['format']=='Sparse':
            if name=='empty.simg':logs.append(name+': zero-byte original / explicit constructor; packaged simg2img rejects empty sparse (not a native-tool pass)');continue
            image=TOOLS/name;image.write_bytes(data);decoded=TOOLS/(name+'.raw');tool('simg2img',image,decoded)
            assert decoded.read_bytes()==next(iter(oracles[name].values()));logs.append(name+': native libsparse full raw bytes PASS')
        else:logs.append(name+': independent LP constructor / SHA256 / original extent bytes')
    (ROOT/'manifest.json').write_text(json.dumps(dict(generator='Packaged AOSP libsparse + independent sparse / LP constructors',cases=cases),indent=2)+'\n')
    (WORKSPACE/'docs/archive/validation-reports/2026-10-25-f30/independent-generation.log').write_text('\n'.join(logs)+'\n');print('\n'.join(logs))


if __name__=='__main__':main()
