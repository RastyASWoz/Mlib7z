"""Independent LVM2 disk layouts; validated read-only by pvck / libvslvm."""
import hashlib
import json
import lzma
from pathlib import Path
import struct
import zlib
ROOT=Path(__file__).resolve().parent;WORK=ROOT.parents[2];TOOLS=WORK/'docs/archive/historical-backups/2026-10-25-f34/tools'
UUID='0123456789abcdef0123456789abcdef';VGID='fedcba9876543210fedcba9876543210'
CASES={}


def crc(data):return (zlib.crc32(data,0xf597a6cf^0xffffffff)^0xffffffff)&0xffffffff


def uid(value):return '-'.join(value[a:b] for a,b in ((0,6),(6,10),(10,14),(14,18),(18,22),(22,26),(26,32)))


def config(lvs,device,count,seq=1,vg='VolGroup00',crlf=False,compact=False):
    lines=[f'{vg} {{',f' id = "{uid(VGID)}"',f' seqno = {seq}',' format = "lvm2"',' status = ["RESIZEABLE", "READ", "WRITE"]',' flags = []',' extent_size = 8',' max_lv = 0',' max_pv = 0',' metadata_copies = 0',' physical_volumes {','  pv0 {',f'   id = "{uid(UUID)}"','   device = "/dev/fixture-only"','   status = ["ALLOCATABLE"]','   flags = []',f'   dev_size = {device//512}','   pe_start = 2048',f'   pe_count = {count}','  }',' }',' logical_volumes {']
    for index,(name,segments) in enumerate(lvs.items()):
        lines += [f'  {name} {{',f'   id = "{uid(f"{index+1:032x}")}"','   status = ["READ", "WRITE", "VISIBLE"]','   flags = []',f'   segment_count = {len(segments)}']
        logical=0
        for i,segment in enumerate(segments):
            kind,extent,pes=segment
            lines += [f'   segment{i+1} {{',f'    start_extent = {logical}',f'    extent_count = {extent}',f'    type = "{kind}"']
            if kind=='striped':
                lines += [f'    stripe_count = {len(pes)}']
                if len(pes)>1:lines += ['    stripe_size = 1']
                lines += ['    stripes = [', ',\n'.join(f'      "pv0", {pe}' for pe in pes), '    ]']
            lines += ['   }'];logical+=extent
        lines += ['  }']
    lines += [' }','}', 'contents = "Text Format Volume Group"','version = 1','description = "Mlib7z fixture # kept inside string"','creation_host = "mlib-test"','creation_time = 1700000000','']
    text='\n'.join(lines)
    if compact:text='\n'.join(line.lstrip() for line in lines)
    return text.replace('\n','\r\n') if crlf else text


def build(name,lvs,count=32,dual=False,backup=False,wrapped=False,label=1,ignored=False,newer=False,vg='VolGroup00',crlf=False,nested=None,native=True):
    data_size=count*4096;device=1048576+data_size+(1048576 if dual else 0)
    data=bytearray(device)
    # Every sector has distinct known contents, making wrong-unit / stripe
    # ordering mistakes visible in full hashes rather than just file sizes.
    for sector in range(data_size//512):data[1048576+sector*512:1048576+(sector+1)*512]=(struct.pack('<I',sector)+bytes([sector&255])*508)
    if nested is not None:
        payload=lzma.decompress(nested.read_bytes());data[1048576+4*4096:1048576+4*4096+len(payload)]=payload
    areas=[(4096,1048576-4096)]+([(1048576+data_size,1048576)] if dual else [])
    chosen=config(lvs,device,count,seq=9 if newer else 1,vg=vg,crlf=crlf,compact=native)
    for index,(at,size) in enumerate(areas):
        text=config(lvs,device,count,seq=9 if newer and index else 1,vg=vg,crlf=crlf,compact=native).encode()+b'\0'
        offset=size-512 if wrapped else 512
        first=min(len(text),size-offset);data[at+offset:at+offset+first]=text[:first]
        if first<len(text):data[at+512:at+512+len(text)-first]=text[first:]
        header=bytearray(512);header[4:20]=b' LVM2 x[5A%r0N*>';struct.pack_into('<IQQ',header,20,1,at,size)
        struct.pack_into('<QQII',header,40,offset,len(text),crc(text),1 if ignored and index==0 else 0);struct.pack_into('<I',header,0,crc(header[4:]))
        if backup and index==0:header[0]^=1
        data[at:at+512]=header
    header=bytearray(512);header[:8]=b'LABELONE';struct.pack_into('<Q',header,8,label);struct.pack_into('<I',header,20,32);header[24:32]=b'LVM2 001';header[32:64]=UUID.encode();struct.pack_into('<Q',header,64,device)
    pos=72;struct.pack_into('<QQ',header,pos,1048576,0);pos+=32
    for at,size in areas:struct.pack_into('<QQ',header,pos,at,size);pos+=16
    pos+=16;struct.pack_into('<II',header,pos,2,1);struct.pack_into('<I',header,16,crc(header[20:]));data[label*512:(label+1)*512]=header
    expected={}
    for name_lv,segments in lvs.items():
        out=bytearray()
        for kind,extent,pes in segments:
            length=extent*4096
            if kind=='zero':out+=bytes(length);continue
            for offset in range(0,length,512):
                stripe=(offset//512)%len(pes);row=(offset//(512*len(pes)))*512;physical=1048576+pes[stripe]*4096+row
                out+=data[physical:physical+512]
        expected[name_lv+'.img']=bytes(out)
    expected['pv_pv0.img']=bytes(data[1048576:1048576+data_size]);expected['meta.txt']=chosen.encode()
    files={};lines=[]
    for index,(item,payload) in enumerate(expected.items()):
        oracle=f'{name}.{index}.raw.xz';(ROOT/'expected'/oracle).write_bytes(lzma.compress(payload));files[item]={'size':len(payload),'sha256':hashlib.sha256(payload).hexdigest(),'oracle':oracle};lines.append(f'{item}\t{oracle}\n')
    encoded=lzma.compress(data);(ROOT/(name+'.xz')).write_bytes(encoded);(ROOT/(name+'.items.tsv')).write_text(''.join(lines),encoding='utf-8')
    CASES[name+'.xz']={'format':'LVM','archive_sha256':hashlib.sha256(encoded).hexdigest(),'native_export':native,'pvck':not backup,'files':files}
    (TOOLS/'generated'/name).write_bytes(data)


def main():
    ROOT.mkdir(exist_ok=True);(ROOT/'expected').mkdir(exist_ok=True);(TOOLS/'generated').mkdir(exist_ok=True)
    basic={'alpha':[('striped',3,[2])],'beta':[('striped',2,[10])]}
    build('linear.lvm',basic)
    build('multisegment.lvm',{'alpha':[('striped',2,[8]),('striped',3,[2]),('zero',1,[])]},native=False)
    build('striped.lvm',{'alpha':[('striped',4,[2,10])]},native=False)
    build('dual-newer.lvm',basic,dual=True,newer=True,native=False)
    build('backup.lvm',basic,dual=True,backup=True,native=False)
    build('ignored.lvm',basic,dual=True,ignored=True,native=False)
    build('wrapped.lvm',basic,wrapped=True,native=False)
    build('label0.lvm',basic,label=0,native=False)
    build('label3.lvm',basic,label=3,native=False)
    build('empty.lvm',{})
    build('custom-vg.lvm',basic,vg='Data-Group',crlf=True,native=False)
    build('fat.lvm',{'system':[('striped',360,[4])]},count=370,nested=ROOT.parent/'fat/fat12.img.xz')
    build('ext.lvm',{'root':[('striped',8192,[4])]},count=8200,nested=ROOT.parent/'ext/ext2-1k.img.xz')
    (ROOT/'manifest.json').write_text(json.dumps({'cases':CASES},indent=2)+'\n',encoding='utf-8');print(f'{len(CASES)} independently constructed LVM2 files')


if __name__=='__main__':main()
