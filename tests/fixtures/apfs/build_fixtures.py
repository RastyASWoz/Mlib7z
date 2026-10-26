"""Real APFS tool images plus independently constructed parser micro-images.

Micro-images are read-tree fixtures, not mountable production filesystems: they
do not attempt to construct a complete allocator / spaceman implementation.
"""
import hashlib
import json
import lzma
from pathlib import Path
import struct
ROOT=Path(__file__).resolve().parent;WORK=ROOT.parents[2];TOOLS=WORK/'docs/archive/historical-backups/2026-10-25-f35/tools'
CASES={};NS=1660000000123456700


def seal(block):
    a=b=0
    for word in struct.unpack_from('<'+'I'*((len(block)-8)//4),block,8):a+=word;b+=a
    a%=0xffffffff;b%=0xffffffff;low=0xffffffff-(a+b)%0xffffffff;high=0xffffffff-(a+low)%0xffffffff
    struct.pack_into('<Q',block,0,(high<<32)|low);return block


def obj(size,oid,kind,xid=10,subtype=0):
    block=bytearray(size);struct.pack_into('<QQII',block,8,oid,xid,kind,subtype);return block


def node(bs,oid,records,physical=False,leaf=True,root=True,total=None,nodes=1,table_offset=0):
    data=obj(bs,oid,(0x40000000 if physical else 0)|(2 if root else 3),subtype=11 if physical else 14)
    fixed=physical;flags=(1 if root else 0)|(2 if leaf else 0)|(4 if fixed else 0);entry=4 if fixed else 8
    struct.pack_into('<HHIHH',data,32,flags,0 if leaf else 1,len(records),table_offset,len(records)*entry)
    end=bs-(40 if root else 0);keys=56+table_offset+len(records)*entry;at=keys;val=end
    for i,(key,value) in enumerate(records):
        val-=len(value);assert at+len(key)<=val
        if fixed:struct.pack_into('<HH',data,56+table_offset+i*entry,at-keys,end-val)
        else:struct.pack_into('<HHHH',data,56+table_offset+i*entry,at-keys,len(key),end-val,len(value))
        data[at:at+len(key)]=key;at+=len(key);data[val:val+len(value)]=value
    if root:struct.pack_into('<IIIIIIQQ',data,end,16 if physical else 0,bs,16 if fixed else 0,16 if fixed else 0,0,0,total if total is not None else len(records),nodes)
    return seal(data)


def inode(parent,stream,mode,size,name,links=1):
    data=bytearray(92);struct.pack_into('<QQQQQQQIIIIIIHHQ',data,0,parent,stream,NS,NS,NS,NS,0,links,0,1,0,501,20,mode,0,0)
    fields=[(4,name.encode()+b'\0')]
    if mode&0xf000==0x8000:fields.append((8,struct.pack('<QQQQQ',size,(size+4095)//4096*4096,0,0,0)))
    body=b''.join(value+bytes((-len(value))%8) for _,value in fields)
    data+=struct.pack('<HH',len(fields),len(body))+b''.join(struct.pack('<BBH',kind,0,len(value)) for kind,value in fields)+body
    return data


def key(oid,kind,extra=b''):return struct.pack('<Q',oid|(kind<<60))+extra


def save(filename,data,items,reference=True,provenance='independent read-tree fixture'):
    files={};directories=[];lines=[]
    for index,item in enumerate(items):
        item=dict(item);name=item.pop('name');payload=item.pop('data',b'');kind=item.pop('kind','F')
        if kind=='D':directories.append(name);oracle='-'
        else:
            oracle=f'{filename}.{index}.raw.xz';(ROOT/'expected'/oracle).write_bytes(lzma.compress(payload));files[name]={'size':len(payload),'sha256':hashlib.sha256(payload).hexdigest(),'oracle':oracle,'kind':kind,**item}
        lines.append(f'{kind}\t{name}\t{oracle}\n')
    encoded=lzma.compress(data);(ROOT/(filename+'.xz')).write_bytes(encoded);(ROOT/(filename+'.items.tsv')).write_text(''.join(lines),encoding='utf-8')
    CASES[filename+'.xz']={'format':'APFS','archive_sha256':hashlib.sha256(encoded).hexdigest(),'reference':reference,'provenance':provenance,'directories':directories,'files':files}


def synthetic(filename,bs=4096,branch=False,sparse=False,versions=False,multiple=False,links=False,offset=0,checkpoint=False):
    image=bytearray(bs*256);items=[];volume_ids=[0x100000001,0x100000002] if multiple else [0x100000001]
    nx=obj(bs,1,0x80000001,xid=5 if checkpoint else 10);nx[32:36]=b'NXSB';struct.pack_into('<IQQ',nx,36,bs,256,2);struct.pack_into('<Q',nx,64,2)
    nx[72:88]=bytes(range(16));struct.pack_into('<QQ',nx,88,0x100000100,11);struct.pack_into('<Q',nx,160,1);struct.pack_into('<I',nx,180,100)
    if checkpoint:struct.pack_into('<I',nx,104,1);struct.pack_into('<Q',nx,112,15)
    for i,oid in enumerate(volume_ids):struct.pack_into('<Q',nx,184+i*8,oid)
    image[:bs]=seal(nx)
    if checkpoint:
        current=bytearray(nx);struct.pack_into('<Q',current,16,10);image[15*bs:16*bs]=seal(current)
    def put(block,data):image[block*bs:(block+1)*bs]=data
    om=obj(bs,1,0x4000000b);struct.pack_into('<IQ',om,40,0x40000002,0) # tree oid is separately stored at 48
    struct.pack_into('<Q',om,48,2);put(1,seal(om))
    put(2,node(bs,2,[(struct.pack('<QQ',oid,10),struct.pack('<IIQ',0,bs,3+i*8)) for i,oid in enumerate(volume_ids)],physical=True))
    for vi,volume_oid in enumerate(volume_ids):
        base=3+vi*8;root_oid=0x200000001+vi*100;prefix=f'Volume{vi+1}/' if multiple else ''
        if multiple:items.append({'name':prefix[:-1],'kind':'D'})
        volume=obj(bs,volume_oid,13);volume[32:36]=b'APSB';struct.pack_into('<I',volume,36,vi);struct.pack_into('<IQQ',volume,116,2,0,0)
        struct.pack_into('<QQ',volume,128,base+1,root_oid);struct.pack_into('<Q',volume,264,1);volume[704:710]=b'Mlib7z';put(base,seal(volume))
        records=[];objects=[(root_oid,10,base+3)];records.append((key(2,3),inode(1,2,0x41ed,0,'root')))
        definitions=[('hello.txt',b'Mlib7z APFS\x00binary\n',0x100000101,None),('empty',b'',0x100000102,None)]
        if branch:definitions.append(('large.bin',bytes(range(256))*1172+b'last bytes',0x100000103,None))
        if sparse:definitions.append(('holes.bin',b'A'*bs+bytes(bs)+b'Z'*(bs+57),0x100000104,None))
        if links:definitions.extend([('clone.txt',definitions[0][1],0x100000105,0x100000101),('hard.txt',definitions[0][1],0x100000101,0x100000101)])
        data_block=32+vi*96;created=set()
        for name_file,payload,ino,shared in definitions:
            stream=shared or ino
            if ino not in created:
                records.append((key(ino,3),inode(2,stream,0x81a4,len(payload),name_file,2 if links and ino==0x100000101 else 1)));created.add(ino)
            records.append((key(2,9,struct.pack('<H',len(name_file.encode())+1)+name_file.encode()+b'\0'),struct.pack('<QQH',ino,NS,8)))
            items.append({'name':prefix+name_file,'data':payload,'mode':0x81a4,'mtime_ns':NS,'inode':ino})
            if shared or not payload:continue
            spans=[]
            if name_file=='holes.bin':spans=[(0,bs,data_block,payload[:bs]),(bs,bs,0,b''),(2*bs,2*bs,data_block+3,payload[2*bs:])]
            elif name_file=='large.bin':spans=[(0,bs,data_block,payload[:bs]),(bs,(len(payload)-bs+bs-1)//bs*bs,data_block+3,payload[bs:])]
            else:spans=[(0,(len(payload)+bs-1)//bs*bs,data_block,payload)]
            for logical,length,block,piece in spans:
                records.append((key(stream,8,struct.pack('<Q',logical)),struct.pack('<QQQ',length,block,0)))
                if block:image[block*bs:block*bs+len(piece)]=piece
            data_block+=max((length//bs+(block-data_block) for _,length,block,_ in spans if block),default=0)+1
        # Nested directory, UTF-8 name and embedded alternate stream.
        directory=0x100000201;child=0x100000202;child_name='中文-🚀.bin';payload=b'nested APFS bytes\n'
        records.extend([(key(directory,3),inode(2,directory,0x41ed,0,'folder')),(key(child,3),inode(directory,child,0x81a4,len(payload),child_name)),
            (key(2,9,struct.pack('<H',7)+b'folder\0'),struct.pack('<QQH',directory,NS,4)),
            (key(directory,9,struct.pack('<H',len(child_name.encode())+1)+child_name.encode()+b'\0'),struct.pack('<QQH',child,NS,8)),
            (key(child,8,struct.pack('<Q',0)),struct.pack('<QQQ',bs,data_block,0))])
        image[data_block*bs:data_block*bs+len(payload)]=payload
        items.extend([{'name':prefix+'folder','kind':'D'},{'name':prefix+'folder/'+child_name,'data':payload,'mode':0x81a4,'mtime_ns':NS,'inode':child}])
        attr_name=b'myxattr\0';attr_data=b'attribute\0bytes';records.append((key(child,4,struct.pack('<H',len(attr_name))+attr_name),struct.pack('<HH',2,len(attr_data))+attr_data));items.append({'name':prefix+'folder/'+child_name+':myxattr','kind':'A','data':attr_data})
        def order(pair):
            raw=struct.unpack_from('<Q',pair[0])[0];kind=raw>>60;extra=pair[0][8:];return (raw&0xfffffffffffffff,kind,struct.unpack('<Q',extra)[0] if kind==8 else extra)
        records.sort(key=order)
        if branch:
            middle=len(records)//2;groups=[records[:middle],records[middle:]];index=[]
            for i,group in enumerate(groups):
                oid=root_oid+10+i;block=base+4+i;objects.append((oid,10,block));put(block,node(bs,oid,group,root=False));index.append((group[0][0],struct.pack('<Q',oid)))
            put(base+3,node(bs,root_oid,index,leaf=False,total=len(records),nodes=3,table_offset=offset))
        else:put(base+3,node(bs,root_oid,records,table_offset=offset))
        if versions:objects.insert(0,(root_oid,5,20));put(20,node(bs,root_oid,[]));objects.append((root_oid+1000,10,0))
        omap=obj(bs,base+1,0x4000000b);struct.pack_into('<I',omap,40,0x40000002);struct.pack_into('<Q',omap,48,base+2);put(base+1,seal(omap))
        pairs=[]
        for oid,xid,block in sorted(objects):pairs.append((struct.pack('<QQ',oid,xid),struct.pack('<IIQ',1 if not block else 0,0 if not block else bs,block)))
        put(base+2,node(bs,base+2,pairs,physical=True))
    save(filename,image,items,reference=bs==4096 and not offset and not sparse and not versions and not links)


def main():
    ROOT.mkdir(exist_ok=True);(ROOT/'expected').mkdir(exist_ok=True)
    items=[]
    for item in json.loads((TOOLS/'native-real/items.json').read_text()):
        value=dict(item);value['kind']='D' if value.pop('directory') else 'A' if value.pop('alt') else 'L' if 'symlink' in value else 'F';value.pop('alt',None);value.pop('size');value.pop('sha256');oracle=value.pop('oracle',None)
        if oracle:value['data']=(TOOLS/'native-real'/oracle).read_bytes()
        items.append(value)
    save('dfvfs.apfs',(TOOLS/'dfvfs-apfs.raw').read_bytes(),items,provenance='dfvfs pinned real image; libfsapfs complete byte oracle')
    save('mkapfs-empty.apfs',(TOOLS/'mkapfs-empty.apfs').read_bytes(),[],provenance='apfsprogs mkapfs 128 MiB single empty volume')
    synthetic('plain.apfs');synthetic('branch-large.apfs',branch=True);synthetic('sparse.apfs',sparse=True);synthetic('omap-versions.apfs',versions=True)
    synthetic('links-clones.apfs',links=True);synthetic('volumes.apfs',multiple=True);synthetic('block16k.apfs',bs=16384);synthetic('table-offset.apfs',offset=8);synthetic('checkpoint.apfs',checkpoint=True)
    (ROOT/'manifest.json').write_text(json.dumps({'cases':CASES},indent=2,ensure_ascii=False)+'\n',encoding='utf-8');print(f'{len(CASES)} APFS fixtures; 2 real producer images, others read-tree micro-images')


if __name__=='__main__':main()
