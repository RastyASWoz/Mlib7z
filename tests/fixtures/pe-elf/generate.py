"""Clang/LLD PE and ELF files; independent physical-range / resource oracles."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent
WORKSPACE=ROOT.parents[2]
TOOLS=WORKSPACE/'docs/archive/historical-backups/2026-10-25-f28/tools'
LLVM=Path('C:/Program Files/Microsoft Visual Studio/18/Enterprise/VC/Tools/Llvm/x64/bin')
REF=ROOT.parents[2]/'tools/reference-bin/7z.exe'


def pe(data):
    at=struct.unpack_from('<I',data,60)[0];count=struct.unpack_from('<H',data,at+6)[0];size=struct.unpack_from('<H',data,at+20)[0]
    opt=at+24;wide=struct.unpack_from('<H',data,opt)[0]==0x20b;dirs=opt+(112 if wide else 96);sections=[]
    for i in range(count):
        p=opt+size+i*40;name=data[p:p+8].split(b'\0')[0].decode('ascii');virtual,rva,raw,offset=struct.unpack_from('<4I',data,p+8)
        sections.append(dict(name=name,virtual=virtual,rva=rva,raw=raw,offset=offset,header=p,size=min(virtual,raw) if virtual else raw))
    return dict(pe=at,opt=opt,wide=wide,dirs=dirs,sections=sections)


def elf(data):
    endian='>' if data[5]==2 else '<';wide=data[4]==2
    get=lambda fmt,at:struct.unpack_from(endian+fmt,data,at)
    offset=get('Q' if wide else 'I',40 if wide else 32)[0];stride,count,names=get('HHH',58 if wide else 46)
    phoff=get('Q' if wide else 'I',32 if wide else 28)[0];phsize,phnum=get('HH',54 if wide else 42)
    if offset and not count:count=get('Q' if wide else 'I',offset+(32 if wide else 20))[0]
    if names==65535:names=get('I',offset+(40 if wide else 24))[0]
    sections=[]
    for i in range(count):
        at=offset+i*stride;name,kind=get('II',at);start,length=get('QQ' if wide else 'II',at+(24 if wide else 16))
        sections.append(dict(name_offset=name,type=kind,offset=start,virtual=length,size=0 if kind in (0,8) else length,header=at))
    strings=b''
    if names and names<len(sections):s=sections[names];strings=data[s['offset']:s['offset']+s['size']]
    for i,s in enumerate(sections):s['name']='NULL' if i==0 else (strings[s['name_offset']:].split(b'\0')[0].decode('utf-8') if strings else '') or str(i)
    segments=[]
    for i in range(phnum):
        at=phoff+i*phsize;kind=get('I',at)[0]
        start=get('Q' if wide else 'I',at+(8 if wide else 4))[0];size=get('Q' if wide else 'I',at+(32 if wide else 16))[0]
        segments.append(dict(type=kind,offset=start,size=size,header=at))
    return dict(wide=wide,endian=endian,offset=offset,stride=stride,count=count,names=names,sections=sections,phoff=phoff,phsize=phsize,segments=segments)


def checksum(data):
    field=pe(data)['opt']+64;value=0
    for at in range(0,len(data),2):
        word=0 if field<=at<field+4 else int.from_bytes(data[at:at+2],'little');value+=word;value=(value&65535)+(value>>16)
    return ((value&65535)+(value>>16)+len(data))&0xffffffff


def big_endian(wide):
    header,stride=(64,64) if wide else (52,40);payload=bytes((i*13+i//1024)%256 for i in range(300123))
    names=b'\0.blob\0.bss\0.shstrtab\0';table=(4096+len(payload)+7)&~7;data=bytearray(table+4*stride)
    data[:7]=b'\x7fELF'+bytes([2 if wide else 1,2,1])
    if wide:struct.pack_into('>HHIQQQIHHHHHH',data,16,1,21,1,0,0,table,0,header,0,0,stride,4,3)
    else:struct.pack_into('>HHIIIIIHHHHHH',data,16,1,20,1,0,0,table,0,header,0,0,stride,4,3)
    data[512:512+len(names)]=names;data[4096:4096+len(payload)]=payload
    for i,(name,kind,offset,size) in enumerate(((1,1,4096,len(payload)),(7,8,table,9000),(12,3,512,len(names))),1):
        if wide:struct.pack_into('>IIQQQQIIQQ',data,table+i*stride,name,kind,0,0,offset,size,0,0,1,0)
        else:struct.pack_into('>10I',data,table+i*stride,name,kind,0,0,offset,size,0,0,1,0)
    return data


def main():
    TOOLS.mkdir(exist_ok=True);(ROOT/'expected').mkdir(exist_ok=True);logs=[];cases={}
    def run(binary,*args):
        result=subprocess.run([str(binary),*map(str,args)],capture_output=True)
        if result.returncode:raise RuntimeError((binary,args,result.returncode,(result.stdout+result.stderr)[-1200:]))
        return result.stdout
    code=TOOLS/'source.c';code.write_text('const unsigned char blob[1000123]={1,2,3,4};\nint initialized=17;\nint zeros[4096];\nconst void *ptr=blob;\nint entry(void){return blob[0]+initialized+zeros[0]+(ptr!=0);}\n')
    images={}
    for name,target,machine in (('pe32','i686-pc-windows-msvc','x86'),('pe64','x86_64-pc-windows-msvc','x64'),('arm64','aarch64-pc-windows-msvc','arm64')):
        obj=TOOLS/(name+'.obj');run(LLVM/'clang.exe','-target',target,'-c','-O1','-fno-stack-protector',code,'-o',obj)
        output=TOOLS/(name+'.exe');run(LLVM/'lld-link.exe','/entry:entry','/subsystem:console','/nodefaultlib','/incremental:no','/timestamp:1700000000','/machine:'+machine,'/out:'+str(output),obj)
        images[output.name]=(output.read_bytes(),'PE',True)
    raw=(bytes(range(251))*1234)+b'RCDATA known tail';(TOOLS/'payload.bin').write_bytes(raw);(TOOLS/'named.bin').write_bytes(b'named resource body')
    (TOOLS/'zh.bin').write_bytes('资源内容 / Unicode'.encode('utf-8'));(TOOLS/'manifest.xml').write_bytes(b'<assembly manifestVersion="1.0"/>')
    rc=TOOLS/'resources.rc';rc.write_text('LANGUAGE 9,1\n101 RCDATA "payload.bin"\nNamedPayload RCDATA "named.bin"\n1 24 "manifest.xml"\nLANGUAGE 4,2\n101 RCDATA "zh.bin"\n')
    run(LLVM/'llvm-rc.exe','/fo',TOOLS/'resources.res',rc)
    output=TOOLS/'resources.exe';run(LLVM/'lld-link.exe','/entry:entry','/subsystem:console','/nodefaultlib','/incremental:no','/timestamp:1700000000','/out:'+str(output),TOOLS/'pe64.obj',TOOLS/'resources.res')
    images[output.name]=(output.read_bytes(),'PE',True)
    base=images['pe64.exe'][0];data=bytearray(base);header=pe(data);offset=(len(data)+7)&~7;cert=struct.pack('<IHH',40,0x200,2)+bytes(range(32));data+=bytes(offset-len(data))+cert
    struct.pack_into('<II',data,header['dirs']+4*8,offset,len(cert));images['certificate.exe']=(data,'PE',True)
    data=bytearray(base);struct.pack_into('<I',data,pe(data)['opt']+64,checksum(data));images['checksum.exe']=(data,'PE',True)
    data=bytearray(base);header=pe(data);first=min(s['offset'] for s in header['sections'] if s['raw']);gap=bytes((i*7)%256 for i in range(8192));data[first:first]=gap
    for s in header['sections']:
        if s['raw']:struct.pack_into('<I',data,s['header']+20,s['offset']+len(gap))
    images['gap.exe']=(data,'PE',True)
    for name,target in (('x64','x86_64-unknown-linux-gnu'),('x86','i386-unknown-linux-gnu')):
        path=TOOLS/(name+'.o');run(LLVM/'clang.exe','-target',target,'-c','-g','-O1','-fno-stack-protector',code,'-o',path);images[path.name]=(path.read_bytes(),'ELF',True)
    images['ppc.o']=(big_endian(False),'ELF',True);images['ppc64.o']=(big_endian(True),'ELF',True)
    path=TOOLS/'x64.elf';run(LLVM/'ld.lld.exe','-e','entry','-o',path,TOOLS/'x64.o');images[path.name]=(path.read_bytes(),'ELF',True)
    data=bytearray(images['x64.elf'][0]);header=elf(data);end=max(s['offset']+s['size'] for s in header['segments']);struct.pack_into('<Q',data,40,0);struct.pack_into('<HHH',data,58,0,0,0)
    images['segments.elf']=(data[:end],'ELF',True)
    data=bytearray(images['x64.o'][0]);h=elf(data);total=0xff01;new=bytearray(total*64)
    new[:h['count']*64]=data[h['offset']:h['offset']+h['count']*64]
    new[0xff00*64:0xff01*64]=new[h['names']*64:(h['names']+1)*64];new[h['names']*64:(h['names']+1)*64]=bytes(64)
    for i in range(1,h['count']):
        if struct.unpack_from('<I',new,i*64+40)[0]==h['names']:struct.pack_into('<I',new,i*64+40,0xff00)
    struct.pack_into('<Q',new,32,total);struct.pack_into('<I',new,40,0xff00)
    data[h['offset']:]=new;struct.pack_into('<H',data,60,0);struct.pack_into('<H',data,62,65535)
    images['extended.elf']=(data,'ELF',False)
    path=TOOLS/'compressed.elf'
    linux=lambda p:'/mnt/'+p.resolve().as_posix()[0].lower()+p.resolve().as_posix()[2:]
    llvm18=WORKSPACE/'docs/archive/historical-backups/2026-10-24-f20/tools/root'
    run('wsl.exe','--exec','env','LD_LIBRARY_PATH='+linux(llvm18/'usr/lib/x86_64-linux-gnu'),linux(llvm18/'usr/lib/llvm-18/bin/llvm-objcopy'),
        '--compress-debug-sections=zlib',linux(TOOLS/'x64.o'),linux(path));images[path.name]=(path.read_bytes(),'ELF',True)
    uefi=ROOT.parent/'uefi';m=json.loads((uefi/'manifest.json').read_text())['cases']['ovmf.fv.xz'];leaf=next(v for n,v in m['files'].items() if n.endswith('/DxeCore.efi'))
    images['ovmf-efi.exe']=(lzma.decompress((uefi/'expected'/(leaf['sha256']+'.xz')).read_bytes()),'PE',True)
    for name,(data,fmt,reference) in images.items():
        data=bytes(data);path=TOOLS/name;path.write_bytes(data);files={};descriptors=[]
        if fmt=='ELF':
            h=elf(data);items=h['sections'] if h['count']>1 or not h['segments'] else [s for s in h['segments'] if s['type']!=6]
            for i,s in enumerate(items):
                n=s['name'] if 'name' in s else str(i);value=data[s['offset']:s['offset']+s['size']];digest=hashlib.sha256(value).hexdigest()
                files[n]=dict(size=len(value),sha256=digest,offset=s['offset']);oracle=ROOT/'expected'/(digest+'.xz')
                if not oracle.exists():oracle.write_bytes(lzma.compress(value))
                descriptors.append('F\t'+n+'\t'+digest+'.xz')
        else:
            h=pe(data)
            # Reference supplies the transformed resource display convention.
            # Every simple section is independently constrained below.
            with tempfile.TemporaryDirectory() as folder:
                run(REF,'x','-y','-tPE','-o'+folder,path)
                for p in sorted(Path(folder).rglob('*')):
                    if p.is_file():
                        value=p.read_bytes();digest=hashlib.sha256(value).hexdigest();n=p.relative_to(folder).as_posix()
                        files[n]=dict(size=len(value),sha256=digest);(ROOT/'expected'/(digest+'.xz')).write_bytes(lzma.compress(value));descriptors.append('F\t'+n+'\t'+digest+'.xz')
            for s in h['sections']:
                if s['name']=='.rsrc':continue
                size=s['size']
                if s['name'] in ('.reloc','.pdata'):
                    i=5 if s['name']=='.reloc' else 3;rva,length=struct.unpack_from('<II',data,h['dirs']+i*8)
                    if rva==s['rva'] and length<=s['raw']:size=length
                value=data[s['offset']:s['offset']+size]
                assert files[s['name']]['sha256']==hashlib.sha256(value).hexdigest(),(name,s['name'])
                files[s['name']].update(offset=s['offset'],raw_size=s['raw'])
        encoded=lzma.compress(data);(ROOT/(name+'.xz')).write_bytes(encoded);(ROOT/(name+'.items.tsv')).write_text('\n'.join(descriptors),encoding='utf-8')
        cases[name+'.xz']=dict(format=fmt,reference=reference,large_table=name=='extended.elf',archive_sha256=hashlib.sha256(encoded).hexdigest(),container_sha256=hashlib.sha256(data).hexdigest(),files=files)
        report=run(LLVM/'llvm-readobj.exe','--file-headers',*[] if name=='extended.elf' else ['--sections'],path);(TOOLS/(name+'.llvm.txt')).write_bytes(report)
        logs.append(f'{name}: {fmt}, {len(files)} physical items, LLVM headers / sections accepted')
    (ROOT/'manifest.json').write_text(json.dumps(dict(generator='Clang / LLD 20.1.8 plus independent header changes / frozen OVMF',cases=cases),indent=2)+'\n',encoding='utf-8')
    (WORKSPACE/'docs/archive/validation-reports/2026-10-25-f28/generation.log').write_text('\n'.join(logs)+'\n');print('\n'.join(logs))


if __name__=='__main__':main()
