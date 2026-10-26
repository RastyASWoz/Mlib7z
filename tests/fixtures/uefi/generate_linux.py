"""EDK II-created FFS2/FFS3 volumes, compression, capsule and OVMF corpus."""
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import uuid
import zlib

ROOT=Path(__file__).resolve().parent
WORKSPACE=ROOT.parents[2]
TOOLS=WORKSPACE/'docs/archive/historical-backups/2026-10-25-f27/tools'
BIN=TOOLS/'source/edk2-edk2-stable202402/BaseTools/Source/C/bin'
WORK=TOOLS/'work'
FS2='8c8ce578-8a3d-4f1c-9935-896185c32dd3'
FS3='5473c07a-3dcb-4dca-bd6f-1e9689e7349a'
CAP='539182b9-abb5-4391-b69a-e3a943f72fcc'
LZMA='ee4e5898-3914-4259-9d6e-dc7bd79403cf'
CRC='fc1bcdb0-7d31-49aa-936a-a4600d9dd083'


def section(kind,data):
    size=len(data)+4
    if size>=0xffffff:return b'\xff\xff\xff'+bytes([kind])+struct.pack('<I',len(data)+8)+data
    return size.to_bytes(3,'little')+bytes([kind])+data


def main():
    WORK.mkdir(exist_ok=True);(ROOT/'expected').mkdir(exist_ok=True)
    logs=[];known={};cases={}
    def save(name,data):path=WORK/name;path.write_bytes(data);return path
    def run(name,*args):
        result=subprocess.run([str(BIN/name),*map(str,args)],capture_output=True,text=True)
        if result.returncode:raise RuntimeError((name,args,result.returncode,result.stdout,result.stderr))
        return result.stdout
    def payload(name,data):
        known[hashlib.sha256(data).hexdigest()]=len(data);return save(name,data)
    def sec(name,kind,data):
        path=WORK/(name+'.sec');run('GenSec','-s','EFI_SECTION_'+kind,'-o',path,data);return path
    def ui(name):
        path=WORK/(name+'.ui');run('GenSec','-s','EFI_SECTION_USER_INTERFACE','-n',name,'-o',path);return path
    def ffs(name,guid,kind,sections):
        path=WORK/(name+'.ffs');args=['-t','EFI_FV_FILETYPE_'+kind,'-g',guid,'-s','-o',path]
        for item in sections:args+=['-i',item]
        run('GenFfs',*args);return path
    def volume(name,files,size=1<<20,guid=FS2,zero=False):
        path=WORK/(name+'.fv');args=['-b','0x1000','-n',str(size//4096),'-F','FALSE','-g',guid,'-o',path]
        if zero:
            inf=WORK/(name+'.inf');inf.write_text('[options]\nEFI_BLOCK_SIZE = 0x1000\nEFI_NUM_BLOCKS = '+str(size//4096)+'\n[attributes]\nEFI_ERASE_POLARITY = FALSE\nEFI_READ_ENABLED_CAP = TRUE\n[files]\n'+''.join('EFI_FILE_NAME = '+str(f)+'\n' for f in files))
            args=['-i',inf,'-F','FALSE','-g',guid,'-o',path]
        else:
            for file in files:args+=['-f',file]
        run('GenFv',*args);data=path.read_bytes();assert bool(int.from_bytes(data[44:48],'little')&0x800)!=zero
        return path
    raw=payload('raw.bin',b'known UEFI raw payload\n'*43)
    code=payload('code.bin',bytes(range(256))*401+b'PE payload is archived, never executed')
    empty=payload('empty.bin',b'')
    raw_file=ffs('raw','12345678-1234-5678-90ab-cdef12345678','RAW',[raw])
    module=ffs('plain','22345678-1234-5678-90ab-cdef12345678','FREEFORM',[ui('PlainModule'),sec('raw','RAW',raw),sec('code','PE32',code)])
    empty_file=ffs('empty','32345678-1234-5678-90ab-cdef12345678','RAW',[empty])
    basic=volume('basic',[raw_file,module,empty_file]);cases['basic.fv']=dict(path=str(basic),format='UEFIf',reference=True)
    blank=volume('empty-volume',[],65536);cases['empty-volume.fv']=dict(path=str(blank),format='UEFIf',reference=True)
    nested=sec('nested','FIRMWARE_VOLUME_IMAGE',basic)
    fv=volume('nested',[ffs('nested','42345678-1234-5678-90ab-cdef12345678','FIRMWARE_VOLUME_IMAGE',[nested])],2<<20)
    cases['nested.fv']=dict(path=str(fv),format='UEFIf',reference=True)
    bigraw=payload('repeat.bin',(bytes(range(251))*2400)+b'UEFI tail')
    raw_section=sec('repeat','RAW',bigraw)
    name=ui('CompressedModule').read_bytes()
    inner=save('inner.sections',name+bytes((-len(name))%4)+raw_section.read_bytes())
    compressed=WORK/'standard.sec';run('GenSec','-s','EFI_SECTION_COMPRESSION','-c','PI_STD','-o',compressed,inner)
    fv=volume('standard',[ffs('standard','52345678-1234-5678-90ab-cdef12345678','FREEFORM',[compressed])])
    cases['standard.fv']=dict(path=str(fv),format='UEFIf',reference=True)
    packed=WORK/'tiano.bin';run('TianoCompress','-e','-o',packed,inner)
    tiano=save('tiano.sec',section(1,struct.pack('<IB',inner.stat().st_size,1)+packed.read_bytes()))
    fv=volume('tiano',[ffs('tiano','62345678-1234-5678-90ab-cdef12345678','FREEFORM',[tiano])])
    cases['tiano.fv']=dict(path=str(fv),format='UEFIf',reference=True)
    packed=WORK/'lzma.bin';run('LzmaCompress','-e','-o',packed,inner)
    guided=save('lzma.sec',section(2,uuid.UUID(LZMA).bytes_le+struct.pack('<HH',24,1)+packed.read_bytes()))
    fv=volume('lzma-guid',[ffs('lzma','72345678-1234-5678-90ab-cdef12345678','FREEFORM',[guided])])
    cases['lzma-guid.fv']=dict(path=str(fv),format='UEFIf',reference=True)
    crc=save('crc.sec',section(2,uuid.UUID(CRC).bytes_le+struct.pack('<HHI',28,2,zlib.crc32(inner.read_bytes()))+inner.read_bytes()))
    fv=volume('crc-guid',[ffs('crc','82345678-1234-5678-90ab-cdef12345678','FREEFORM',[crc])])
    cases['crc-guid.fv']=dict(path=str(fv),format='UEFIf',reference=True)
    fv=volume('erase-zero',[raw_file,module,empty_file],zero=True)
    cases['erase-zero.fv']=dict(path=str(fv),format='UEFIf',reference=False)
    cap=bytearray(80);cap[:16]=uuid.UUID(CAP).bytes_le;struct.pack_into('<III',cap,16,80,0x10000,80+basic.stat().st_size)
    capsule=save('capsule.cap',cap+basic.read_bytes());cases['capsule.cap']=dict(path=str(capsule),format='UEFIc',reference=True)
    large=payload('large.bin',bytes(range(256))*((17<<20)//256)+b'large FFS3 tail')
    large_file=ffs('large','92345678-1234-5678-90ab-cdef12345678','RAW',[large])
    fv=volume('ffs3-large',[large_file],32<<20,FS3)
    assert large_file.read_bytes()[19]&1 and large_file.read_bytes()[20:23]==b'\x00'*3
    cases['ffs3-large.fv']=dict(path=str(fv),format='UEFIf',reference=False,known_files={'92345678':dict(size=large.stat().st_size,sha256=hashlib.sha256(large.read_bytes()).hexdigest())})
    firmware=(TOOLS/'root/usr/share/OVMF/OVMF_CODE_4M.fd').read_bytes();candidates=[]
    for at in range(0,len(firmware)-56,8):
        if firmware[at+40:at+44]==b'_FVH' and firmware[at+16:at+32]==uuid.UUID(FS2).bytes_le:
            size=struct.unpack_from('<Q',firmware,at+32)[0]
            if size>=72 and at+size<=len(firmware):candidates.append((size,at))
    size,at=max(candidates);fv=save('ovmf.fv',firmware[at:at+size]);cases['ovmf.fv']=dict(path=str(fv),format='UEFIf',reference=True,corpus=True,source_offset=at)
    for name,case in cases.items():
        data=Path(case['path']).read_bytes();encoded=lzma.compress(data);(ROOT/(name+'.xz')).write_bytes(encoded)
        case.update(archive_sha256=hashlib.sha256(encoded).hexdigest(),container_sha256=hashlib.sha256(data).hexdigest())
    # The reference chooses display paths; original payload hashes independently
    # constrain constructed leaves. The OVMF case is an explicit real corpus.
    plan=dict(generator='EDK II BaseTools edk2-stable202402 + independent wrappers + packaged OVMF',known_payloads=known,cases=cases)
    (ROOT/'generation.json').write_text(json.dumps(plan,indent=2)+'\n')
    print('Generated',len(cases),'UEFI samples; finalize_windows.py records / verifies display-path oracles')


if __name__=='__main__':main()
