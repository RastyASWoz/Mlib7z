"""On-demand ordinary-use audit, without corrupt/rare/edge-case expansion.

Uses existing immutable fixtures; all CLI probes run inside private temporary
directories. Logical streams are checked through binary stdout, so metadata
restoration (e.g. host symlink creation) is not confused with readable contents.
"""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import subprocess
import sys
import tempfile
sys.stdout.reconfigure(encoding='utf-8')
ROOT=Path(__file__).resolve().parents[2];SOURCE=ROOT;FIXTURES=SOURCE/'tests/fixtures'
NEW=SOURCE/'build-clean/Release/7z.exe';REF=SOURCE/'tools/reference-bin/7z.exe'
parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);parser.add_argument('--options-only',action='store_true');args=parser.parse_args()
PROFILES=[
 ('Sparse','android-images','tool-4096.simg.xz'),('LP','android-images','lp-basic.img.xz'),
 ('APFS','apfs','dfvfs.apfs.xz'),('Arj','arj-mslz','method-1.arj'),('MsLZ','arj-mslz','spaces.szdd'),
 ('AVB','avb','hash256.avb.xz'),('Cab','cab','mszip.cab'),('Chm','chm','small.chm'),
 ('Compound','compound','basic-v3.cfb'),('CramFS','cramfs-xar','little.cramfs'),('Xar','cramfs-xar','gzip.xar'),
 ('Ext','ext','ext4-4k.img.xz'),('FAT','fat','fat32.img.xz'),('Flv','flv','av.flv.xz'),
 ('HFS','hfs-dmg','plus.hfs'),('Dmg','hfs-dmg','zlib.dmg'),('Dmg','lzfse','v2.dmg'),
 ('Z','legacy-streams','z-large-16.z'),('PPMd','legacy-streams','ppmd-large-o6-r1.pmd'),
 ('LVM','lvm','linear.lvm.xz'),('Lzh','lzh','lh5-level2.lzh'),
 ('LZMA','lzma-streams','small-unknown.lzma'),('LZMA86','lzma-streams','small-unknown.lzma86'),
 ('MachO','macho','x64.macho'),('Mub','macho','fat-be.mub'),('Nsis','nsis','zlib.exe'),
 ('NTFS','ntfs','ntfs-4k.img.xz'),('Iso','optical','iso-joliet.iso.xz'),('Udf','optical','udf-bridge.udf.xz'),
 ('MBR','partitions','mbr-512.img.xz'),('GPT','partitions','gpt-512.img.xz'),
 ('PE','pe-elf','pe64.exe.xz'),('ELF','pe-elf','x64.elf.xz'),
 ('Swf','swf-apm','tags-fws.swf'),('Swfc','swf-apm','tags-cws.swf'),('Apm','swf-apm','apm-512.apm'),
 ('Base64','text-containers','binary.b64.xz'),('IHex','text-containers','objcopy.ihex.xz'),
 ('UEFIf','uefi','basic.fv.xz'),('UEFIc','uefi','capsule.cap.xz'),
 ('Cpio','unix-packages','newc.cpio'),('Ar','unix-packages','gnu.ar'),('Rpm','unix-packages','gzip.rpm'),
 ('VHDX','vhdx','qemu-dynamic.vhdx.xz'),('VHD','virtual-disks','fixed.vhd.xz'),
 ('VDI','virtual-disks','dynamic.vdi.xz'),('VMDK','virtual-disks','sparse.vmdk.xz'),
 ('QCOW','virtual-disks','qcow2.qcow2.xz'),('Wim','wim','xpress.wim'),
 ('SquashFS','squashfs','gzip.squashfs'),('Rar','rar','rar4-m5.rar'),('Rar5','rar','rar5-m5.rar'),
 ('Zstd','zstd','repeated.zst')]
records=[]


def run(arguments,cwd):
    return subprocess.run([str(NEW),*map(str,arguments)],cwd=cwd,capture_output=True,timeout=60)


def check_profile(fmt,folder,name,work):
    path=FIXTURES/folder;case=json.loads((path/'manifest.json').read_text(encoding='utf-8'))['cases'][name]
    encoded=(path/name).read_bytes();data=lzma.decompress(encoded) if name.endswith('.xz') else encoded
    materialized=name.removesuffix('.xz')
    if folder=='virtual-disks':materialized='disk.'+Path(materialized).suffix.lstrip('.')
    archive=work/materialized;archive.write_bytes(data)
    expected=case.get('files')
    if not expected and 'uncompressed' in case:
        original=(path/case['uncompressed']).read_bytes();expected={'':{'size':len(original),'sha256':hashlib.sha256(original).hexdigest()}}
    if expected is None:
        if 'expected' in case:
            original=(path/case['expected']).read_bytes()
            expected={'':{'size':len(original),'sha256':hashlib.sha256(original).hexdigest()}}
        elif 'sha256' in case and 'bytes' in case:expected={'':{'size':case['bytes'],'sha256':case['sha256']}}
        else:raise ValueError('No content oracle: '+folder+'/'+name)
    listed=run(['l','-t'+fmt,archive],work);tested=run(['t','-sns','-t'+fmt,archive],work)
    automatic=run(['t',archive],work);automatic_list=run(['l','-sns',archive],work)
    layered=[];content_archive=archive;content_format=fmt
    if fmt=='Rpm':
        payload=run(['x','-so','-tRpm',archive],work);payload_ok=payload.returncode==0 and hashlib.sha256(payload.stdout).hexdigest()==case['payload_sha256']
        auto_payload=run(['x','-so',archive],work);auto_ok=auto_payload.returncode==0 and auto_payload.stdout==payload.stdout
        compressed=work/'payload.cpio.gz';compressed.write_bytes(payload.stdout)
        cpio=run(['x','-so','-tGZip',compressed],work);cpio_ok=cpio.returncode==0 and hashlib.sha256(cpio.stdout).hexdigest()==case['cpio_sha256']
        content_archive=work/'payload.cpio';content_archive.write_bytes(cpio.stdout);content_format='Cpio'
        layered=[{'step':'RPM compressed payload','pass':payload_ok},{'step':'auto-detected RPM payload','pass':auto_ok},{'step':'decompressed CPIO','pass':cpio_ok}]
    outcomes=[]
    for item,value in expected.items():
        result=run(['x','-so','-sns','-t'+content_format,content_archive,*([item] if item else [])],work)
        size=value.get('size',value.get('bytes'));digest=hashlib.sha256(result.stdout).hexdigest()
        outcomes.append({'name':item,'exit':result.returncode,'size':len(result.stdout),'expected_size':size,
                         'sha256':digest,'expected_sha256':value['sha256'],'pass':result.returncode==0 and len(result.stdout)==size and digest==value['sha256'],
                         'error':result.stderr.decode('utf-8',errors='replace')[:400] if result.returncode else ''})
    # A successful auto t alone could open a nested container. Check ordinary
    # expected item names in its listing too, rather than counting false success.
    auto_names=all(item.replace('\\','/') in automatic_list.stdout.decode('utf-8',errors='replace').replace('\\','/') for item in expected if item and case.get('format')!='codec') if fmt!='Rpm' else all(v['pass'] for v in layered)
    row={'format':fmt,'fixture':folder+'/'+name,'list_exit':listed.returncode,'test_exit':tested.returncode,
         'auto_test_exit':automatic.returncode,'auto_list_exit':automatic_list.returncode,'auto_expected_names':auto_names,
         'content_pass':bool(outcomes) and all(v['pass'] for v in outcomes) and all(v['pass'] for v in layered),'files':outcomes,'layers':layered}
    row['pass']=row['list_exit']==row['test_exit']==row['auto_test_exit']==row['auto_list_exit']==0 and row['auto_expected_names'] and row['content_pass']
    return row


with tempfile.TemporaryDirectory(prefix='mlib7z-general-') as directory:
    base=Path(directory)
    for i,(fmt,folder,name) in enumerate([] if args.options_only else PROFILES):
        work=base/str(i);work.mkdir()
        try:row=check_profile(fmt,folder,name,work)
        except Exception as error:row={'format':fmt,'fixture':folder+'/'+name,'pass':False,'audit_error':str(error)}
        records.append(row);print(fmt,name,'PASS' if row['pass'] else 'FAIL',flush=True)
    if not args.options_only:
        work=base/'split';work.mkdir();data=bytes(range(256))*400;(work/'part.001').write_bytes(data[:50000]);(work/'part.002').write_bytes(data[50000:]);result=run(['x','-so','-tSplit',work/'part.001'],work)
        records.append({'format':'Split','fixture':'generated ordinary raw .001/.002','pass':result.returncode==0 and result.stdout==data,'exit':result.returncode});print('Split',records[-1]['pass'])
    # Observe actual writer method metadata, not merely successful roundtrips.
    work=base/'writer-options';work.mkdir();(work/'payload.bin').write_bytes(b'normal compressible data\n'*8000)
    options=[]
    (work/'second.bin').write_bytes(b'second common file\n'*2000)
    for fmt,switch in (('7z','-m0=Copy'),('7z','-ms=off'),('zip','-mm=Copy'),('zip','-mx=0'),('zip','-mem=ZipCrypto'),('7z','-mx=0')):
        archive=work/(str(len(options))+'.'+fmt);inputs=[work/'payload.bin']+([work/'second.bin'] if switch=='-ms=off' else []);created=run(['a','-t'+fmt,switch,*(['-paudit-pass'] if switch.startswith('-mem=') else []),archive,*inputs],work)
        listing=subprocess.run([str(REF),'l','-slt',str(archive)],cwd=work,capture_output=True,timeout=30)
        text=listing.stdout.decode('utf-8',errors='replace');methods=sorted(set(v.strip() for v in re.findall(r'^Method = (.+)',text,re.M)));solid=[v.strip() for v in re.findall(r'^Solid = (.+)',text,re.M)]
        expected='non-solid' if switch=='-ms=off' else 'ZipCrypto' if switch.startswith('-mem=') else 'Store' if fmt=='zip' else 'Copy'
        matches=solid==['-'] if expected=='non-solid' else any('ZipCrypto' in v for v in methods) if expected=='ZipCrypto' else methods==[expected]
        options.append({'format':fmt,'requested':switch,'expected':expected,'create_exit':created.returncode,'reference_list_exit':listing.returncode,'observed_methods':methods,'solid':solid,'pass':created.returncode==listing.returncode==0 and matches})
    audit={'profiles':records,'writer_option_probes':options,'passed':sum(r['pass'] for r in records),'total':len(records)}
args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(audit,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
print(json.dumps({'passed':audit['passed'],'total':audit['total'],'options':options},ensure_ascii=False))
raise SystemExit(any(not r['pass'] for r in records))
