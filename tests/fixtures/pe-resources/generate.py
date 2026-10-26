"""Native LLVM RC/LLD resource samples and independent source-byte oracles."""
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib
ROOT=Path(__file__).resolve().parent
WORKSPACE=ROOT.parents[2]
TOOLS=WORKSPACE/'docs/archive/historical-backups/2026-10-25-f29/tools'
LLVM=Path('C:/Program Files/Microsoft Visual Studio/18/Enterprise/VC/Tools/Llvm/x64/bin')
REF=ROOT.parents[2]/'tools/reference-bin/7z.exe'


def bitmap(bits=24,top=False):
    width,height=8,6;palette=b''.join(bytes((i,i,255-i,0)) for i in range(1<<bits)) if bits<=8 else b''
    stride=((width*bits+31)//32)*4;pixels=bytes((i*17)%256 for i in range(stride*height))
    dib=struct.pack('<IiiHHIIIIII',40,width,-height if top else height,1,bits,0,0,0,0,0,0)+palette+pixels
    return struct.pack('<2sIII',b'BM',14+len(dib),0,54+len(palette))+dib


def icon(bits=32,png=False):
    width=16;height=16
    if png:
        def chunk(kind,data):return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data))
        raw=(b'\0'+bytes([20,100,200,255])*width)*height
        body=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',width,height,8,6,0,0,0))+chunk(b'IDAT',zlib.compress(raw))+chunk(b'IEND',b'')
    else:
        palette=b''.join(bytes((i,i,255-i,0)) for i in range(1<<bits)) if bits<=8 else b''
        pixels=bytes((i*11)%256 for i in range(((width*bits+31)//32)*4*height));mask=bytes(((width+31)//32)*4*height)
        body=struct.pack('<IiiHHIIIIII',40,width,height*2,1,bits,0,len(pixels),0,0,0,0)+palette+pixels+mask
    return struct.pack('<HHHBBBBHHII',0,1,1,width,height,(1<<bits) if bits<8 else 0,0,0,0,len(body),22)+body


def version(driver=False):
    return '''1 VERSIONINFO
 FILEVERSION 1,2,3,4
 PRODUCTVERSION 5,6,7,8
 FILEFLAGSMASK 0x3fL
 FILEFLAGS '''+('0x100L' if driver else '0x3L')+'''
 FILEOS 0x40004L
 FILETYPE '''+('0x3L' if driver else '0x1L')+'''
 FILESUBTYPE '''+('0x7L' if driver else '0x0L')+'''
 BEGIN
 BLOCK "StringFileInfo"
 BEGIN
  BLOCK "040904b0"
  BEGIN
   VALUE "CompanyName", "Mlib7z"
   VALUE "FileDescription", "Modern resource test"
   VALUE "FileVersion", "1.2.3.4"
   VALUE "OriginalFilename", "sample.exe"
  END
 END
 BLOCK "VarFileInfo"
 BEGIN
  VALUE "Translation", 0x409, 1200
 END
 END
'''


def main():
    TOOLS.mkdir(exist_ok=True);(ROOT/'expected').mkdir(exist_ok=True);cases={};logs=[]
    def run(tool,*args,cwd=None):
        result=subprocess.run([str(tool),*map(str,args)],cwd=cwd,capture_output=True)
        if result.returncode:raise RuntimeError((tool,args,result.returncode,(result.stdout+result.stderr)[-1600:]))
        return result.stdout
    assets={'rgb.bmp':bitmap(),'topdown.bmp':bitmap(24,True),'palette.bmp':bitmap(8),'image.ico':icon(),'palette.ico':icon(4),'png.ico':icon(png=True)}
    for name,data in assets.items():(TOOLS/name).write_bytes(data)
    strings='''STRINGTABLE
 BEGIN
 1 "Hello Mlib7z"
 17 "line one\\nline two"
 33 "quote: ""quoted"""
 END
'''
    basic='LANGUAGE 9,1\n101 BITMAP "rgb.bmp"\n102 ICON "image.ico"\n'+strings+version()
    sources={'specials64.exe':basic,'specials32.exe':basic,'multilingual.exe':basic+'LANGUAGE 4,2\n101 BITMAP "topdown.bmp"\nSTRINGTABLE\nBEGIN\n1 "Second language"\nEND\n',
             'palette.exe':'LANGUAGE 9,1\n201 BITMAP "palette.bmp"\n202 ICON "palette.ico"\n',
             'png-icon.exe':'LANGUAGE 9,1\n301 ICON "png.ico"\n',
             'empty-strings.exe':'LANGUAGE 9,1\nSTRINGTABLE\nBEGIN\n1 ""\nEND\n',
             'driver-version.exe':'LANGUAGE 9,1\n'+version(True)}
    images={}
    for name,text in sources.items():
        rc=TOOLS/(name+'.rc');rc.write_text(text,encoding='utf-8');res=TOOLS/(name+'.res');run(LLVM/'llvm-rc.exe','/fo',res,rc,cwd=TOOLS)
        obj=WORKSPACE/('docs/archive/historical-backups/2026-10-25-f28/tools/'+('pe32.obj' if name=='specials32.exe' else 'pe64.obj'))
        out=TOOLS/name;run(LLVM/'lld-link.exe','/entry:entry','/subsystem:console','/nodefaultlib','/incremental:no','/timestamp:1700000000','/out:'+str(out),obj,res)
        images[name]=out.read_bytes()
    corpus=ROOT.parents[2]/'tests/corpus/input/WIFI/mtkwecx.sys';images['corpus-driver.sys']=corpus.read_bytes();(TOOLS/'corpus-driver.sys').write_bytes(corpus.read_bytes())
    for name,data in images.items():
        image=TOOLS/name;files={};items=[]
        listing=run(REF,'l','-slt','-tPE',image).decode('utf-8').replace('\r','').partition('----------\n')[2]
        fields=[]
        for block in listing.strip().split('\n\n'):
            record=dict(line.split(' = ',1) for line in block.splitlines() if ' = ' in line)
            if 'Path' in record:fields.append(record)
        stream=run(REF,'x','-so','-bso0','-bsp0','-tPE',image);at=0
        for entry in fields:
            size=int(entry.get('Size','0'));value=stream[at:at+size];at+=size;assert len(value)==size
            digest=hashlib.sha256(value).hexdigest();oracle=ROOT/'expected'/(digest+'.xz')
            if not oracle.exists():oracle.write_bytes(lzma.compress(value))
            items.append(dict(path=entry['Path'].replace('\\','/'),size=size,sha256=digest))
        assert at==len(stream)
        with tempfile.TemporaryDirectory() as folder:
            run(REF,'x','-y','-tPE','-o'+folder,image)
            for path in Path(folder).rglob('*'):
                if path.is_file():value=path.read_bytes();files[path.relative_to(folder).as_posix()]=dict(size=len(value),sha256=hashlib.sha256(value).hexdigest())
        encoded=lzma.compress(data);(ROOT/(name+'.xz')).write_bytes(encoded)
        cases[name+'.xz']=dict(archive_sha256=hashlib.sha256(encoded).hexdigest(),container_sha256=hashlib.sha256(data).hexdigest(),files=files,items=items)
        (ROOT/(name+'.items.tsv')).write_text('\n'.join('F\t'+v['path']+'\t'+v['sha256']+'.xz' for v in items),encoding='utf-8')
        logs.append(f'{name}: {len(items)} reference logical outputs')
    (ROOT/'manifest.json').write_text(json.dumps(dict(generator='Native LLVM RC / LLD 20 + original asset builders and frozen corpus',cases=cases),indent=2)+'\n',encoding='utf-8')
    (WORKSPACE/'docs/archive/validation-reports/2026-10-25-f29/generation.log').write_text('\n'.join(logs)+'\n');print('\n'.join(logs))


if __name__=='__main__':main()
