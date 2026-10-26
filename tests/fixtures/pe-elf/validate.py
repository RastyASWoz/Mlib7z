"""Read-only LLVM dumps, Windows data-resource API and checksum oracles."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile
import zlib
from generate import ROOT,WORKSPACE,TOOLS,LLVM,REF,elf,pe


def main():
    cases=json.loads((ROOT/'manifest.json').read_text())['cases'];lines=[]
    for name,case in cases.items():
        data=lzma.decompress((ROOT/name).read_bytes());assert hashlib.sha256(data).hexdigest()==case['container_sha256']
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder);image=folder/name.removesuffix('.xz');image.write_bytes(data)
            result=subprocess.run([str(LLVM/'llvm-readobj.exe'),'--file-headers',str(image)],capture_output=True);assert result.returncode==0
            checked=0
            records=pe(data)['sections'] if case['format']=='PE' else elf(data)['sections']
            for section in records:
                if not section['size'] or (case['format']=='PE' and section['name']=='.rsrc'):continue
                output=folder/'section.bin'
                result=subprocess.run([str(LLVM/'llvm-objcopy.exe'),'--dump-section',section['name']+'='+str(output),str(image),str(folder/'rewritten.bin')],capture_output=True)
                assert result.returncode==0,(name,section['name'],result.stderr)
                raw=output.read_bytes();size=section['size']
                assert raw==data[section['offset']:section['offset']+size],(name,section['name']);checked+=1
            if case['reference']:
                out=folder/'ref';result=subprocess.run([str(REF),'x','-y','-t'+case['format'],'-o'+str(out),str(image)],capture_output=True);assert result.returncode==0,(name,result.stderr)
                actual={p.relative_to(out).as_posix():(p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()) for p in out.rglob('*') if p.is_file()}
                expected={n:(v['size'],v['sha256']) for n,v in case['files'].items()};assert actual==expected,(name,actual.keys(),expected.keys())
            else:
                result=subprocess.run([str(REF),'t','-tELF',str(image)],capture_output=True)
                listing=subprocess.run([str(REF),'l','-slt','-tELF',str(image)],capture_output=True)
                body=listing.stdout.decode('utf-8','replace').replace('\r','').partition('----------\n')[2]
                observed=sum(line.startswith('Path = ') for line in body.splitlines())
                assert observed!=len(case['files']),(name,observed)
                lines.append(f'  Reference extended-table gap: t={result.returncode}, item count={observed}, expected={len(case["files"])} (not a pass)')
            lines.append(f'{name}: LLVM headers + {checked} nonempty physical section dumps; reference={case["reference"]}')
    imagehlp=ctypes.WinDLL('imagehlp',use_last_error=True);imagehlp.MapFileAndCheckSumW.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(wintypes.DWORD),ctypes.POINTER(wintypes.DWORD)]
    original=wintypes.DWORD();computed=wintypes.DWORD();result=imagehlp.MapFileAndCheckSumW(str(TOOLS/'checksum.exe'),ctypes.byref(original),ctypes.byref(computed))
    assert result==0 and original.value==computed.value;lines.append(f'Windows ImageHlp checksum: {computed.value:08X} PASS')
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.LoadLibraryExW.argtypes=[wintypes.LPCWSTR,wintypes.HANDLE,wintypes.DWORD];kernel.LoadLibraryExW.restype=wintypes.HMODULE
    kernel.FreeLibrary.argtypes=[wintypes.HMODULE];kernel.FindResourceExW.argtypes=[wintypes.HMODULE,ctypes.c_void_p,ctypes.c_void_p,wintypes.WORD];kernel.FindResourceExW.restype=wintypes.HANDLE
    kernel.LoadResource.argtypes=[wintypes.HMODULE,wintypes.HANDLE];kernel.LoadResource.restype=wintypes.HANDLE
    kernel.SizeofResource.argtypes=[wintypes.HMODULE,wintypes.HANDLE];kernel.SizeofResource.restype=wintypes.DWORD
    kernel.LockResource.argtypes=[wintypes.HANDLE];kernel.LockResource.restype=ctypes.c_void_p
    module=kernel.LoadLibraryExW(str(TOOLS/'resources.exe'),None,2) # LOAD_LIBRARY_AS_DATAFILE: no image code execution.
    assert module
    try:
        for kind,name,lang,path in ((10,101,1033,'payload.bin'),(10,'NAMEDPAYLOAD',1033,'named.bin'),(24,1,1033,'manifest.xml'),(10,101,2052,'zh.bin')):
            text=ctypes.c_wchar_p(name) if isinstance(name,str) else None;identifier=ctypes.cast(text,ctypes.c_void_p) if text else ctypes.c_void_p(name)
            resource=kernel.FindResourceExW(module,ctypes.c_void_p(kind),identifier,lang);assert resource,(kind,name,lang,ctypes.get_last_error())
            handle=kernel.LoadResource(module,resource);size=kernel.SizeofResource(module,resource);pointer=kernel.LockResource(handle)
            assert ctypes.string_at(pointer,size)==(TOOLS/path).read_bytes();lines.append(f'Windows data resource {kind}/{name}/{lang}: exact bytes PASS')
    finally:kernel.FreeLibrary(module)
    # Independently check ELF SHF_COMPRESSED representation against original DWARF.
    data=lzma.decompress((ROOT/'compressed.elf.xz').read_bytes());original=lzma.decompress((ROOT/'x64.o.xz').read_bytes());headers=elf(data);other={s['name']:s for s in elf(original)['sections']};compressed=0
    for s in headers['sections']:
        flags=struct_unpack_flags(data,s['header'])
        if not flags&0x800:continue
        raw=data[s['offset']:s['offset']+s['size']];assert int.from_bytes(raw[:4],'little')==1
        value=zlib.decompress(raw[24:]);source=other[s['name']];assert value==original[source['offset']:source['offset']+source['size']];compressed+=1
    lines.append(f'Python zlib / original DWARF: {compressed} compressed sections PASS');assert compressed
    text='\n'.join(lines)+'\n';(WORKSPACE/'docs/archive/validation-reports/2026-10-25-f28/independent.log').write_text(text,encoding='utf-8');print(text)


def struct_unpack_flags(data,at):return int.from_bytes(data[at+8:at+16],'little')


if __name__=='__main__':main()
