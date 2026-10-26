"""Read-only reference plus Windows image/string/version resource oracles."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile
from generate import ROOT,WORKSPACE,TOOLS,REF


def main():
    cases=json.loads((ROOT/'manifest.json').read_text())['cases'];lines=[]
    with tempfile.TemporaryDirectory() as folder:
        folder=Path(folder)
        for name,case in cases.items():
            encoded=(ROOT/name).read_bytes();data=lzma.decompress(encoded);assert hashlib.sha256(encoded).hexdigest()==case['archive_sha256'] and hashlib.sha256(data).hexdigest()==case['container_sha256']
            image=folder/name.removesuffix('.xz');image.write_bytes(data)
            result=subprocess.run([str(REF),'x','-so','-bso0','-bsp0','-tPE',str(image)],capture_output=True);assert result.returncode==0
            at=0
            for item in case['items']:
                value=result.stdout[at:at+item['size']];at+=item['size'];assert hashlib.sha256(value).hexdigest()==item['sha256']
            assert at==len(result.stdout);lines.append(name+': all reference logical streams PASS')
        user=ctypes.WinDLL('user32',use_last_error=True);gdi=ctypes.WinDLL('gdi32',use_last_error=True)
        user.LoadImageW.argtypes=[wintypes.HINSTANCE,wintypes.LPCWSTR,wintypes.UINT,ctypes.c_int,ctypes.c_int,wintypes.UINT];user.LoadImageW.restype=wintypes.HANDLE
        gdi.DeleteObject.argtypes=[wintypes.HANDLE];user.DestroyIcon.argtypes=[wintypes.HANDLE]
        for label,case in (('bmp','specials64.exe.xz'),('palette','palette.exe.xz')):
            files=cases[case]['files']
            for extension,kind in (('.bmp',0),('.ico',1)):
                item=next(v for n,v in files.items() if n.endswith(extension));path=folder/(label+extension);path.write_bytes(lzma.decompress((ROOT/'expected'/(item['sha256']+'.xz')).read_bytes()))
                handle=user.LoadImageW(None,str(path),kind,0,0,0x10|(0x2000 if kind==0 else 0));assert handle,(path,ctypes.get_last_error())
                if kind:gdi_result=user.DestroyIcon(handle)
                else:gdi_result=gdi.DeleteObject(handle)
                assert gdi_result;lines.append('Windows LoadImageW '+path.name+': decoded PASS')
        kernel=ctypes.WinDLL('kernel32',use_last_error=True);kernel.LoadLibraryExW.argtypes=[wintypes.LPCWSTR,wintypes.HANDLE,wintypes.DWORD];kernel.LoadLibraryExW.restype=wintypes.HMODULE
        kernel.FreeLibrary.argtypes=[wintypes.HMODULE];user.LoadStringW.argtypes=[wintypes.HINSTANCE,wintypes.UINT,wintypes.LPWSTR,ctypes.c_int];user.LoadStringW.restype=ctypes.c_int
        module=kernel.LoadLibraryExW(str(folder/'specials64.exe'),None,2);assert module
        try:
            for ident,wanted in ((1,'Hello Mlib7z'),(17,'line one\nline two'),(33,'quote: "quoted"')):
                text=ctypes.create_unicode_buffer(4096);n=user.LoadStringW(module,ident,text,4096);assert n and text.value==wanted;lines.append(f'Windows LoadStringW {ident}: original text PASS')
        finally:kernel.FreeLibrary(module)
        version=ctypes.WinDLL('version',use_last_error=True)
        version.GetFileVersionInfoSizeW.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(wintypes.DWORD)];version.GetFileVersionInfoSizeW.restype=wintypes.DWORD
        version.GetFileVersionInfoW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p];version.VerQueryValueW.argtypes=[ctypes.c_void_p,wintypes.LPCWSTR,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(wintypes.UINT)]
        for name in ('specials64.exe','driver-version.exe','corpus-driver.sys'):
            ignored=wintypes.DWORD();size=version.GetFileVersionInfoSizeW(str(folder/name),ctypes.byref(ignored));assert size
            block=ctypes.create_string_buffer(size);assert version.GetFileVersionInfoW(str(folder/name),0,size,block)
            pointer=ctypes.c_void_p();length=wintypes.UINT();assert version.VerQueryValueW(block,'\\',ctypes.byref(pointer),ctypes.byref(length)) and length.value>=52
            words=ctypes.cast(pointer,ctypes.POINTER(wintypes.DWORD));assert words[0]==0xfeef04bd
            if name!='corpus-driver.sys':assert words[2]==0x10002 and words[3]==0x30004
            lines.append('Windows VerQueryValueW '+name+': fixed version fields PASS')
    text='\n'.join(lines)+'\n';(WORKSPACE/'docs/archive/validation-reports/2026-10-25-f29/independent.log').write_text(text);print(text)


if __name__=='__main__':main()
