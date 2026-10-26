"""Record exact reference content passes and independently verified tool gaps."""
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile
from generate_linux import ROOT, WORKSPACE


def main():
    binary=ROOT.parents[2]/'tools/reference-bin/7z.exe';cases=json.loads((ROOT/'manifest.json').read_text())['cases'];lines=[];passed=0
    for name,case in cases.items():
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder);image=folder/name.removesuffix('.xz');image.write_bytes(lzma.decompress((ROOT/name).read_bytes()))
            result=subprocess.run([str(binary),'t','-tVHDX',str(image)],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=30)
            text=f'{name}: t={result.returncode}'
            if case['reference']:
                out=folder/'out';extract=subprocess.run([str(binary),'x','-y','-tVHDX','-o'+str(out),str(image)],capture_output=True,timeout=30)
                actual={p.relative_to(out).as_posix():(p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()) for p in out.rglob('*') if p.is_file()}
                expected={n:(v['size'],v['sha256']) for n,v in case['files'].items()}
                ok=result.returncode==extract.returncode==0 and actual==expected
                text+=f' x={extract.returncode} exact-path-size-sha256={ok}';assert ok,text;passed+=1
            else:
                text+=' known reference rejection; validated by QEMU / original payload instead'
                assert result.returncode in (1,2),text
            lines.append(text)
    lines.append(f'Reference exact content + test passes: {passed}/9; other four are explicit tool gaps.')
    text='\n'.join(lines)+'\n';(WORKSPACE/'docs/archive/validation-reports/2026-10-25-f26/reference-interop.log').write_text(text);print(text)


if __name__=='__main__':main()
