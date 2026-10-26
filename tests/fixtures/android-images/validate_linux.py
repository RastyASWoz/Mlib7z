"""Native libsparse decoding of frozen nonempty sparse fixtures (no generation)."""
import hashlib
import json
import lzma
import os
from pathlib import Path
import subprocess
import tempfile
from generate_linux import ROOT,TOOLS,WORKSPACE


def main():
    cases=json.loads((ROOT/'manifest.json').read_text())['cases'];lines=[]
    env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/'root/usr/lib/x86_64-linux-gnu/android')+':'+str(TOOLS/'root/usr/lib/x86_64-linux-gnu'))
    for name,case in cases.items():
        if case['format']!='Sparse':continue
        with tempfile.TemporaryDirectory(prefix='mlib7z-sparse-') as folder:
            image=Path(folder)/'input.simg';output=Path(folder)/'output.raw';image.write_bytes(lzma.decompress((ROOT/name).read_bytes()))
            result=subprocess.run([str(TOOLS/'root/usr/bin/simg2img'),str(image),str(output)],env=env,capture_output=True)
            expected=next(iter(case['files'].values()))
            if name=='empty.simg.xz':
                lines.append(f'{name}: native tool rc={result.returncode}; known empty-input gap, reference / original zero bytes verify this case');assert result.returncode!=0
            else:
                assert result.returncode==0,(name,result.stderr);raw=output.read_bytes();assert len(raw)==expected['size'] and hashlib.sha256(raw).hexdigest()==expected['sha256'];lines.append(name+': native libsparse exact raw bytes PASS')
    text='\n'.join(lines)+'\n';(WORKSPACE/'docs/archive/validation-reports/2026-10-25-f30/native-sparse.log').write_text(text);print(text)


if __name__=='__main__':main()
