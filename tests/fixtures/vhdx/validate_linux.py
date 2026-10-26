"""Read-only QEMU check / compare for the frozen VHDX fixture set."""
import hashlib
import json
import lzma
import os
from pathlib import Path
import subprocess
import tempfile
from generate_linux import ROOT, TOOLS, WORKSPACE


def main():
    cases=json.loads((ROOT/'manifest.json').read_text())['cases']
    env=dict(os.environ,LD_LIBRARY_PATH=str(TOOLS/'root/usr/lib/x86_64-linux-gnu'))
    tool=TOOLS/'root/usr/bin/qemu-img';lines=[]
    def run(*args):
        result=subprocess.run([str(tool),*map(str,args)],env=env,capture_output=True,text=True)
        if result.returncode:raise RuntimeError((args,result.returncode,result.stdout,result.stderr))
        return result.stdout.strip()
    lines.append(run('--version'))
    for name,case in cases.items():
        encoded=(ROOT/name).read_bytes();data=lzma.decompress(encoded)
        assert hashlib.sha256(encoded).hexdigest()==case['archive_sha256']
        assert hashlib.sha256(data).hexdigest()==case['container_sha256']
        if case['logical_sector']==4096:
            lines.append(name+': QEMU 8.2 logical-4096 limitation; reference 7-Zip exact bytes recorded separately')
            continue
        with tempfile.TemporaryDirectory(prefix='mlib7z-vhdx-verify-') as folder:
            folder=Path(folder);image=folder/'disk.vhdx';raw=folder/'expected.raw';image.write_bytes(data)
            if case['oracle']=='chunk-boundary':
                with raw.open('wb') as output:
                    output.truncate(case['virtual_size']);output.write(bytes([0x39])*512);output.seek(4<<30);output.write(bytes([0xa7])*512)
            else:
                value=lzma.decompress((ROOT/name.replace('.vhdx.xz','.raw.xz')).read_bytes())
                assert len(value)==case['virtual_size'] and hashlib.sha256(value).hexdigest()==case['raw_sha256']
                raw.write_bytes(value)
            lines.append(name+': '+run('check','-f','vhdx',image))
            lines.append('  '+run('compare','-f','vhdx','-F','raw',image,raw))
    text='\n'.join(lines)+'\n'
    (WORKSPACE/'docs/archive/validation-reports/2026-10-25-f26/qemu-interop.log').write_text(text);print(text)


if __name__=='__main__':main()
