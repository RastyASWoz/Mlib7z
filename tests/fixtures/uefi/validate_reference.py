"""Read-only reference validation, preserving all duplicate-name logical streams."""
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile
from generate_linux import ROOT, WORKSPACE


def main():
    cases=json.loads((ROOT/'manifest.json').read_text())['cases'];binary=ROOT.parents[2]/'tools/reference-bin/7z.exe';lines=[];passed=0
    for name,case in cases.items():
        with tempfile.TemporaryDirectory() as folder:
            image=Path(folder)/name.removesuffix('.xz');encoded=(ROOT/name).read_bytes();data=lzma.decompress(encoded)
            assert hashlib.sha256(encoded).hexdigest()==case['archive_sha256'] and hashlib.sha256(data).hexdigest()==case['container_sha256']
            image.write_bytes(data)
            result=subprocess.run([str(binary),'t','-t'+case['format'],str(image)],capture_output=True,timeout=45)
            line=f'{name}: reference t={result.returncode}'
            if case['reference']:
                stream=subprocess.run([str(binary),'x','-so','-bso0','-bsp0','-t'+case['format'],str(image)],capture_output=True,timeout=45)
                assert result.returncode==stream.returncode==0,(name,result.returncode,stream.returncode)
                at=0;files=0
                for item in case['items']:
                    if item['dir']:continue
                    value=stream.stdout[at:at+item['size']];at+=item['size'];files+=1
                    assert len(value)==item['size'] and hashlib.sha256(value).hexdigest()==item['sha256'],(name,item['path'])
                assert at==len(stream.stdout);passed+=1;line+=f' all {files} logical streams match (duplicate names retained)'
            else:
                line+=' outside reference support; original EDK II bytes + UEFIExtract verify content instead'
                assert result.returncode in (1,2),(name,result.returncode)
            lines.append(line)
    lines.append(f'Reference complete logical-stream passes: {passed}/11; remaining two are explicit format-support gaps.')
    text='\n'.join(lines)+'\n';(WORKSPACE/'docs/archive/validation-reports/2026-10-25-f27/reference-interop.log').write_text(text,encoding='utf-8');print(text)


if __name__=='__main__':main()
