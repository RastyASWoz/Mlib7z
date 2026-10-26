"""Independent UEFIExtract body-byte checks against all frozen logical leaves."""
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile
from generate_linux import ROOT, TOOLS, WORKSPACE


def main():
    cases=json.loads((ROOT/'manifest.json').read_text())['cases'];tool=TOOLS/'root/usr/bin/uefiextract';lines=[]
    for name,case in cases.items():
        with tempfile.TemporaryDirectory(prefix='mlib7z-uefi-') as folder:
            image=Path(folder)/name.removesuffix('.xz');image.write_bytes(lzma.decompress((ROOT/name).read_bytes()))
            result=subprocess.run([str(tool),str(image),'dump'],capture_output=True,text=True,timeout=90)
            bodies={hashlib.sha256(p.read_bytes()).hexdigest() for p in Path(str(image)+'.dump').rglob('body.bin')}
            wanted={entry['sha256'] for entry in case['items'] if not entry['dir']}
            missing=wanted-bodies
            # UEFIExtract models these PAD bodies as volume-extension metadata,
            # not extractable body.bin leaves. They remain reference-byte oracles.
            metadata={entry['sha256'] for entry in case['items'] if not entry['dir'] and entry['size']==20 and entry['path'].split('/')[-1]=='FFFFFFFF'}
            empty={hashlib.sha256(b'').hexdigest()}
            unhandled=missing-metadata-empty
            line=f'{name}: rc={result.returncode} body hashes={len(wanted & bodies)}/{len(wanted)} metadata-only={len(missing & metadata)} empty-not-emitted={len(missing & empty)} unhandled={sorted(unhandled)}'
            lines.append(line)
            if unhandled:lines.append((result.stdout+result.stderr)[-1200:])
            assert result.returncode==0 and not unhandled,line
    text='\n'.join(lines)+'\n';(WORKSPACE/'docs/archive/validation-reports/2026-10-25-f27/independent.log').write_text(text);print(text)


if __name__=='__main__':main()
