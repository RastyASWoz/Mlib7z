"""Whole LVM item comparison against independent physical-sector oracles."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]/'fixtures/lvm'
parser=argparse.ArgumentParser();parser.add_argument('binary');args=parser.parse_args();failures=0
with tempfile.TemporaryDirectory() as temporary:
    temporary=Path(temporary)
    for name,case in json.loads((ROOT/'manifest.json').read_text(encoding='utf-8'))['cases'].items():
        source=temporary/name.removesuffix('.xz');source.write_bytes(lzma.decompress((ROOT/name).read_bytes()));out=temporary/('out-'+name)
        result=subprocess.run([args.binary,'x','-y','-tLVM','-o'+str(out),str(source)],capture_output=True)
        actual={p.relative_to(out).as_posix():(p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()) for p in out.rglob('*') if p.is_file()}
        expected={key:(v['size'],v['sha256']) for key,v in case['files'].items()}
        passed=result.returncode==0 and actual==expected;print(f'{name}: exit={result.returncode}, complete_content={passed}, items={list(actual)}')
        if not passed:failures+=1
print(f'Content failures: {failures}');raise SystemExit(bool(failures))
