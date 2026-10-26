"""Exact AVB CLI outputs; bare vbmeta is an extension beyond reference 7-Zip."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]/'fixtures/avb'
parser=argparse.ArgumentParser();parser.add_argument('binary');parser.add_argument('--all',action='store_true');args=parser.parse_args()
cases=json.loads((ROOT/'manifest.json').read_text())['cases'];failures=0
with tempfile.TemporaryDirectory() as temporary:
    temporary=Path(temporary)
    for name,case in cases.items():
        source=temporary/name.removesuffix('.xz');source.write_bytes(lzma.decompress((ROOT/name).read_bytes()));out=temporary/('out-'+name)
        run=subprocess.run([args.binary,'x','-y','-tAVB','-o'+str(out),str(source)],capture_output=True)
        actual={p.relative_to(out).as_posix():(p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()) for p in out.rglob('*') if p.is_file()}
        expected={key:(value['size'],value['sha256']) for key,value in case['files'].items()}
        test=subprocess.run([args.binary,'t','-tAVB',str(source)],capture_output=True)
        passed=run.returncode==0 and test.returncode==0 and actual==expected
        print(f'{name}: extract={run.returncode}, test={test.returncode}, complete_content={passed}, reference={case["reference"]}; paths={list(actual)}')
        if (args.all or case['reference']) and not passed:failures+=1
print(f'Expected interoperability failures: {failures}')
raise SystemExit(bool(failures))
