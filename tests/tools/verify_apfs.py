"""Compare every logical APFS stream, including symlinks/ADS, via binary stdout."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile
sys.stdout.reconfigure(encoding='utf-8')
ROOT=Path(__file__).resolve().parents[1]/'fixtures/apfs'
parser=argparse.ArgumentParser();parser.add_argument('binary');parser.add_argument('--all',action='store_true');parser.add_argument('--reference',action='store_true');args=parser.parse_args();failures=0
with tempfile.TemporaryDirectory() as temporary:
    temporary=Path(temporary)
    for filename,case in json.loads((ROOT/'manifest.json').read_text(encoding='utf-8'))['cases'].items():
        path=temporary/filename.removesuffix('.xz');path.write_bytes(lzma.decompress((ROOT/filename).read_bytes()));passed=True
        result=subprocess.run([args.binary,'t','-tAPFS',str(path)],capture_output=True);passed=result.returncode==0
        for name,value in case['files'].items():
            command=[args.binary,'x','-so','-tAPFS']+(['-sns'] if value['kind']=='A' else [])+[str(path),name]
            result=subprocess.run(command,cwd=temporary,capture_output=True)
            primary=result.stdout[:value['size']]
            tail=b''
            if args.reference and value['kind']!='A':
                tail=b''.join(lzma.decompress((ROOT/'expected'/v['oracle']).read_bytes()) for n,v in case['files'].items() if v['kind']=='A' and n.startswith(name+':'))
            equal=result.returncode==0 and len(result.stdout)==value['size']+len(tail) and hashlib.sha256(primary).hexdigest()==value['sha256'] and result.stdout[value['size']:]==tail
            passed=passed and equal
            if not equal:print(f'  {name}: exit={result.returncode}, bytes={len(result.stdout)}, equal={equal}; {result.stderr.decode(errors="replace")[:200]}')
        print(f'{filename}: all_streams={passed}, expected_reference={case["reference"]}, files={len(case["files"])}')
        if (args.all or case['reference']) and not passed:failures+=1
print('Expected failures:',failures);raise SystemExit(bool(failures))
