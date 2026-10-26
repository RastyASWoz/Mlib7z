"""Record independent tool interoperability; never convert partial output to a pass."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]/'fixtures/text-containers'
parser=argparse.ArgumentParser();parser.add_argument('binary');parser.add_argument('--native',action='store_true');parser.add_argument('--all',action='store_true');args=parser.parse_args()
cases=json.loads((ROOT/'manifest.json').read_text())['cases'];failures=0
with tempfile.TemporaryDirectory() as temporary:
    temporary=Path(temporary)
    for name,case in cases.items():
        source=temporary/name.removesuffix('.xz');source.write_bytes(lzma.decompress((ROOT/name).read_bytes()));out=temporary/('out-'+name)
        run=subprocess.run([args.binary,'x','-y','-t'+case['format'],'-o'+str(out),str(source)],capture_output=True)
        actual={p.relative_to(out).as_posix():(p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()) for p in out.rglob('*') if p.is_file()}
        expected={key:(value['size'],value['sha256']) for key,value in case['files'].items()}
        passed=run.returncode==0 and actual==expected
        print(f'{name}: exit={run.returncode}, complete_content={passed}, expected_reference={case["reference"]}; paths={list(actual)}')
        if (args.all or case['reference']) and not passed:failures+=1
        if args.native and name=='top-address.ihex.xz':
            # SRecord 1.64 aborts on a range ending exactly at 2**32; BFD can
            # decode this single bounded 16-byte section without a giant gap.
            src='/mnt/'+str(source).replace(':','').replace('\\','/');src=src[:5]+src[5].lower()+src[6:]
            target=temporary/'top.raw';dst='/mnt/'+str(target).replace(':','').replace('\\','/');dst=dst[:5]+dst[5].lower()+dst[6:]
            native=subprocess.run(['wsl','--','objcopy','-I','ihex','-O','binary',src,dst],capture_output=True)
            value=next(iter(case['files'].values()));passed=native.returncode==0 and target.read_bytes()==lzma.decompress((ROOT/'expected'/value['oracle']).read_bytes())
            print(f'  GNU objcopy highest range: exit={native.returncode}, complete_content={passed}')
            if not passed:failures+=1
        if args.native and case['format']=='IHex' and case['files'] and 'top-address' not in name:
            # Native GNU BFD independent addressed extraction. Dense output only
            # for each bounded range; no allocation across sparse address gaps.
            src='/mnt/'+str(source).replace(':','').replace('\\','/');src=src[:5]+src[5].lower()+src[6:]
            # Windows temp files are accessible through /mnt/c/... .
            for item,value in case['files'].items():
                if name=='order-overlap.ihex.xz':continue # objcopy intentionally flattens overlapping records
                target=temporary/(name+item+'.raw');dst='/mnt/'+str(target).replace(':','').replace('\\','/');dst=dst[:5]+dst[5].lower()+dst[6:]
                tool='/mnt/e/26UP/ReCA/docs/archive/historical-backups/2026-10-25-f31/tools/root/usr/bin/srec_cat'
                library='/mnt/e/26UP/ReCA/docs/archive/historical-backups/2026-10-25-f31/tools/root/usr/lib/x86_64-linux-gnu'
                start=value['address'];end=start+value['size']
                command=f'LD_LIBRARY_PATH={library} {tool} {src} -Intel -crop {start} {end} -offset -{start} -o {dst} -binary'
                native=subprocess.run(['wsl','--','bash','-lc',command],capture_output=True)
                passed=native.returncode==0 and target.read_bytes()==lzma.decompress((ROOT/'expected'/value['oracle']).read_bytes())
                print(f'  SRecord {item} at {start:#x}: exit={native.returncode}, complete_content={passed}; {native.stderr.decode(errors="replace").strip()}')
                if not passed:failures+=1
print(f'Expected interoperability failures: {failures}')
raise SystemExit(bool(failures))
