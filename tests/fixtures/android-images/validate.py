"""Read-only checks: reference subset and independent SHA256/LP extent parser."""
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parent
WORKSPACE=ROOT.parents[2]
REF=ROOT.parents[2]/'tools/reference-bin/7z.exe'


def lp_contents(data,slot):
    valid=[]
    for at in (4096,8192):
        g=bytearray(data[at:at+52]);saved=g[8:40];g[8:40]=bytes(32)
        if g[:8]==struct.pack('<II',0x616c4467,52) and hashlib.sha256(g).digest()==saved:valid.append(g)
    assert valid;maximum,count=struct.unpack_from('<II',valid[0],40);metadata=[]
    for at in (12288+maximum*slot,12288+maximum*(count+slot)):
        size=struct.unpack_from('<I',data,at+8)[0];header=bytearray(data[at:at+size]);saved=header[12:44];header[12:44]=bytes(32)
        if hashlib.sha256(header).digest()!=saved:continue
        tables_size=struct.unpack_from('<I',header,44)[0];tables=data[at+size:at+size+tables_size]
        if hashlib.sha256(tables).digest()==header[48:80]:metadata.append((header,tables))
    assert metadata;h,t=metadata[0];po,pn,ps=struct.unpack_from('<III',h,80);eo,en,es=struct.unpack_from('<III',h,92);result={}
    for i in range(pn):
        p=po+i*ps;name=t[p:p+36].split(b'\0')[0].decode();first,count=struct.unpack_from('<II',t,p+40);raw=bytearray()
        for index in range(first,first+count):
            units,kind,sector,device=struct.unpack_from('<QIQI',t,eo+index*es);assert device==0
            raw+=data[sector*512:(sector+units)*512] if kind==0 else bytes(units*512)
        result[name+('.img' if count else '')]=bytes(raw)
    return result


def main():
    cases=json.loads((ROOT/'manifest.json').read_text())['cases'];lines=[];passed=0
    for name,case in cases.items():
        encoded=(ROOT/name).read_bytes();data=lzma.decompress(encoded);assert hashlib.sha256(encoded).hexdigest()==case['archive_sha256'] and hashlib.sha256(data).hexdigest()==case['container_sha256']
        if case['format']=='LP':
            for slot,expected in case['slots'].items():
                contents=lp_contents(data,int(slot));assert {n:(len(v),hashlib.sha256(v).hexdigest()) for n,v in contents.items()}=={n:(v['size'],v['sha256']) for n,v in expected.items()}
            lines.append(name+': independent Python SHA256 + every metadata slot / original extent bytes PASS')
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder);path=folder/name.removesuffix('.xz');path.write_bytes(data);out=folder/'out'
            result=subprocess.run([str(REF),'x','-y','-t'+case['format'],'-o'+str(out),str(path)],capture_output=True,timeout=30)
            actual={p.relative_to(out).as_posix():(p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()) for p in out.rglob('*') if p.is_file()}
            wanted={n:(v['size'],v['sha256']) for n,v in case['files'].items()}
            if case['reference']:assert result.returncode==0 and actual==wanted,(name,result.returncode);passed+=1
            lines.append(f'  reference x={result.returncode} content={actual==wanted} counted-pass={case["reference"]}')
    lines.append(f'Reference exact content passes: {passed}/{len(cases)}; recovery error returns are not passes.')
    text='\n'.join(lines)+'\n';(WORKSPACE/'docs/archive/validation-reports/2026-10-25-f30/reference-interop.log').write_text(text);print(text)


if __name__=='__main__':main()
