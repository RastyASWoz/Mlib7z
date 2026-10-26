"""Freeze reference paths, constrained by original known payload bytes."""
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import tempfile
from generate_linux import ROOT, WORKSPACE, TOOLS, WORK


def main():
    plan=json.loads((ROOT/'generation.json').read_text());cases={};logs=[]
    reference=ROOT.parents[2]/'tools/reference-bin/7z.exe'
    for name,case in plan['cases'].items():
        image=WORK/name;data=image.read_bytes();encoded=(ROOT/(name+'.xz')).read_bytes()
        assert hashlib.sha256(data).hexdigest()==case['container_sha256'] and lzma.decompress(encoded)==data
        files={};directories=[];items=[]
        if name=='ffs3-large.fv':
            files=case['known_files']
            raw=(WORK/'large.bin').read_bytes()
            entry=next(iter(files.values()));(ROOT/'expected'/(entry['sha256']+'.xz')).write_bytes(lzma.compress(raw))
            items=[dict(path=n,dir=False,**v) for n,v in files.items()]
        else:
            refname='basic.fv' if name=='erase-zero.fv' else name
            listing=subprocess.run([str(reference),'l','-slt','-t'+case['format'],str(WORK/refname)],capture_output=True,check=True)
            text=listing.stdout.decode('utf-8','strict').replace('\r','');records=text.split('----------\n',1)[1].strip().split('\n\n')
            listing_items=[]
            for record in records:
                fields=dict(line.split(' = ',1) for line in record.splitlines() if ' = ' in line)
                if 'Path' in fields:listing_items.append(fields)
            stream=subprocess.run([str(reference),'x','-so','-bso0','-bsp0','-t'+case['format'],str(WORK/refname)],capture_output=True,check=True).stdout
            at=0
            for fields in listing_items:
                item=dict(path=fields['Path'].replace('\\','/'),dir=fields.get('Folder')=='+',size=0)
                if not item['dir']:
                    size=int(fields['Size']);value=stream[at:at+size];assert len(value)==size;at+=size
                    digest=hashlib.sha256(value).hexdigest()
                    if not case.get('corpus'):assert digest in plan['known_payloads'] and size==plan['known_payloads'][digest],(name,item['path'],size)
                    item.update(size=size,sha256=digest);(ROOT/'expected'/(digest+'.xz')).write_bytes(lzma.compress(value))
                items.append(item)
            assert at==len(stream),(name,at,len(stream))
            with tempfile.TemporaryDirectory() as folder:
                result=subprocess.run([str(reference),'x','-y','-t'+case['format'],'-o'+folder,str(WORK/refname)],capture_output=True,timeout=60)
                assert result.returncode==0,(name,result.returncode,(result.stdout+result.stderr)[-1200:])
                for path in sorted(Path(folder).rglob('*')):
                    relative=path.relative_to(folder).as_posix()
                    if path.is_dir():directories.append(relative);continue
                    value=path.read_bytes();digest=hashlib.sha256(value).hexdigest()
                    if not case.get('corpus'):assert digest in plan['known_payloads'] and len(value)==plan['known_payloads'][digest],(name,relative,len(value),digest)
                    (ROOT/'expected'/(digest+'.xz')).write_bytes(lzma.compress(value))
                    files[relative]=dict(size=len(value),sha256=digest)
            logs.append(name+': '+('reference exact output paths + known payload hashes' if not case.get('corpus') else 'reference OVMF corpus paths / bytes'))
        item={k:v for k,v in case.items() if k not in ('path','known_files')};item.update(files=files,directories=directories,items=items)
        cases[name+'.xz']=item
        expected=['D\t'+n for n in directories]+['F\t'+n+'\t'+v['sha256']+'.xz' for n,v in files.items()]
        (ROOT/(name+'.expected.tsv')).write_text('\n'.join(expected),encoding='utf-8')
        (ROOT/(name+'.items.tsv')).write_text('\n'.join(('D\t'+v['path']) if v['dir'] else ('F\t'+v['path']+'\t'+v['sha256']+'.xz') for v in items),encoding='utf-8')
        logs.append(f'  {len(files)} files, {len(directories)} directories')
    (ROOT/'manifest.json').write_text(json.dumps(dict(generator=plan['generator'],cases=cases),indent=2)+'\n',encoding='utf-8')
    text='\n'.join(logs)+'\n';(WORKSPACE/'docs/archive/validation-reports/2026-10-25-f27/reference-generation.log').write_text(text,encoding='utf-8');print(text)


if __name__=='__main__':main()
