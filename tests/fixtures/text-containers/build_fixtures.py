"""Reproducible Base64 / Intel HEX oracles; GNU producers run inside WSL.

Run from the workspace root. Fixtures are compressed only for repository storage.
"""
import base64
import hashlib
import io
import json
import lzma
from pathlib import Path
import random
import subprocess
import zipfile

ROOT=Path(__file__).resolve().parent
WORK=ROOT.parents[2]
TOOLS=WORK/'docs/archive/historical-backups/2026-10-25-f31/tools'
CASES={}


def digest(data):return hashlib.sha256(data).hexdigest()


def record(kind,address=0,data=b''):
    body=bytes([len(data),address>>8,address&255,kind])+data
    return b':'+(body+bytes([-sum(body)&255])).hex().upper().encode()+b'\n'


def save(name,fmt,encoded,blocks,reference=True,producer='independent Python construction'):
    (ROOT/(name+'.xz')).write_bytes(lzma.compress(encoded))
    files={};lines=[]
    for i,(address,data) in enumerate(blocks):
        item=Path(name).stem if len(blocks)==1 else str(i)
        oracle=f'{name}.{i}.raw.xz';(ROOT/'expected'/oracle).write_bytes(lzma.compress(data))
        files[item]={'size':len(data),'sha256':digest(data),'address':address,'oracle':oracle}
        lines.append(f'{item}\t{address if address is not None else "-"}\t{oracle}\n')
    (ROOT/(name+'.items.tsv')).write_text(''.join(lines),encoding='utf-8')
    CASES[name+'.xz']={'format':fmt,'archive_sha256':digest(lzma.compress(encoded)),
                          'reference':reference,'producer':producer,'files':files}


def wsl(command):
    return subprocess.run(['wsl','--','bash','-lc',command],check=True,capture_output=True).stdout


def main():
    ROOT.mkdir(exist_ok=True);(ROOT/'expected').mkdir(exist_ok=True);TOOLS.mkdir(exist_ok=True)
    for data in (b'',b'f',b'fo',b'foo',b'foob',b'fooba',b'foobar'):
        save('rfc-'+(data.decode() or 'empty')+'.b64','Base64',base64.b64encode(data),[(None,data)],bool(data),'Python base64 / RFC 4648 vectors')
    raw=bytes(range(256))*3
    save('binary.b64','Base64',base64.b64encode(raw),[(None,raw)])
    encoded=b' \t\r\nZ g = \t=\r\n'
    save('spaces.b64','Base64',encoded,[(None,b'f')],False)
    save('nbsp.b64','Base64',b'Zm9v\xa0YmFy\r\n',[(None,b'foobar')])
    raw=random.Random(3101).randbytes(200037);(TOOLS/'payload.bin').write_bytes(raw)
    linux='/mnt/e/26UP/ReCA/docs/archive/historical-backups/2026-10-25-f31/tools'
    encoded=wsl(f'base64 {linux}/payload.bin')
    assert base64.b64decode(encoded,validate=False)==raw
    save('gnu-large.b64','Base64',encoded,[(None,raw)],True,'GNU base64 9.4 + Python independent decode')
    nested=io.BytesIO()
    with zipfile.ZipFile(nested,'w',zipfile.ZIP_DEFLATED) as archive:
        info=zipfile.ZipInfo('nested/hello.txt',(2026,10,25,12,29,6));info.compress_type=zipfile.ZIP_DEFLATED
        archive.writestr(info,b'Mlib7z nested Base64\n')
    raw=nested.getvalue();save('nested.zip.b64','Base64',base64.b64encode(raw),[(None,raw)])

    wsl(f'objcopy -I binary -O ihex --change-addresses 0x0800fff0 {linux}/payload.bin {linux}/objcopy.ihex')
    save('objcopy.ihex','IHex',(TOOLS/'objcopy.ihex').read_bytes(),[(0x0800fff0,(TOOLS/'payload.bin').read_bytes())],True,'GNU objcopy 2.42')
    eof=record(1)
    save('segment.ihex','IHex',record(2,data=bytes.fromhex('1234'))+record(0,0x56,b'segment payload')+record(3,data=bytes.fromhex('12340056'))+eof,[(0x12396,b'segment payload')])
    save('gaps.ihex','IHex',record(0,0,b'first')+record(0,0x4000,b'second')+record(4,data=bytes.fromhex('9876'))+record(0,0x5432,b'third')+record(5,data=bytes.fromhex('98765432'))+eof,[(0,b'first'),(0x4000,b'second'),(0x98765432,b'third')])
    # Preserve record order and overlapping ranges as independent archive items,
    # like 7-Zip: this is an archive reader, not a firmware linker.
    save('order-overlap.ihex','IHex',record(0,0x100,b'ABCD')+record(0,0x10,b'low')+record(0,0x102,b'CD')+eof,[(0x100,b'ABCD'),(0x10,b'low'),(0x102,b'CD')])
    raw=bytes(range(255))+b'last'
    save('max-record.ihex','IHex',record(0,0x200,raw[:255])+record(0,0x2ff,raw[255:])+eof,[(0x200,raw)])
    save('top-address.ihex','IHex',record(4,data=bytes.fromhex('ffff'))+record(0,0xfff0,b'0123456789abcdef')+eof,[(0xfffffff0,b'0123456789abcdef')])
    save('lowercase.ihex','IHex',(record(0,0x20,b'lowercase')+eof).lower().replace(b'\n',b'\r\n\r\n'),[(0x20,b'lowercase')])
    save('empty.ihex','IHex',eof,[])
    # 26.01's quick detector compares the four ASCII address digits to NUL
    # on non-data records in its first three lines. Keep the ordinary producer
    # output, and also exercise its full parser after three valid data records.
    prefix=b''.join(record(0,0x7000+i,bytes([c])) for i,c in enumerate(b'pre'))
    for name in ('objcopy.ihex','segment.ihex','gaps.ihex','top-address.ihex'):
        case=CASES[name+'.xz'];case['reference']=False
        blocks=[(0x7000,b'pre')]+[(v['address'],lzma.decompress((ROOT/'expected'/v['oracle']).read_bytes())) for v in case['files'].values()]
        save('prefixed-'+name,'IHex',prefix+lzma.decompress((ROOT/(name+'.xz')).read_bytes()),blocks,True,'independent prefix + '+case['producer'])
    (ROOT/'manifest.json').write_text(json.dumps({'cases':CASES},indent=2)+'\n',encoding='utf-8')
    print(f'{len(CASES)} fixtures built')


if __name__=='__main__':main()
