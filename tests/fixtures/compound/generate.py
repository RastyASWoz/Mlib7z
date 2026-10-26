"""Independent Windows ole32 CFBs plus fully relocated sectors / directory IDs."""
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parents[2]
TOOLS = WORKSPACE / "docs/archive/historical-backups/2026-10-25-f25/tools"
TOOL = TOOLS / "build/Release/native_storage.exe"
FREE, END, FAT, DIF = 0xffffffff, 0xfffffffe, 0xfffffffd, 0xfffffffc


def u32(data, at): return struct.unpack_from("<I", data, at)[0]
def set32(data, at, value): struct.pack_into("<I", data, at, value)


def layout(data):
    sector = 1 << struct.unpack_from("<H", data, 30)[0]
    def block(sid): return data[(sid+1)*sector:(sid+2)*sector]
    fat_ids = [u32(data, 76+4*i) for i in range(min(109, u32(data, 44)))]
    difat_ids = []; sid = u32(data, 68)
    for _ in range(u32(data, 72)):
        difat_ids.append(sid); buf = block(sid)
        fat_ids += [u32(buf, i) for i in range(0, sector-4, 4) if u32(buf, i) != FREE]
        sid = u32(buf, sector-4)
    fat = [u32(block(sid), i) for sid in fat_ids for i in range(0, sector, 4)]
    def chain(sid):
        ids = []
        while sid != END:
            assert sid < len(fat) and sid not in ids
            ids.append(sid); sid = fat[sid]
        return ids
    directory = chain(u32(data, 48))
    return sector, fat_ids, difat_ids, fat, directory


def relocate(data, mapping):
    sector, fat_ids, difat_ids, fat, directory = layout(data)
    def remap(sid): return mapping[sid] if sid < len(mapping) else sid
    result = bytearray(len(data)); result[:sector] = data[:sector]
    for old, new in enumerate(mapping): result[(new+1)*sector:(new+2)*sector] = data[(old+1)*sector:(old+2)*sector]
    for at in (48, 60, 68): set32(result, at, remap(u32(data, at)))
    for at in range(76, 512, 4): set32(result, at, remap(u32(data, at)))
    # FAT position is indexed by the *new* physical sector number.
    moved = [FREE]*len(fat)
    for old, value in enumerate(fat):
        if old < len(mapping): moved[mapping[old]] = remap(value)
    for i, sid in enumerate(fat_ids):
        at=(mapping[sid]+1)*sector
        struct.pack_into("<"+"I"*(sector//4), result, at, *moved[i*(sector//4):(i+1)*(sector//4)])
    for sid in difat_ids:
        at=(mapping[sid]+1)*sector
        for offset in range(0, sector, 4): set32(result, at+offset, remap(u32(data,(sid+1)*sector+offset)))
    for sid in directory:
        at=(mapping[sid]+1)*sector
        for offset in range(0,sector,128):
            item=at+offset; kind=result[item+66]; size=struct.unpack_from("<Q",result,item+120)[0]
            if kind==5 or (kind==2 and size>=4096): set32(result,item+116,remap(u32(result,item+116)))
    return result


def directory_hole(data):
    result=bytearray(data);sector,_,_,_,directory=layout(data)
    positions=[(sid+1)*sector+i for sid in directory for i in range(0,sector,128)]
    old=2;new=next(i for i in range(len(positions)-1,0,-1) if result[positions[i]+66]==0)
    assert old!=new and result[positions[old]+66]!=0
    result[positions[new]:positions[new]+128]=result[positions[old]:positions[old]+128]
    result[positions[old]:positions[old]+128]=bytes(128)
    for p in positions:
        if result[p+66]:
            for offset in (68,72,76):
                if u32(result,p+offset)==old:set32(result,p+offset,new)
    return result


def packed(name):
    alphabet="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";out="";at=0
    while at<len(name):
        value=alphabet.index(name[at]);at+=1
        if at<len(name):value+=64*alphabet.index(name[at]);at+=1;out+=chr(0x3800+value)
        else:out+=chr(0x4800+value)
    return out


def display(name):
    out="";alphabet="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
    for ch in name:
        n=ord(ch)
        if n<32:out+=f"[{n}]"
        elif 0x3800<=n<0x4800:out+=alphabet[(n-0x3800)&63]+alphabet[(n-0x3800)>>6]
        elif 0x4800<=n<0x4840:out+=alphabet[n-0x4800]
        elif n==0x4840:out+="!"
        else:out+=ch
    return out


def main():
    (ROOT/"expected").mkdir(exist_ok=True)
    data=lambda n: bytes((i*31+i//8192)%256 for i in range(n))
    basic={"Empty":None,"Nested":None,"Nested/Deeper":None,"big.bin":data(180123),"b4096":data(4096),
           "b4095":data(4095),"b64":data(64),"b65":data(65),"zero":b"","N"*31:b"31 units",
           "Nested/Deeper/测试🚀":data(257),"Nested/inner.bin":data(8201),"\x05SummaryInformation":b"known property stream bytes"}
    basic.update({f"mini-{i:02}":data(257+i) for i in range(40)})
    large={"LargeDIFAT.bin":data((9<<20)+19),"small":b"mini DIFAT test"}
    msi={"\u4840"+packed("_StringPool"):b"MSI-like string pool bytes",packed("Cabinet"):(ROOT.parent/"cab/mszip.cab").read_bytes(),
         "\u4840"+packed("_Tables"):b"known encoded-name table",packed("odd"):b"single code unit tail"}
    plans={};cases={};logs=[]
    def plan(label,items):
        files={};dirs=[];lines=[]
        for index,(name,content) in enumerate(items.items()):
            shown="/".join(display(part) for part in name.split('/'))
            if content is None:lines.append("D\t"+name);dirs.append(shown)
            else:
                path=ROOT/"expected"/f"{label}-{index:03}.bin";path.write_bytes(content)
                lines.append("F\t"+name+"\t"+str(path))
                files[shown]=dict(size=len(content),sha256=hashlib.sha256(content).hexdigest(),expected=path.relative_to(ROOT).as_posix())
        path=TOOLS/(label+".tsv");path.write_text('\n'.join(lines)+'\n',encoding='utf-8');plans[label]=path
        return files,dirs
    contents={label:plan(label,items) for label,items in (("empty",{}),("basic",basic),("large",large),("msi",msi))}
    for name,version,label in (("empty-v3",3,"empty"),("empty-v4",4,"empty"),("basic-v3",3,"basic"),("basic-v4",4,"basic"),("difat-v3",3,"large"),("msi-names",3,"msi")):
        path=ROOT/(name+".cfb");r=subprocess.run([str(TOOL),'create',str(path),str(plans[label]),str(512 if version==3 else 4096)],capture_output=True,text=True);assert r.returncode==0,r.stderr
        cases[path.name]=dict(label=label,files=contents[label][0],directories=contents[label][1])
    original=(ROOT/"basic-v3.cfb").read_bytes();sector=512;n=len(original)//sector-1
    mapping=list(range(n));random.Random(25).shuffle(mapping)
    mini=u32(original,60);zero=list(range(n));zero[0],zero[mini]=zero[mini],zero[0]
    for name,data in (("fragmented-v3",relocate(original,mapping)),("hole-v3",directory_hole(original)),("minifat-zero",relocate(original,zero))):
        path=ROOT/(name+".cfb");path.write_bytes(data);cases[path.name]=dict(label="basic",files=contents["basic"][0],directories=contents["basic"][1])
    for name,case in cases.items():
        path=ROOT/name;data=path.read_bytes();sector,fids,dids,_,directory=layout(data)
        case.update(archive_sha256=hashlib.sha256(data).hexdigest(),sector_size=sector,fat_sectors=len(fids),difat_sectors=len(dids),directory_sectors=len(directory),mini_fat_start=u32(data,60))
        r=subprocess.run([str(TOOL),'verify',str(path),str(plans[case['label']]),str(sector)],capture_output=True,text=True)
        logs.append(name+': '+r.stdout.strip());assert r.returncode==0,(name,r.stderr)
        expected=["D\t"+name for name in case["directories"]]
        expected += ["F\t"+name+"\t"+item["expected"] for name,item in case["files"].items()]
        (ROOT/(name+".expected.tsv")).write_text('\n'.join(expected),encoding='utf-8')
    assert cases['difat-v3.cfb']['difat_sectors']>=1 and cases['difat-v3.cfb']['fat_sectors']>109
    assert cases['minifat-zero.cfb']['mini_fat_start']==0
    (ROOT/"manifest.json").write_text(json.dumps(dict(generator="Windows ole32 StgCreateStorageEx / independent relocation",cases=cases),ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    (WORKSPACE/"docs/archive/validation-reports/2026-10-25-f25/independent.log").write_text('\n'.join(logs)+'\n',encoding='utf-8');print('\n'.join(logs))


if __name__=="__main__":main()
