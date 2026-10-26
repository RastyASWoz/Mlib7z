"""Reproducible FLV media and independent tag/track byte oracles (WSL FFmpeg)."""
import hashlib
import json
import lzma
from pathlib import Path
import shlex
import struct
import subprocess

ROOT=Path(__file__).resolve().parent;WORK=ROOT.parents[2]
TOOLS=WORK/'docs/archive/historical-backups/2026-10-25-f32/tools'
FFMPEG=TOOLS/'ffmpeg-7.0.2-amd64-static/ffmpeg'
CASES={};COMMANDS=[]
AUDIO=['pcm','adpcm','mp3','pcm_le','nellymoser16','nellymoser8','nellymoser','g711a','g711m','audio9','aac','speex','audio12','audio13','mp3','audio15']
VIDEO=['video0','jpeg','h263','screen','vp6','vp6alpha','screen2','avc','video8','video9','video10','video11','video12','video13','video14','video15']


def linux(path):
    path=Path(path).resolve().as_posix();return '/mnt/'+path[0].lower()+path[2:]


def media(name,arguments):
    target=TOOLS/name
    command=[linux(FFMPEG),'-nostdin','-y','-hide_banner','-loglevel','error',*arguments,
             '-fflags','+bitexact','-flags:v','+bitexact','-flags:a','+bitexact','-threads','1','-f','flv',linux(target)]
    COMMANDS.append(shlex.join(command));subprocess.run(['wsl','--','bash','-lc',shlex.join(command)],check=True)
    return target.read_bytes()


def header(flags=5,extra=b''):return b'FLV\x01'+bytes([flags])+struct.pack('>I',9+len(extra))+extra+bytes(4)


def tag(kind,data,time=0):
    size=len(data);return bytes([kind])+size.to_bytes(3,'big')+(time&0xffffff).to_bytes(3,'big')+bytes([time>>24])+bytes(3)+data+struct.pack('>I',11+size)


def parse(encoded):
    assert encoded[:4]==b'FLV\x01' and not encoded[4]&~5
    at=int.from_bytes(encoded[5:9],'big');assert int.from_bytes(encoded[at:at+4],'big')==0;at+=4;tracks={}
    while at<len(encoded):
        assert len(encoded)-at>=15
        kind=encoded[at];size=int.from_bytes(encoded[at+1:at+4],'big');end=at+11+size
        assert end+4<=len(encoded) and encoded[at+8:at+11]==bytes(3)
        assert int.from_bytes(encoded[end:end+4],'big')==11+size
        if kind in (8,9):
            assert size;tracks.setdefault(kind,[]).append((encoded[at+11:end],encoded[at:end+4]))
        else:assert kind==18
        at=end+4
    return tracks


def save(name,encoded,reference=True,real=False):
    tracks=parse(encoded);files={};lines=[];wrapped_lines=[]
    raw=len(tracks)==1 and len({(p[0]>>4 if kind==8 else p[0]&15) for kind,values in tracks.items() for p,_ in values})==1
    for index,(kind,values) in enumerate(tracks.items()):
        first=values[0][0][0];codec=first>>4 if kind==8 else first&15
        extension=(AUDIO if kind==8 else VIDEO)[codec] if raw else ('audio.flv' if kind==8 else 'video.flv')
        item=Path(name).stem+'.'+extension
        data=b''.join(payload[1:] for payload,_ in values) if raw else header(4 if kind==8 else 1)+b''.join(record for _,record in values)
        oracle=f'{name}.{index}.raw.xz';(ROOT/'expected'/oracle).write_bytes(lzma.compress(data))
        wrapped=header(4 if kind==8 else 1)+b''.join(record for _,record in values)
        wrapped_name=Path(name).stem+('.audio.flv' if kind==8 else '.video.flv');wrapped_oracle=f'{name}.{index}.wrapped.xz'
        (ROOT/'expected'/wrapped_oracle).write_bytes(lzma.compress(wrapped))
        files[item]={'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'oracle':oracle,'blocks':len(values),'kind':kind,'raw':raw,'codec':codec,'wrapped_name':wrapped_name,'wrapped_oracle':wrapped_oracle}
        lines.append(f'{item}\t{len(values)}\t{oracle}\n')
        wrapped_lines.append(f'{wrapped_name}\t{len(values)}\t{wrapped_oracle}\n')
    compressed=lzma.compress(encoded);(ROOT/(name+'.xz')).write_bytes(compressed);(ROOT/(name+'.items.tsv')).write_text(''.join(lines),encoding='utf-8');(ROOT/(name+'.wrapped.tsv')).write_text(''.join(wrapped_lines),encoding='utf-8')
    CASES[name+'.xz']={'format':'Flv','archive_sha256':hashlib.sha256(compressed).hexdigest(),'reference':reference,'real_media':real,'files':files}


def main():
    ROOT.mkdir(exist_ok=True);(ROOT/'expected').mkdir(exist_ok=True)
    sine=['-f','lavfi','-i','sine=frequency=440:sample_rate=44100']
    video=['-f','lavfi','-i','testsrc2=size=64x48:rate=10']
    av=media('av.flv',video+sine+['-t','0.4','-c:v','flv1','-c:a','libmp3lame','-b:a','64k'])
    save('av.flv',av,real=True)
    save('mp3.flv',media('mp3.flv',sine+['-t','0.3','-c:a','libmp3lame','-b:a','64k']),real=True)
    save('pcm.flv',media('pcm.flv',sine+['-t','0.2','-ar','22050','-ac','1','-c:a','pcm_s16le']),real=True)
    save('video.flv',media('video.flv',video+['-t','0.4','-c:v','flv1']),real=True)
    save('avc-aac.flv',media('avc-aac.flv',video+sine+['-t','0.6','-c:v','libx264','-preset','ultrafast','-bf','2','-g','5','-c:a','aac']),real=True)
    save('aac.flv',media('aac.flv',sine+['-t','0.3','-c:a','aac']),real=True)
    # Structural samples use independently known bytes; they are not claimed
    # to be playable elementary codecs.
    save('timestamps.flv',header()+tag(9,b'\x12video',0x10203040)+tag(18,b'opaque metadata')+tag(8,b'\x2faudio',0xf1234567)+tag(9,b'\x22more',0x20304050))
    save('extended.flv',header(extra=b'future header')+av[13:],False)
    save('switch.flv',header(4)+tag(8,b'\x2fmp3')+tag(8,b'\x3cpcm'),False)
    save('empty.flv',header(0),False)
    save('metadata.flv',header(0)+tag(18,b'opaque AMF body'),False)
    save('large-tag.flv',header(4)+tag(8,b'\x3c'+bytes(range(256))*1025))
    save('empty-payload.flv',header(4)+tag(8,b'\x3c'))
    save('video-first.flv',header()+tag(9,b'\x12known video')+tag(8,b'\x2fknown audio')+tag(9,b'\x22frame two'))
    (ROOT/'manifest.json').write_text(json.dumps({'cases':CASES},indent=2)+'\n',encoding='utf-8')
    (TOOLS/'generate-commands.txt').write_text('\n'.join(COMMANDS)+'\n',encoding='utf-8')
    print(f'{len(CASES)} fixtures built (6 real FFmpeg media)')


if __name__=='__main__':main()
