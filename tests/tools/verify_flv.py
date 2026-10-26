"""Whole-file FLV reference comparison and independent FFmpeg packet/decode QA."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]/'fixtures/flv';WORK=ROOT.parents[2]
TOOLS=WORK/'docs/archive/historical-backups/2026-10-25-f32/tools/ffmpeg-7.0.2-amd64-static'
parser=argparse.ArgumentParser();parser.add_argument('binary');parser.add_argument('--all',action='store_true');parser.add_argument('--media',action='store_true');parser.add_argument('--wrapped',type=Path);args=parser.parse_args()
CASES=json.loads((ROOT/'manifest.json').read_text())['cases'];failures=0


def linux(path):
    path=Path(path).resolve().as_posix();return '/mnt/'+path[0].lower()+path[2:]


def ffmpeg(arguments,probe=False):
    command=[linux(TOOLS/('ffprobe' if probe else 'ffmpeg')),*arguments]
    return subprocess.run(['wsl','--','bash','-lc',shlex.join(command)],capture_output=True,check=True).stdout


def packets(path,kind):
    value=json.loads(ffmpeg(['-v','error','-show_packets','-show_streams','-show_data_hash','sha256','-of','json',linux(path)],True))
    streams=[s for s in value['streams'] if s['codec_type']==kind];assert len(streams)==1
    stream=streams[0]
    fields=('codec_name','sample_rate','channels','width','height')
    return ({k:stream[k] for k in fields if k in stream},[(p.get('pts'),p.get('dts'),p['size'],p['data_hash']) for p in value['packets'] if p['stream_index']==stream['index']])


def frames(path,kind):
    result=ffmpeg(['-v','error','-i',linux(path),'-map','0:'+('a:0' if kind=='audio' else 'v:0'),'-f','framemd5','-'])
    return [line.rsplit(b',',2)[-2:] for line in result.splitlines() if line and not line.startswith(b'#')]


with tempfile.TemporaryDirectory() as temporary:
    temporary=Path(temporary)
    for name,case in CASES.items():
        source=temporary/name.removesuffix('.xz');source.write_bytes(lzma.decompress((ROOT/name).read_bytes()));out=temporary/('out-'+name)
        if args.wrapped:
            if not case['real_media']:continue
            for value in case['files'].values():
                kind='audio' if value['kind']==8 else 'video'
                target=args.wrapped/name.removesuffix('.xz')/value['wrapped_name']
                assert target.read_bytes()==lzma.decompress((ROOT/'expected'/value['wrapped_oracle']).read_bytes())
                p1,p2=packets(source,kind),packets(target,kind);f1,f2=frames(source,kind),frames(target,kind)
                assert p1==p2 and f1==f2
                print(f'raw=false {name} {kind}: full file / {len(p1[1])} packet bytes / PTS / DTS / {len(f1)} decoded frames equal')
            continue
        run=subprocess.run([args.binary,'x','-y','-tFLV','-o'+str(out),str(source)],capture_output=True)
        actual={p.relative_to(out).as_posix():(p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest()) for p in out.rglob('*') if p.is_file()}
        expected={key:(v['size'],v['sha256']) for key,v in case['files'].items()}
        passed=run.returncode==0 and actual==expected
        print(f'{name}: exit={run.returncode}, complete_content={passed}, reference={case["reference"]}; paths={list(actual)}')
        if (args.all or case['reference']) and not passed:failures+=1
        if args.media and case['real_media'] and passed:
            for item,value in case['files'].items():
                kind='audio' if value['kind']==8 else 'video';target=out/item
                if not value['raw']:
                    p1,p2=packets(source,kind),packets(target,kind);f1,f2=frames(source,kind),frames(target,kind)
                    assert p1==p2 and f1==f2
                    print(f'  FFprobe {kind}: {len(p1[1])} packet bytes / PTS / DTS equal; FFmpeg {len(f1)} decoded frames equal')
                elif value['codec']!=10:
                    result=ffmpeg(['-v','error','-i',linux(source),'-map','0:'+('a:0' if kind=='audio' else 'v:0'),'-c','copy','-f','data','-'])
                    assert result==target.read_bytes()
                    print(f'  FFmpeg {kind} stream-copy raw bytes equal: {len(result)}')
                else:
                    print('  Single AAC: legacy raw tag-body view includes AAC packet headers/config; not an ADTS file. Exact reference bytes only.')
print(f'Expected interoperability failures: {failures}')
raise SystemExit(bool(failures))
