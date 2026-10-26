"""Pinned AOSP avbtool images, exact original payloads and descriptor blobs."""
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import random
import shlex
import struct
import subprocess

ROOT=Path(__file__).resolve().parent;WORK=ROOT.parents[2]
TOOLS=WORK/'docs/archive/historical-backups/2026-10-25-f33/tools';SOURCE=TOOLS/'source'
CASES={};COMMANDS=[];LOG=[]
spec=importlib.util.spec_from_file_location('avb_oracle',SOURCE/'avbtool.py');avb=importlib.util.module_from_spec(spec);spec.loader.exec_module(avb)


def linux(path):
    path=Path(path).resolve().as_posix();return '/mnt/'+path[0].lower()+path[2:]


def tool(args):
    command=['python3','-B',linux(SOURCE/'avbtool.py'),*args];COMMANDS.append(shlex.join(command))
    result=subprocess.run(['wsl','--','bash','-lc',shlex.join(command)],capture_output=True,check=True)
    LOG.append(result.stdout.decode(errors='replace')+result.stderr.decode(errors='replace'));return result.stdout


def vbmeta(data):
    if data[-64:-60]==b'AVBf':
        footer=avb.AvbFooter(data[-64:]);return footer,data[footer.vbmeta_offset:footer.vbmeta_offset+footer.vbmeta_size]
    return None,data


def save(name,data,original=None):
    footer,meta=vbmeta(data);head=avb.AvbVBMetaHeader(meta[:256]);aux=256+head.authentication_data_block_size
    start=aux+head.descriptors_offset;end=start+head.descriptors_size
    descriptors=avb.parse_descriptors(meta[start:end]);files={};lines=[]
    if footer:
        assert original is not None and data[:footer.original_image_size]==original
        tree=next((d for d in descriptors if isinstance(d,avb.AvbHashtreeDescriptor)),None)
        extension='ext' if len(original)>=2048 and original[1080:1082]==b'\x53\xef' else 'img'
        item=(tree.partition_name if tree and tree.partition_name else Path(name).stem)+'.'+extension
        values=[(item,original)]
    else:
        values=[];at=start
        kinds=['property','hashtree','hash','cmdline','chain']
        for i,descriptor in enumerate(descriptors):
            tag,following=struct.unpack_from('>QQ',meta,at);size=16+following
            values.append((f'{i:04d}.{kinds[tag] if tag<5 else "unknown"}.bin',meta[at:at+size]));at+=size
        assert at==end
    for i,(item,payload) in enumerate(values):
        oracle=f'{name}.{i}.raw.xz';(ROOT/'expected'/oracle).write_bytes(lzma.compress(payload))
        files[item]={'size':len(payload),'sha256':hashlib.sha256(payload).hexdigest(),'oracle':oracle};lines.append(f'{item}\t{oracle}\n')
    packed=lzma.compress(data);(ROOT/(name+'.xz')).write_bytes(packed);(ROOT/(name+'.items.tsv')).write_text(''.join(lines),encoding='utf-8')
    CASES[name+'.xz']={'format':'AVB','archive_sha256':hashlib.sha256(packed).hexdigest(),'reference':False,'footer':bool(footer),'descriptor_tags':[getattr(d,'TAG',d.tag) for d in descriptors],'files':files}


def image(name,payload,tree=False,hash_algorithm='sha256',signed=False,block=4096,partition=None):
    folder=TOOLS/'generated'/Path(name).stem;folder.mkdir(parents=True,exist_ok=True)
    partition=partition or Path(name).stem;path=folder/(partition+'.avb');path.write_bytes(payload)
    args=['add_hashtree_footer' if tree else 'add_hash_footer','--image',linux(path),'--partition_name',partition,'--partition_size',str((len(payload)+(2<<20)+4095)//4096*4096),'--hash_algorithm',hash_algorithm,'--salt','00112233445566778899aabbccddeeff','--prop','mlib7z:fixture']
    if tree:args+=['--do_not_generate_fec','--block_size',str(block)]
    if signed:args+=['--algorithm','SHA512_RSA2048' if hash_algorithm=='sha512' else 'SHA256_RSA2048','--key',linux(SOURCE/'testkey_rsa2048.pem')]
    tool(args);tool(['verify_image','--image',linux(path)])
    encoded=path.read_bytes();save(name,encoded,payload)
    # The official erase_footer operation independently reproduces the whole
    # original, including unaligned and empty images.
    erased=folder/'erased.avb';erased.write_bytes(encoded);tool(['erase_footer','--image',linux(erased)]);assert erased.read_bytes()==payload
    return path


def main():
    ROOT.mkdir(exist_ok=True);(ROOT/'expected').mkdir(exist_ok=True)
    image('hash256.avb',random.Random(3301).randbytes(200037))
    image('hash512.avb',bytes(range(256))*19,hash_algorithm='sha512')
    image('signed256.avb',b'Mlib7z signed test payload\n'*3021,signed=True)
    image('signed512.avb',b'Independent sha512 payload\n'*100,hash_algorithm='sha512',signed=True)
    image('tree256.avb',bytes(range(256))*4160,tree=True)
    image('tree1.avb',bytes(range(256))*400,tree=True,hash_algorithm='sha1')
    image('tree512.avb',bytes(range(256))*256,tree=True,hash_algorithm='sha512',block=1024)
    image('tree-one.avb',bytes(range(256))*16,tree=True)
    image('tree-unaligned.avb',random.Random(3302).randbytes(12345),tree=True)
    # avbtool ImageHandler cannot start with a zero-byte input. Independently
    # construct its documented empty hash container with the official structs.
    desc=avb.AvbHashDescriptor();desc.partition_name='empty';desc.hash_algorithm='sha256';desc.salt=b'empty salt';desc.digest=hashlib.sha256(desc.salt).digest()
    body=desc.encode();head=avb.AvbVBMetaHeader();head.descriptors_size=len(body);head.auxiliary_data_block_size=(len(body)+63)//64*64
    meta=head.encode()+body+bytes(head.auxiliary_data_block_size-len(body));footer=avb.AvbFooter();footer.original_image_size=0;footer.vbmeta_offset=0;footer.vbmeta_size=len(meta)
    save('empty.avb',meta+bytes(4096-64-len(meta))+footer.encode(),b'')
    fat=lzma.decompress((ROOT.parent/'fat/fat12.img.xz').read_bytes());image('nested-fat.avb',fat)
    ext=lzma.decompress((ROOT.parent/'ext/ext2-1k.img.xz').read_bytes());image('nested-ext.avb',ext,tree=True,partition='system')
    public=SOURCE/'testkey.avbpubkey';tool(['extract_public_key','--key',linux(SOURCE/'testkey_rsa2048.pem'),'--output',linux(public)])
    folder=TOOLS/'generated';base=['--prop','mlib7z:modern C++','--prop','unicode:中文值','--kernel_cmdline','console=ttyS0 test=1','--chain_partition_do_not_use_ab','vendor:1:'+linux(public),'--include_descriptors_from_image',linux(folder/'hash256/hash256.avb'),'--include_descriptors_from_image',linux(folder/'tree256/tree256.avb')]
    for name,signed in (('standalone.vbmeta',False),('standalone-signed.vbmeta',True),('standalone-empty.vbmeta',False)):
        output=folder/name;args=['make_vbmeta_image','--output',linux(output)]
        if 'empty' not in name:args+=base
        if signed:args+=['--algorithm','SHA512_RSA2048','--key',linux(SOURCE/'testkey_rsa2048.pem')]
        tool(args);tool(['info_image','--image',linux(output)]);save(name,output.read_bytes())
    (ROOT/'manifest.json').write_text(json.dumps({'cases':CASES},indent=2)+'\n',encoding='utf-8')
    (TOOLS/'generate-commands.txt').write_text('\n'.join(COMMANDS)+'\n',encoding='utf-8');(TOOLS/'avbtool-validation.log').write_text('\n'.join(LOG),encoding='utf-8')
    print(f'{len(CASES)} fixtures generated; footer originals independently restored with avbtool')


if __name__=='__main__':main()
