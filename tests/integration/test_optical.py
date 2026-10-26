"""Independent optical images: real ISO/Joliet/Rock Ridge/UDF and ISO writer."""
import hashlib
import ctypes
import json
import lzma
from pathlib import Path
import struct
import tempfile
import unittest
from _paths import SOURCE_DIR,require_cli,require_reference
from _functional import diagnostics,run,tree
from _udf_layout import layout,allocation,directory,repair

NEW,REF=require_cli(),require_reference();FIXTURES=SOURCE_DIR/"tests/fixtures/optical"

class OpticalImages(unittest.TestCase):
    def test_reference_and_modern_contents(self):
        cases=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        for name,entry in cases.items():
            with self.subTest(image=name),tempfile.TemporaryDirectory() as temporary:
                encoded=(FIXTURES/name).read_bytes();self.assertEqual(hashlib.sha256(encoded).hexdigest(),entry["archive_sha256"]);image=lzma.decompress(encoded);self.assertEqual(hashlib.sha256(image).hexdigest(),entry["image_sha256"])
                folder=Path(temporary);path=folder/name[:-3];path.write_bytes(image);expected={k:(v["bytes"],v["sha256"]) for k,v in entry["files"].items()}
                for label,tool in (("reference",REF),("modern",NEW)):
                    destination=folder/label;result=run(tool,"x","-t"+entry["format"],"-y",f"-o{destination}",path,timeout=20)
                    comparison=expected
                    if label=="reference" and name=="iso-rockridge.iso.xz":
                        comparison={k.encode("utf-8").decode("cp"+str(ctypes.windll.kernel32.GetOEMCP())):v for k,v in expected.items()}
                        root=struct.unpack_from("<I",image,16*2048+158)[0]*2048;size=struct.unpack_from("<I",image,16*2048+166)[0];offset=root
                        while offset<root+size:
                            length=image[offset]
                            if not length:offset=(offset//2048+1)*2048;continue
                            count=image[offset+32];field=offset+33+count+(count%2==0)
                            while field+4<=offset+length:
                                extent=image[field+2]
                                if extent<4:break
                                if image[field:field+2]==b"NM" and image[field+4]&1:
                                    prefix=image[field+5:field+extent].decode("ascii");full=next(k for k in comparison if k.startswith(prefix));comparison[prefix]=comparison.pop(full)
                                field+=extent
                            offset+=length
                    self.assertEqual(result.returncode,0,label+": "+diagnostics(result));self.assertEqual(tree(destination),comparison,label)
                    for directory in entry["directories"]:self.assertTrue((destination/directory).is_dir())
                result=run(NEW,"t","-t"+entry["format"],path,timeout=15);self.assertEqual(result.returncode,0,diagnostics(result))
                if entry["files"]:
                    readme=next(k for k in entry["files"] if k.endswith("NESTED/README.TXT"))
                    self.assertAlmostEqual((folder/"modern"/readme).stat().st_mtime,(folder/"reference"/readme).stat().st_mtime,delta=1)

    def test_iso_writer_reference_compatibility(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder=Path(temporary);source=folder/"input";(source/"nested/empty-dir").mkdir(parents=True);(source/"empty.txt").write_bytes(b"")
            (source/"Unicode-文件.txt").write_bytes("Unicode content\n".encode());(source/"nested/readme.txt").write_bytes(b"Optical filesystem payload\n");(source/"large.bin").write_bytes(bytes((i*31+i//8192)%256 for i in range(1400123)))
            (source/"semi;colon.txt").write_bytes(b"semicolon in name\n")
            for i in range(110):(source/f"many-{i:03d}-long-file-name.txt").write_bytes(f"file {i}\n".encode())
            path=folder/"created.iso";result=run(NEW,"a","-tiso",path,".",cwd=source,timeout=20);self.assertEqual(result.returncode,0,diagnostics(result))
            for label,tool in (("reference",REF),("modern",NEW)):
                destination=folder/label;result=run(tool,"x","-y",f"-o{destination}",path,timeout=20);self.assertEqual(result.returncode,0,diagnostics(result));self.assertEqual(tree(destination),tree(source));self.assertTrue((destination/"nested/empty-dir").is_dir())

    def test_signature_and_truncation(self):
        for name,fmt in (("iso-joliet.iso.xz","Iso"),("udf-201.udf.xz","Udf")):
            with self.subTest(image=name),tempfile.TemporaryDirectory() as temporary:
                folder=Path(temporary);path=folder/"renamed.zip";data=lzma.decompress((FIXTURES/name).read_bytes());path.write_bytes(data)
                result=run(NEW,"t",path,timeout=15);self.assertEqual(result.returncode,0,diagnostics(result))
                path.write_bytes(data[:len(data)//2]);self.assertIn(run(NEW,"t","-t"+fmt,path,timeout=10).returncode,(1,2))

    def test_iso_malformed_records_and_multiextents(self):
        original=lzma.decompress((FIXTURES/"iso-multi.iso.xz").read_bytes());entry=json.loads((FIXTURES/"manifest.json").read_text())["cases"]["iso-multi.iso.xz"];offset=entry["multi_record_offset"];length=original[offset]
        for kind in ("record-length","extent-range","endian","missing-final","different-name","directory-cycle","volume-size"):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temporary:
                data=bytearray(original)
                if kind=="record-length":data[offset]=33
                elif kind=="extent-range":struct.pack_into("<I",data,offset+2,0xFFFFFFFE);struct.pack_into(">I",data,offset+6,0xFFFFFFFE)
                elif kind=="endian":data[offset+14]^=1
                elif kind=="missing-final":data[offset+length+25]|=128
                elif kind=="different-name":data[offset+length+33]=ord("X")
                elif kind=="volume-size":struct.pack_into("<I",data,16*2048+80,0x7FFFFFFF);struct.pack_into(">I",data,16*2048+84,0x7FFFFFFF)
                else:
                    root=struct.unpack_from("<I",data,16*2048+158)[0];size=struct.unpack_from("<I",data,16*2048+166)[0];position=root*2048
                    while data[position]:
                        if data[position+25]&2 and data[position+32]>1:
                            struct.pack_into("<I",data,position+2,root);struct.pack_into(">I",data,position+6,root);struct.pack_into("<I",data,position+10,size);struct.pack_into(">I",data,position+14,size);break
                        position+=data[position]
                path=Path(temporary)/"bad.iso";path.write_bytes(data);self.assertIn(run(NEW,"t","-tIso",path,timeout=10).returncode,(1,2))

    def test_udf_tag_checksum_and_crc(self):
        original=lzma.decompress((FIXTURES/"udf-201.udf.xz").read_bytes());info=layout(original)
        for target in (256*2048,info["lvd"],info["fsd"],info["root"]):
            for field in (4,8,"short-crc"):
                with self.subTest(target=target,field=field),tempfile.TemporaryDirectory() as temporary:
                    data=bytearray(original)
                    if field=="short-crc":struct.pack_into("<H",data,target+10,0);repair(data,target)
                    else:data[target+field]^=1
                    path=Path(temporary)/"bad.udf";path.write_bytes(data)
                    self.assertIn(run(NEW,"t","-tUdf",path,timeout=10).returncode,(1,2))
        original=lzma.decompress((FIXTURES/"udf-bridge.udf.xz").read_bytes());data=bytearray(original);data[256*2048+4]^=1
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/"bad.iso";path.write_bytes(data);self.assertIn(run(NEW,"t",path,timeout=10).returncode,(1,2),"bad UDF must not fall back to its ISO tree")

    def test_udf_repaired_structural_errors(self):
        original=lzma.decompress((FIXTURES/"udf-201.udf.xz").read_bytes());info=layout(original);fid,child=directory(original,info,info["root"])[0]
        for kind in ("map-type","tag-location","allocation-length","file-size","fid-partition","fid-name","cycle"):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temporary:
                data=bytearray(original)
                if kind=="map-type":target=info["lvd"];data[target+440]=2
                elif kind=="tag-location":target=child;struct.pack_into("<I",data,target+12,0xFFFFFFFF)
                elif kind=="allocation-length":
                    target=child;base=216 if struct.unpack_from("<H",data,target)[0]==266 else 176;struct.pack_into("<I",data,target+base-4,0xFFFFFFFF)
                elif kind=="file-size":target=child;struct.pack_into("<Q",data,target+56,0x7FFFFFFFFFFFFFFF)
                elif kind=="fid-partition":target=fid;struct.pack_into("<H",data,target+28,65535)
                elif kind=="fid-name":target=fid;data[target+19]=255
                else:target=fid;struct.pack_into("<I",data,target+24,info["root"]//2048-info["partition"]);data[target+18]|=2
                repair(data,target);path=Path(temporary)/"bad.udf";path.write_bytes(data);self.assertIn(run(NEW,"t","-tUdf",path,timeout=10).returncode,(1,2))

    def test_iso_recording_timezone(self):
        original=lzma.decompress((FIXTURES/"iso-multi.iso.xz").read_bytes());entry=json.loads((FIXTURES/"manifest.json").read_text())["cases"]["iso-multi.iso.xz"];offset=entry["multi_record_offset"]
        with tempfile.TemporaryDirectory() as temporary:
            folder=Path(temporary);path=folder/"timezone.iso";data=bytearray(original);zone=struct.unpack_from("<b",data,offset+24)[0];struct.pack_into("<b",data,offset+24,zone+4);path.write_bytes(data)
            for label,tool in (("reference",REF),("modern",NEW)):
                result=run(tool,"x","-y",f"-o{folder/label}",path,"LARGE.BIN",timeout=10);self.assertEqual(result.returncode,0,diagnostics(result));self.assertAlmostEqual((folder/label/"LARGE.BIN").stat().st_mtime,1600000000-3600,delta=1)

    def test_udf_allocation_forms(self):
        forms=set();tags=set()
        for name,block in (("udf-bridge.udf.xz",2048),("udf-102.udf.xz",2048),("udf-201.udf.xz",2048),("udf-512.udf.xz",512),("udf-empty.udf.xz",2048)):
            image=lzma.decompress((FIXTURES/name).read_bytes());info=layout(image,block);stack=[info["root"]];seen=set()
            while stack:
                entry=stack.pop()
                if entry in seen:continue
                seen.add(entry);tags.add(struct.unpack_from("<H",image,entry)[0]);forms.add(allocation(image,entry)[2])
                if image[entry+27]==4:stack.extend(child for _,child in directory(image,info,entry))
        self.assertTrue({0,1,3}<=forms,forms);self.assertTrue({261,266}<=tags,tags)

if __name__=="__main__":unittest.main(verbosity=2)
