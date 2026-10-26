"""Reference-validated ar, CPIO dialects and RPM payload containers/writers."""
import bz2
import ctypes
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import struct
import tempfile
import unittest
from _paths import SOURCE_DIR,require_cli,require_reference
from _functional import diagnostics,run,tree

NEW,REF=require_cli(),require_reference();FIXTURES=SOURCE_DIR/"tests/fixtures/unix-packages"
CASES=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
def expected(entry,reference=False):
    return {(k.encode().decode("cp"+str(ctypes.windll.kernel32.GetOEMCP())) if reference and entry["format"]=="Ar" else k):(v["bytes"],v["sha256"]) for k,v in entry["files"].items()}
def header_end(data,start):
    count,size=struct.unpack_from(">II",data,start+8);return start+16+16*count+size
def payload_offset(data):return header_end(data,(header_end(data,96)+7)&~7)
def extract_rpm(tool,path,folder):
    outer=folder/"rpm";result=run(tool,"x","-tRpm","-y",f"-o{outer}",path,timeout=20)
    if result.returncode:raise AssertionError(diagnostics(result))
    payloads=[p for p in outer.rglob("*") if p.is_file()]
    if len(payloads)!=1:raise AssertionError(f"RPM must expose one standard payload, got {len(payloads)}")
    payload=payloads[0];middle=folder/"compressed";codec={".gz":"GZip",".bz2":"BZip2",".xz":"XZ",".zst":"Zstd"}[payload.suffix];result=run(tool,"x","-t"+codec,"-y",f"-o{middle}",payload,timeout=20)
    if result.returncode:raise AssertionError(diagnostics(result))
    cpios=[p for p in middle.rglob("*") if p.is_file()]
    if len(cpios)!=1:raise AssertionError("expected one CPIO stream")
    output=folder/"files";result=run(tool,"x","-y",f"-o{output}",cpios[0],timeout=20)
    if result.returncode:raise AssertionError(diagnostics(result))
    return payload,cpios[0],output

class UnixPackages(unittest.TestCase):
    def test_independent_ar_and_cpio(self):
        for name,entry in CASES.items():
            if entry["format"]=="Rpm":continue
            with self.subTest(archive=name),tempfile.TemporaryDirectory() as temporary:
                path=FIXTURES/name;self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),entry["archive_sha256"])
                for label,tool in (("reference",REF),("modern",NEW)):
                    destination=Path(temporary)/label;result=run(tool,"x","-y",f"-o{destination}",path,timeout=15)
                    self.assertEqual(result.returncode,0,label+": "+diagnostics(result));self.assertEqual(tree(destination),expected(entry,label=="reference"),label)
                    for directory in entry["directories"]:self.assertTrue((destination/directory).is_dir())
                self.assertEqual(run(NEW,"t",path,timeout=15).returncode,0)

    def test_rpm_payloads_and_inner_contents(self):
        for name,entry in CASES.items():
            if entry["format"]!="Rpm":continue
            with self.subTest(archive=name),tempfile.TemporaryDirectory() as temporary:
                for label,tool in (("reference",REF),("modern",NEW)):
                    payload,cpio,output=extract_rpm(tool,FIXTURES/name,Path(temporary)/label)
                    self.assertEqual(hashlib.sha256(payload.read_bytes()).hexdigest(),entry["payload_sha256"])
                    self.assertEqual(hashlib.sha256(cpio.read_bytes()).hexdigest(),entry["cpio_sha256"])
                    self.assertEqual(tree(output),expected(entry,label=="reference"))
                result=run(NEW,"t",FIXTURES/name,timeout=20);self.assertEqual(result.returncode,0,diagnostics(result))

    def test_ar_and_cpio_writers(self):
        for fmt in ("ar","cpio"):
            with self.subTest(format=fmt),tempfile.TemporaryDirectory() as temporary:
                folder=Path(temporary);source=folder/"input";source.mkdir();(source/"odd.txt").write_bytes(b"odd");(source/"empty.txt").write_bytes(b"");(source/"long-file-name-that-must-not-be-truncated.txt").write_bytes(b"long name\n")
                (source/"Unicode-文件.txt").write_bytes(b"UTF-8 name\n")
                if fmt=="cpio":(source/"nested/empty-dir").mkdir(parents=True);(source/"nested/readme.txt").write_bytes(b"Unix package payload\n")
                path=folder/("created."+fmt);result=run(NEW,"a","-t"+fmt,path,".",cwd=source,timeout=15);self.assertEqual(result.returncode,0,diagnostics(result))
                source_tree=tree(source)
                for label,tool in (("reference",REF),("modern",NEW)):
                    destination=folder/label;result=run(tool,"x","-y",f"-o{destination}",path,timeout=15);self.assertEqual(result.returncode,0,diagnostics(result))
                    comparison={k.encode().decode("cp"+str(ctypes.windll.kernel32.GetOEMCP())):v for k,v in source_tree.items()} if label=="reference" and fmt=="ar" else source_tree;self.assertEqual(tree(destination),comparison)

    def test_rpm_writer(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder=Path(temporary);source=folder/"input";(source/"nested/empty-dir").mkdir(parents=True);(source/"odd.txt").write_bytes(b"odd");(source/"empty.txt").write_bytes(b"");(source/"nested/readme.txt").write_bytes(b"Unix package payload\n")
            path=folder/"created.rpm";result=run(NEW,"a","-trpm",path,".",cwd=source,timeout=15);self.assertEqual(result.returncode,0,diagnostics(result))
            data=path.read_bytes();self.assertEqual(struct.unpack_from(">H",data,78)[0],5);self.assertEqual(data[payload_offset(data):payload_offset(data)+2],b"\x1f\x8b")
            for label,tool in (("reference",REF),("modern",NEW)):
                _,_,output=extract_rpm(tool,path,folder/label);self.assertEqual(tree(output),tree(source))
            before=hashlib.sha256(path.read_bytes()).hexdigest()
            for command,args in (("a",["odd.txt"]),("d",["odd.txt"]),("rn",["odd.txt","renamed.txt"])):
                result=run(NEW,command,path,*args,cwd=source,timeout=10);self.assertIn(result.returncode,(1,2));self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),before)

    def test_ar_bad_headers_and_ranges(self):
        original=(FIXTURES/"bsd.ar").read_bytes()
        for kind in ("truncated","magic","size","extended-name"):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temporary:
                data=bytearray(original)
                if kind=="truncated":data=data[:-17]
                elif kind=="magic":data[8+58]=0
                elif kind=="size":data[8+48:8+58]=b"9999999999"
                else:data[8:8+16]=b"#1/9999999999   "
                path=Path(temporary)/"bad.ar";path.write_bytes(data);self.assertIn(run(NEW,"t",path,timeout=10).returncode,(1,2))

    def test_cpio_crc_trailer_and_fields(self):
        for kind in ("truncated","hex","name-size","data-size","checksum","missing-trailer"):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temporary:
                data=bytearray((FIXTURES/"crc.cpio").read_bytes())
                if kind=="truncated":data=data[:len(data)//2]
                elif kind=="hex":data[54]=ord("Z")
                elif kind=="name-size":data[94:102]=b"ffffffff"
                elif kind=="data-size":data[54:62]=b"ffffffff"
                elif kind=="checksum":data[102:110]=b"00000001"
                else:data=data[:data.index(b"TRAILER!!!")-110]
                path=Path(temporary)/"bad.cpio";path.write_bytes(data);self.assertIn(run(NEW,"t",path,timeout=10).returncode,(1,2))

    def test_rpm_bad_headers_and_digests(self):
        original=(FIXTURES/"gzip.rpm").read_bytes()
        for kind in ("truncated","signature-type","header-size","payload","header-data","empty-digest","digest-type"):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temporary:
                data=bytearray(original)
                if kind=="truncated":data=data[:-20]
                elif kind=="signature-type":struct.pack_into(">H",data,78,99)
                elif kind=="header-size":struct.pack_into(">I",data,96+8,0xFFFFFFFF)
                elif kind=="payload":data[-15]^=128
                elif kind in ("empty-digest","digest-type"):
                    count=struct.unpack_from(">I",data,104)[0]
                    for i in range(count):
                        entry=112+i*16;tag,type,offset,n=struct.unpack_from(">IIII",data,entry)
                        if tag==273:
                            if kind=="empty-digest":data[112+count*16+offset]=0
                            else:struct.pack_into(">I",data,entry+4,7)
                            break
                else:
                    offset=(header_end(data,96)+7)&~7;count=struct.unpack_from(">I",data,offset+8)[0];data[offset+16+count*16+24]^=1
                path=Path(temporary)/"bad.rpm";path.write_bytes(data);self.assertIn(run(NEW,"t",path,timeout=10).returncode,(1,2))

    def test_signature_and_selected_binary_cpio(self):
        for name in ("bin.cpio","bin-be.cpio"):
            with self.subTest(archive=name),tempfile.TemporaryDirectory() as temporary:
                folder=Path(temporary);path=folder/"renamed.zip";path.write_bytes((FIXTURES/name).read_bytes());result=run(NEW,"x","-y",f"-o{folder/'out'}",path,"nested/readme.txt",timeout=10)
                self.assertEqual(result.returncode,0,diagnostics(result));self.assertEqual((folder/"out/nested/readme.txt").read_bytes(),b"Unix package payload\n")

if __name__=="__main__":unittest.main(verbosity=2)
