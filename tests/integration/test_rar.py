"""RAR4/RAR5 real content and corruption checks; read-only implementation."""
import hashlib
import json
import struct
import zlib
from pathlib import Path
import tempfile
import unittest
from _paths import SOURCE_DIR, require_cli, require_reference
from _functional import diagnostics, run, tree

NEW, REF = require_cli(), require_reference()
FIXTURES = SOURCE_DIR / "tests/fixtures/rar"


def records(data):
    version5=data[6]==1;position=8 if version5 else 7
    def integer(offset):
        value=0;shift=0
        while True:
            byte=data[offset];offset+=1;value|=(byte&127)<<shift
            if byte<128:return value,offset
            shift+=7
    while position<len(data):
        if version5:
            size,cursor=integer(position+4);end=cursor+size
            kind,cursor=integer(cursor);flags,cursor=integer(cursor)
            if flags&1:_,cursor=integer(cursor)
            packed=0
            if flags&2:packed,cursor=integer(cursor)
        else:
            kind=data[position+2];flags,size=struct.unpack_from("<HH",data,position+3);end=position+size;cursor=position+7
            packed=struct.unpack_from("<I",data,cursor)[0] if flags&0x8000 else 0
        yield {"start":position,"end":end,"packed":packed,"kind":kind,"fields":cursor,"flags":flags}
        position=end+packed


class RarArchives(unittest.TestCase):
    def test_independent_methods_and_solid(self):
        manifest = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        for name, entry in manifest["cases"].items():
            with self.subTest(fixture=name), tempfile.TemporaryDirectory() as temporary:
                archive = FIXTURES / name
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),entry["archive_sha256"])
                expected = {name: (file["bytes"],file["sha256"]) for name,file in entry["files"].items()}
                password = ["-p" + entry["password"]] if entry.get("password") else []
                for label,tool in (("reference", REF),("modern", NEW)):
                    destination = Path(temporary) / label
                    result = run(tool,"x","-y",*password,f"-o{destination}",archive,timeout=15)
                    self.assertEqual(result.returncode,0,diagnostics(result))
                    self.assertEqual(tree(destination),expected)
                    for directory in entry["directories"]: self.assertTrue((destination/directory).is_dir())
                    self.assertAlmostEqual((destination/"branch.bin").stat().st_mtime,1600000000,delta=2)
                result=run(NEW,"t",*password,archive,timeout=15)
                self.assertEqual(result.returncode,0,diagnostics(result))

    def test_truncation_and_header_crc(self):
        manifest=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        for archive in FIXTURES.glob("*.rar"):
            original=archive.read_bytes()
            password=["-p"+manifest[archive.name]["password"]] if manifest[archive.name].get("password") else []
            for kind in ("truncated","header"):
                with self.subTest(fixture=archive.name,kind=kind),tempfile.TemporaryDirectory() as temporary:
                    data=bytearray(original)
                    if kind=="truncated":data=data[:-20]
                    else:data[8 if data[6]==1 else 7]^=0x11
                    path=Path(temporary)/"bad.rar";path.write_bytes(data)
                    self.assertIn(run(NEW,"t",*password,path,timeout=10).returncode,(1,2))

    def test_wrong_and_missing_password(self):
        manifest=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        for name,entry in manifest.items():
            if not entry.get("password"):continue
            for password in ("wrong-password",None):
                with self.subTest(fixture=name,password=password):
                    switches=["-p"+password] if password else []
                    self.assertIn(run(NEW,"t",*switches,FIXTURES/name,timeout=10).returncode,(1,2))

    def test_payload_and_repaired_header_corruption(self):
        for version in (4,5):
            original=(FIXTURES/f"rar{version}-m0.rar").read_bytes()
            entry=next(record for record in records(original) if record["kind"]==(2 if version==5 else 0x74) and record["packed"])
            kinds=["payload","file-fields"]+(["split-size"] if version==4 else [])
            for kind in kinds:
                with self.subTest(version=version,kind=kind),tempfile.TemporaryDirectory() as temporary:
                    data=bytearray(original)
                    if kind=="payload":data[entry["end"]]^=0x44
                    elif kind=="split-size":
                        flags=struct.unpack_from("<H",data,entry["start"]+3)[0]
                        struct.pack_into("<H",data,entry["start"]+3,flags|2)
                        struct.pack_into("<I",data,entry["start"]+7,0x7FFFFFFF)
                        struct.pack_into("<H",data,entry["start"],zlib.crc32(data[entry["start"]+2:entry["end"]])&65535)
                    else:
                        if version==4:
                            struct.pack_into("<H",data,entry["start"]+26,0xFFFF)
                            struct.pack_into("<H",data,entry["start"],zlib.crc32(data[entry["start"]+2:entry["end"]])&65535)
                        else:
                            data[entry["fields"]:entry["fields"]+10]=b"\xff"*10
                            struct.pack_into("<I",data,entry["start"],zlib.crc32(data[entry["start"]+4:entry["end"]]))
                    path=Path(temporary)/"bad.rar";path.write_bytes(data)
                    self.assertIn(run(NEW,"t",path,timeout=10).returncode,(1,2))

    def test_forced_ppmd_and_reference_method(self):
        for name in ("rar4-ppm.rar","rar4-ppm-solid.rar"):
            encoded=(FIXTURES/name).read_bytes()
            streams=[record for record in records(encoded) if record["kind"]==0x74 and record["packed"]]
            self.assertTrue(any(encoded[entry["end"]]&0x80 for entry in streams),"forced PPMd must actually enter PPMd mode")
        for version in (4,5):
            result=run(REF,"l","-slt",FIXTURES/f"rar{version}-m5-solid.rar",timeout=10)
            self.assertEqual(result.returncode,0,diagnostics(result))
            self.assertIn("Solid = +",result.stdout)
            self.assertIn("m5",result.stdout)


if __name__=="__main__":unittest.main(verbosity=2)
