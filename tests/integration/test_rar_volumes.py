"""Independent RAR volumes / SFX, missing volumes and signature precedence."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from test_rar import records
from _paths import SOURCE_DIR,require_cli,require_reference
from _functional import diagnostics,run,tree

NEW,REF=require_cli(),require_reference()
FIXTURES=SOURCE_DIR/"tests/fixtures/rar-advanced"


class RarVolumes(unittest.TestCase):
    def test_reference_and_modern(self):
        manifest=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        for name,entry in manifest.items():
            with self.subTest(case=name),tempfile.TemporaryDirectory() as temporary:
                folder=FIXTURES/name
                for name,volume in entry["volumes"].items():self.assertEqual(hashlib.sha256((folder/name).read_bytes()).hexdigest(),volume["sha256"])
                expected={name:(file["bytes"],file["sha256"]) for name,file in entry["files"].items()}
                password=["-p"+entry["password"]] if entry.get("password") else []
                for label,tool in (("reference",REF),("modern",NEW)):
                    destination=Path(temporary)/label
                    result=run(tool,"x","-y",*password,f"-o{destination}",folder/entry["first"],timeout=15)
                    self.assertEqual(result.returncode,0,diagnostics(result));self.assertEqual(tree(destination),expected)
                    for directory in entry["directories"]:self.assertTrue((destination/directory).is_dir())
                self.assertEqual(run(NEW,"t",*password,folder/entry["first"],timeout=15).returncode,0)

    def test_missing_and_reordered_volumes(self):
        manifest=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        for name,entry in manifest.items():
            if entry["sfx"]:continue
            names=list(entry["volumes"])
            password=["-p"+entry["password"]] if entry.get("password") else []
            self.assertGreater(len(names),1)
            for kind in ("last","first-only","reordered"):
                with self.subTest(case=name,kind=kind),tempfile.TemporaryDirectory() as temporary:
                    folder=Path(temporary)
                    for volume in names:shutil.copyfile(FIXTURES/name/volume,folder/volume)
                    if kind=="last":(folder/names[-1]).unlink()
                    elif kind=="first-only":
                        for volume in names:
                            if volume!=entry["first"]:(folder/volume).unlink()
                    else:
                        a=(folder/names[0]).read_bytes();b=(folder/names[1]).read_bytes();(folder/names[0]).write_bytes(b);(folder/names[1]).write_bytes(a)
                    result=run(NEW,"t",*password,folder/entry["first"],timeout=10)
                    if kind=="reordered" and entry["version"]==5:
                        self.assertEqual(result.returncode,0,diagnostics(result))
                    else:
                        self.assertIn(result.returncode,(1,2),diagnostics(result))

    def test_zero_padded_names_and_sfx_alias(self):
        manifest=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        entry=manifest["rar5-stored"]
        with tempfile.TemporaryDirectory() as temporary:
            folder=Path(temporary)
            for number,name in enumerate(entry["volumes"],1):shutil.copyfile(FIXTURES/"rar5-stored"/name,folder/f"archive.part{number:02}.rar")
            result=run(NEW,"x","-y",f"-o{folder/'out'}",folder/"archive.part01.rar",timeout=15)
            self.assertEqual(result.returncode,0,diagnostics(result))
            self.assertEqual(tree(folder/"out"),{name:(file["bytes"],file["sha256"]) for name,file in entry["files"].items()})
        for name,entry in manifest.items():
            if not entry["sfx"]:continue
            password=["-p"+entry["password"]] if entry.get("password") else []
            with self.subTest(case=name),tempfile.TemporaryDirectory() as temporary:
                folder=Path(temporary);path=folder/"renamed.bin";original=(FIXTURES/name/entry["first"]).read_bytes();path.write_bytes(original)
                self.assertEqual(run(NEW,"t",*password,path,timeout=15).returncode,0)
                data=bytearray(original);start=data.index(b"Rar!\x1a\x07");data[start+(8 if entry["version"]==5 else 7)]^=1;path.write_bytes(data)
                self.assertIn(run(NEW,"t",*password,path,timeout=10).returncode,(1,2),"bad embedded RAR must not fall back to extracting PE sections")

    def test_corrupted_and_mismatched_part(self):
        manifest=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        for version in (4,5):
            entry=manifest[f"rar{version}-stored"]
            for kind in ("payload","family"):
                with self.subTest(version=version,kind=kind),tempfile.TemporaryDirectory() as temporary:
                    folder=Path(temporary)
                    for name in entry["volumes"]:shutil.copyfile(FIXTURES/f"rar{version}-stored"/name,folder/name)
                    target=folder/"archive.part2.rar"
                    if kind=="family":target.write_bytes((FIXTURES/f"rar{9-version}-stored"/"archive.part2.rar").read_bytes())
                    else:
                        data=bytearray(target.read_bytes())
                        file=next(record for record in records(data)
                                  if record["kind"]==(2 if version==5 else 0x74) and record["packed"]
                                  and (version==5 or record["flags"]&2))
                        data[file["end"]]^=0xA5;target.write_bytes(data)
                        if version==4:
                            result=run(NEW,"l",folder/entry["first"],timeout=10)
                            self.assertEqual(result.returncode,0,diagnostics(result))
                    self.assertIn(run(NEW,"t",folder/entry["first"],timeout=10).returncode,(1,2))


if __name__=="__main__":unittest.main(verbosity=2)
