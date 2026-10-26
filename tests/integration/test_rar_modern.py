"""Latest encoder compatibility: verify actual v6 method declarations."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from _paths import SOURCE_DIR,require_cli,require_reference
from _functional import diagnostics,run,tree

NEW,REF=require_cli(),require_reference()
FIXTURES=SOURCE_DIR/"tests/fixtures/rar-modern"


class ModernRar(unittest.TestCase):
    def test_reference_and_modern(self):
        manifest=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        for name,entry in manifest.items():
            with self.subTest(case=name),tempfile.TemporaryDirectory() as temporary:
                archive=FIXTURES/name;self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),entry["archive_sha256"])
                password=["-p"+entry["password"]] if entry.get("password") else []
                expected={name:(file["bytes"],file["sha256"]) for name,file in entry["files"].items()}
                if name!="stored.rar":
                    listing=run(REF,"l","-slt",*password,archive,timeout=15);self.assertEqual(listing.returncode,0,diagnostics(listing));self.assertIn("v6",listing.stdout)
                for label,tool in (("reference",REF),("modern",NEW)):
                    destination=Path(temporary)/label;result=run(tool,"x","-y",*password,f"-o{destination}",archive,timeout=20)
                    self.assertEqual(result.returncode,0,diagnostics(result));self.assertEqual(tree(destination),expected)
                    for directory in entry["directories"]:self.assertTrue((destination/directory).is_dir())
                self.assertEqual(run(NEW,"t",*password,archive,timeout=20).returncode,0)

    def test_damaged_and_wrong_password(self):
        manifest=json.loads((FIXTURES/"manifest.json").read_text(encoding="utf-8"))["cases"]
        for name,entry in manifest.items():
            password=["-p"+entry["password"]] if entry.get("password") else []
            with self.subTest(case=name),tempfile.TemporaryDirectory() as temporary:
                path=Path(temporary)/"bad.rar";data=bytearray((FIXTURES/name).read_bytes());data=data[:-24];path.write_bytes(data)
                self.assertIn(run(NEW,"t",*password,path,timeout=15).returncode,(1,2))
            if entry.get("password"):self.assertIn(run(NEW,"t","-pwrong",FIXTURES/name,timeout=15).returncode,(1,2))


if __name__=="__main__":unittest.main(verbosity=2)
