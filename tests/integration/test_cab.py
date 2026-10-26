#!/usr/bin/env python3
"""Independent Windows Cabinet fixtures: stored, MSZIP, LZX and folders."""
import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path
import test_comprehensive as base
from _paths import SOURCE_DIR
from _functional import diagnostics, run, tree

NEW, REF = base.NEW, base.REF
FIXTURES = SOURCE_DIR / "tests" / "fixtures" / "cab"


class Cabinets(unittest.TestCase):
    setUp = base.FunctionalTests.setUp
    pack = base.FunctionalTests.pack
    unpack = base.FunctionalTests.unpack

    def successful(self, binary, *args, **kwargs):
        kwargs.setdefault("timeout", 10)
        return base.FunctionalTests.successful(self, binary, *args, **kwargs)

    def test_independent_folders_and_blocks(self):
        manifest = json.loads((FIXTURES / "manifest.json").read_text())
        for name, entry in manifest["cases"].items():
            with self.subTest(fixture=name):
                archive = FIXTURES / name
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), entry["sha256"])
                expected = {name: (item["bytes"], item["sha256"]) for name, item in entry["files"].items()}
                for label, executable in (("reference", REF), ("modern", NEW)):
                    directory = self.root / f"{label}-{name}"
                    self.assertEqual(self.unpack(executable, archive, directory), expected)
                self.successful(NEW, "t", archive)

    def test_checksum_truncation_and_unknown_method(self):
        for name in ("stored", "mszip", "lzx"):
            original = (FIXTURES / f"{name}.cab").read_bytes()
            for kind in ("checksum", "truncated", "unsupported"):
                with self.subTest(method=name, kind=kind):
                    data = bytearray(original)
                    if kind == "truncated": data = data[:-15]
                    elif kind == "unsupported": struct.pack_into("<H", data, 42, 0x7F)
                    else:
                        block = struct.unpack_from("<I", data, 36)[0]
                        self.assertNotEqual(struct.unpack_from("<I", data, block)[0], 0)
                        data[block + 8] ^= 1
                    path = self.root / f"{name}-{kind}.cab"; path.write_bytes(data)
                    self.assertNotEqual(run(NEW, "t", path).returncode, 0)

    def test_stored_writer_reference(self):
        (self.source / "目录😀").mkdir()
        (self.source / "目录😀" / "文件.bin").write_bytes(self.payload[::-1])
        (self.source / "empty.txt").write_bytes(b"")
        (self.source / "empty-dir").mkdir()
        archive = self.pack(NEW, "cab", files=["."])
        self.assertEqual(self.unpack(REF, archive, self.root / "written"), tree(self.source))
        self.assertEqual(self.unpack(NEW, archive, self.root / "self"), tree(self.source))
        self.assertTrue((self.root / "written" / "empty-dir").is_dir())

    def test_stored_writer_empty_items(self):
        (self.source / "payload.bin").write_bytes(b"")
        (self.source / "empty-dir").mkdir()
        archive = self.pack(NEW, "cab", files=["."])
        self.assertEqual(self.unpack(REF, archive, self.root / "empty-ref"), tree(self.source))
        self.assertEqual(self.unpack(NEW, archive, self.root / "empty-modern"), tree(self.source))


if __name__ == "__main__": unittest.main(verbosity=2)
