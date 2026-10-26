#!/usr/bin/env python3
"""Zstandard decode-only parity with upstream; no fake writer fallback."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from _paths import SOURCE_DIR, require_cli, require_reference
from _functional import diagnostics, run

NEW, REF = require_cli(), require_reference()
FIXTURES = SOURCE_DIR / "tests" / "fixtures" / "zstd"


class Zstandard(unittest.TestCase):
    def test_reference_and_modern_decode(self):
        manifest = json.loads((FIXTURES / "manifest.json").read_text())
        for name, expected in manifest["cases"].items():
            with self.subTest(fixture=name), tempfile.TemporaryDirectory() as temporary:
                archive = FIXTURES / name
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), expected["archive_sha256"])
                for number, executable in enumerate((REF, NEW)):
                    out = Path(temporary) / str(number)
                    result = run(executable, "x", "-y", f"-o{out}", archive)
                    self.assertEqual(result.returncode, 0, diagnostics(result))
                    files = [p for p in out.rglob("*") if p.is_file()]
                    self.assertEqual(len(files), 1)
                    self.assertEqual(files[0].stat().st_size, expected["bytes"])
                    self.assertEqual(hashlib.sha256(files[0].read_bytes()).hexdigest(), expected["sha256"])
                result = run(NEW, "t", archive)
                self.assertEqual(result.returncode, 0, diagnostics(result))

    def test_checksum_and_truncation(self):
        original = (FIXTURES / "raw.zst").read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            for kind in ("checksum", "truncated"):
                with self.subTest(kind=kind):
                    data = bytearray(original)
                    if kind == "checksum": data[-1] ^= 1
                    else: data = data[:-10]
                    archive = Path(temporary) / f"{kind}.zst"; archive.write_bytes(data)
                    self.assertNotEqual(run(NEW, "t", archive).returncode, 0)

    def test_creation_refused_without_touching_existing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input"; source.write_bytes(b"source")
            archive = root / "existing.zst"; archive.write_bytes((FIXTURES / "empty.zst").read_bytes())
            original = archive.read_bytes()
            self.assertNotEqual(run(NEW, "a", "-tzst", archive, source).returncode, 0)
            self.assertEqual(archive.read_bytes(), original)
            fresh = root / "new.zst"
            self.assertNotEqual(run(NEW, "a", "-tzst", fresh, source).returncode, 0)
            self.assertFalse(fresh.exists())


if __name__ == "__main__": unittest.main(verbosity=2)
