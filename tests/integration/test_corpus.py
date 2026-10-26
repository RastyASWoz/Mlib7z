#!/usr/bin/env python3
"""Every corpus archive must match a fresh independent reference extraction."""
import tempfile
import json
import hashlib
import unittest
from _paths import SOURCE_DIR, require_cli, require_reference
from _functional import diagnostics, run, tree

NEW, REF = require_cli(), require_reference()
CORPUS = SOURCE_DIR / "tests" / "corpus"


class CorpusTests(unittest.TestCase):
    def test_manifest(self):
        manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(set(manifest["archives"]), {p.name for p in (CORPUS / "archives").iterdir() if p.is_file()})
        for name, item in manifest["archives"].items():
            with self.subTest(archive=name):
                self.assertEqual(hashlib.sha256((CORPUS / "archives" / name).read_bytes()).hexdigest(), item["sha256"])
                expected = {path: (value["bytes"], value["sha256"]) for path, value in item["files"].items()}
                self.assertEqual(tree(CORPUS / "expected" / name), expected)

    def test_archive_contents_and_paths(self):
        archives = sorted((CORPUS / "archives").iterdir())
        self.assertGreaterEqual(len(archives), 9, "Corpus archives unexpectedly disappeared")
        for archive in archives:
            if not archive.is_file():
                continue
            with self.subTest(archive=archive.name), tempfile.TemporaryDirectory() as temporary:
                from pathlib import Path
                root = Path(temporary)
                expected, actual = root / "reference", root / "modern"
                result = run(REF, "x", "-y", f"-o{expected}", archive)
                self.assertEqual(result.returncode, 0, "Invalid reference fixture: " + diagnostics(result))
                reference_tree = tree(expected)
                self.assertTrue(reference_tree, "No reference contents")
                # Existing expected files are checked as an independent fixture
                # audit; newly encountered cases need no guessed expected data.
                saved = CORPUS / "expected" / archive.name
                if saved.exists():
                    self.assertEqual(tree(saved), reference_tree, "Saved expected data differs from reference")
                listing = run(NEW, "l", archive)
                self.assertEqual(listing.returncode, 0, diagnostics(listing))
                extraction = run(NEW, "x", "-y", f"-o{actual}", archive)
                self.assertEqual(extraction.returncode, 0, diagnostics(extraction))
                self.assertEqual(tree(actual), reference_tree, "Paths, sizes or SHA-256 differ")

if __name__ == "__main__":
    print(f"CLI: {NEW}\nReference: {REF}", flush=True)
    unittest.main(verbosity=2)
