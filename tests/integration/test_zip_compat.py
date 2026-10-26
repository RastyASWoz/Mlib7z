#!/usr/bin/env python3
"""ZIP metadata layouts and codecs from independent standard/reference writers."""
import io
import struct
import unittest
import zipfile
import test_comprehensive as base
from _functional import run, tree

NEW, REF = base.NEW, base.REF


class ZipCompatibility(unittest.TestCase):
    setUp = base.FunctionalTests.setUp
    successful = base.FunctionalTests.successful
    pack = base.FunctionalTests.pack
    unpack = base.FunctionalTests.unpack

    def test_compression_methods(self):
        (self.source / "payload.bin").write_bytes(b"compress-me-123\x00" * 20000)
        for method in ("Copy", "Deflate", "Deflate64", "BZip2", "LZMA"):
            with self.subTest(method=method):
                archive = self.pack(REF, "zip", f"-mm={method}", name=method)
                with zipfile.ZipFile(archive) as parsed:
                    self.assertEqual(parsed.getinfo("payload.bin").compress_type, {"Copy": 0, "Deflate": 8, "Deflate64": 9, "BZip2": 12, "LZMA": 14}[method])
                self.assertEqual(self.unpack(NEW, archive, self.root / method), tree(self.source))

    def test_empty_and_maximum_comment(self):
        for empty in (False, True):
            for comment in (b"", b"x" * 65535, b"x" * 100 + b"PK\x05\x06" + b"\x00" * 18):
                with self.subTest(empty=empty, comment_size=len(comment)):
                    archive = self.root / f"comment-{empty}-{len(comment)}.zip"
                    with zipfile.ZipFile(archive, "w") as output:
                        if not empty: output.writestr("payload.bin", self.payload)
                        output.comment = comment
                    self.successful(NEW, "t", archive)
                    out = self.root / f"comment-{empty}-{len(comment)}"
                    actual = self.unpack(NEW, archive, out)
                    self.assertEqual(actual, {} if empty else tree(self.source))

    def test_zip64_entry_count(self):
        archive = self.root / "zip64.zip"
        with zipfile.ZipFile(archive, "w", allowZip64=True) as output:
            for index in range(65536): output.writestr(f"item-{index:05d}", b"")
        listing = self.successful(NEW, "l", archive)
        self.assertIn("65536 files", listing.stdout[-120:])
        self.assertTrue("item-65535" in listing.stdout)
        self.successful(NEW, "t", archive)

    def test_data_descriptor_and_local_zip64(self):
        class NonSeekable(io.BytesIO):
            def seekable(self): return False
            def seek(self, *args): raise io.UnsupportedOperation("not seekable")
        for zip64 in (False, True):
            with self.subTest(zip64=zip64):
                buffer = NonSeekable()
                with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as output:
                    with output.open("payload.bin", "w", force_zip64=zip64) as destination:
                        destination.write(self.payload)
                archive = self.root / f"descriptor-{zip64}.zip"
                archive.write_bytes(buffer.getvalue())
                self.assertEqual(self.unpack(NEW, archive, self.root / f"descriptor-{zip64}"), tree(self.source))

    def test_cp437_name(self):
        archive = self.root / "cp437.zip"
        with zipfile.ZipFile(archive, "w") as output: output.writestr("cafe.txt", b"legacy")
        data = bytearray(archive.read_bytes())
        # Same byte length; both local and central names use legacy CP437 é.
        data = data.replace(b"cafe.txt", b"caf\x82.txt")
        archive.write_bytes(data)
        self.unpack(NEW, archive, self.root / "legacy")
        self.assertEqual((self.root / "legacy" / "café.txt").read_bytes(), b"legacy")

    def test_truncated_central_directory_rejected(self):
        archive = self.pack(REF, "zip")
        original = archive.read_bytes()
        central = original.index(b"PK\x01\x02")
        damaged = bytearray(original)
        struct.pack_into("<H", damaged, central + 28, 65000)
        archive.write_bytes(damaged)
        self.assertNotEqual(run(NEW, "t", archive).returncode, 0)


if __name__ == "__main__": unittest.main(verbosity=2)
