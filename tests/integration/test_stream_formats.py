#!/usr/bin/env python3
"""Single-stream containers: concatenation, optional headers and integrity."""
import bz2
import gzip
import lzma
import random
import struct
import unittest
import zlib
import test_comprehensive as base
from _functional import run

NEW = base.NEW


class StreamFormats(unittest.TestCase):
    setUp = base.FunctionalTests.setUp
    successful = base.FunctionalTests.successful
    unpack = base.FunctionalTests.unpack

    def decoded(self, archive, out):
        self.unpack(NEW, archive, out)
        return [p.read_bytes() for p in out.rglob("*") if p.is_file()]

    def test_concatenated_members(self):
        payloads = (b"", b"first" * 20000, random.Random(0).randbytes(300000), self.payload, b"last\x00")
        for suffix, encode in (("gz", gzip.compress), ("bz2", bz2.compress), ("xz", lzma.compress)):
            with self.subTest(format=suffix):
                archive = self.root / f"members.{suffix}"
                members = [encode(data) for data in payloads]
                if suffix == "xz":
                    members[0] += b"\x00" * 4
                if suffix in ("gz", "xz"):
                    members[-1] += b"\x00" * 4
                archive.write_bytes(b"".join(members))
                self.assertEqual(self.decoded(archive, self.root / suffix), [b"".join(payloads)])
                self.successful(NEW, "t", archive)
                data = bytearray(archive.read_bytes())
                data[-5] ^= 0x40
                archive.write_bytes(data)
                self.assertNotEqual(run(NEW, "t", archive).returncode, 0)

    def test_gzip_optional_fields_and_header_crc(self):
        compressor = zlib.compressobj(wbits=-15)
        compressed = compressor.compress(self.payload) + compressor.flush()
        header = b"\x1f\x8b\x08\x1e" + b"\x00" * 6
        header += struct.pack("<H", 5000) + b"e" * 5000 + b"payload.bin\x00" + b"c" * 70000 + b"\x00"
        header += struct.pack("<H", zlib.crc32(header) & 65535)
        archive = self.root / "optional.gz"
        archive.write_bytes(header + compressed + struct.pack("<II", zlib.crc32(self.payload), len(self.payload)))
        self.assertEqual(self.decoded(archive, self.root / "optional"), [self.payload])
        damaged = bytearray(archive.read_bytes()); damaged[20] ^= 1; archive.write_bytes(damaged)
        self.assertNotEqual(run(NEW, "t", archive).returncode, 0)

    def test_xz_checks_and_filters(self):
        for check in (lzma.CHECK_NONE, lzma.CHECK_CRC32, lzma.CHECK_CRC64, lzma.CHECK_SHA256):
            for filters in ([{"id": lzma.FILTER_LZMA2}], [{"id": lzma.FILTER_DELTA, "dist": 4}, {"id": lzma.FILTER_LZMA2}]):
                with self.subTest(check=check, filters=filters):
                    key = f"xz-{check}-{len(filters)}"
                    archive = self.root / f"{key}.xz"
                    archive.write_bytes(lzma.compress(self.payload, check=check, filters=filters))
                    self.assertEqual(self.decoded(archive, self.root / key), [self.payload])

    def test_reject_multiple_input_files(self):
        second = self.source / "second.bin"; second.write_bytes(b"second")
        for fmt in ("gzip", "bzip2", "xz"):
            with self.subTest(format=fmt):
                result = run(NEW, "a", f"-t{fmt}", self.root / f"invalid.{fmt}", "payload.bin", "second.bin", cwd=self.source)
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__": unittest.main(verbosity=2)
