#!/usr/bin/env python3
"""Core CLI correctness: cross-tool contents, encryption, integrity and volumes."""
import bz2
import gzip
import lzma
import random
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from _paths import require_cli, require_reference
from _functional import diagnostics, run, tree

NEW, REF = require_cli(), require_reference()


class FunctionalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.payload = random.Random(173).randbytes(200_037)
        (self.source / "payload.bin").write_bytes(self.payload)

    def successful(self, binary, *args, **kwargs):
        result = run(binary, *args, **kwargs)
        self.assertEqual(result.returncode, 0, diagnostics(result))
        return result

    def pack(self, binary, fmt, *switches, name="archive", files=None):
        path = self.root / f"{name}.{fmt}"
        archive_type = {"gz": "gzip", "bz2": "bzip2"}.get(fmt, fmt)
        self.successful(binary, "a", f"-t{archive_type}", *switches, path,
                        *(files or ["payload.bin"]), cwd=self.source)
        self.assertTrue(path.is_file())
        return path

    def unpack(self, binary, archive, destination, *switches):
        self.successful(binary, "x", "-y", *switches, f"-o{destination}", archive)
        return tree(destination)

    def test_cross_tool_archives(self):
        for fmt in ("7z", "zip", "tar"):
            for creator, decoder in ((REF, NEW), (NEW, REF)):
                with self.subTest(format=fmt, creator=creator.name, direction=str(creator)):
                    (self.source / "empty.txt").write_bytes(b"")
                    arc = self.pack(creator, fmt, name=f"{fmt}-{creator.parent.name}", files=["payload.bin", "empty.txt"])
                    self.assertEqual(self.unpack(decoder, arc, self.root / f"out-{fmt}-{creator.parent.name}"), tree(self.source))

    def test_deflate_blocks_and_window_boundaries(self):
        data_sets = (b"", b"x", bytes(range(256)) * 128, self.payload,
                     random.Random(71).randbytes(2_100_001))
        for size_index, data in enumerate(data_sets):
            for level in (0, 1, 9):
                with self.subTest(size=len(data), level=level):
                    archive = self.root / f"deflate-{size_index}-{level}.gz"
                    with archive.open("wb") as output:
                        with gzip.GzipFile(filename="payload.bin", mode="wb", fileobj=output, compresslevel=level) as encoder:
                            encoder.write(data)
                    destination = self.root / f"gz-{size_index}-{level}"
                    self.unpack(NEW, archive, destination)
                    self.assertEqual((destination / "payload.bin").read_bytes(), data)

    def test_single_stream_cross_tool(self):
        for fmt, python_decode in (("gz", gzip.decompress), ("bz2", bz2.decompress), ("xz", lzma.decompress)):
            with self.subTest(format=fmt):
                reference = self.pack(REF, fmt, name="reference")
                actual = self.root / f"single-{fmt}"
                self.unpack(NEW, reference, actual)
                self.assertEqual(len(list(actual.iterdir())), 1)
                self.assertEqual(next(actual.iterdir()).read_bytes(), self.payload)
                written = self.pack(NEW, fmt, name="written")
                self.assertEqual(python_decode(written.read_bytes()), self.payload)

    def test_large_file(self):
        data = (self.payload * 53)[:10 * 1024 * 1024]
        self.assertEqual(len(data), 10 * 1024 * 1024)
        (self.source / "payload.bin").write_bytes(data)
        archive = self.pack(REF, "7z")
        self.assertEqual(self.unpack(NEW, archive, self.root / "large"), tree(self.source))

    def test_passwords(self):
        for fmt, method in (("7z", []), ("zip", ["-mem=ZipCrypto"]), ("zip", ["-mem=AES256"])):
            for password in (("pass123", "密钥😀") if fmt == "7z" else ("pass123",)):
                with self.subTest(format=fmt, method=method, password=password):
                    archive = self.pack(REF, fmt, *method, f"-p{password}", name=f"enc-{fmt}-{method}-{len(password)}".replace("[", "").replace("]", "").replace("'", ""))
                    self.assertEqual(self.unpack(NEW, archive, self.root / f"enc-out-{fmt}-{len(method)}-{len(password)}", f"-p{password}"), tree(self.source))
                    self.successful(NEW, "t", f"-p{password}", archive)
                    for wrong in ([], ["-pwrong"]):
                        result = run(NEW, "t", *wrong, archive)
                        self.assertNotEqual(result.returncode, 0, diagnostics(result))

    def test_7z_header_encryption(self):
        for password in ("pass123", "密钥😀"):
            with self.subTest(password=password):
                archive = self.pack(REF, "7z", "-mhe=on", f"-p{password}", name=f"mhe-{len(password)}")
                for switches in ([], ["-pwrong"]):
                    self.assertNotEqual(run(NEW, "l", *switches, archive).returncode, 0)
                listing = self.successful(NEW, "l", f"-p{password}", archive)
                self.assertIn("payload.bin", listing.stdout)
                self.assertEqual(self.unpack(NEW, archive, self.root / f"mhe-{len(password)}", f"-p{password}"), tree(self.source))

    def test_7z_encrypted_writer(self):
        for fmt, password in (("7z", "pass123"), ("7z", "密钥😀"), ("zip", "pass123")):
            with self.subTest(format=fmt, password=password):
                archive = self.pack(NEW, fmt, f"-p{password}", name=f"writer-encrypted-{fmt}-{len(password)}")
                self.assertEqual(self.unpack(REF, archive, self.root / f"writer-out-{fmt}-{len(password)}", f"-p{password}"), tree(self.source))
                self.assertEqual(self.unpack(NEW, archive, self.root / f"writer-self-{fmt}-{len(password)}", f"-p{password}"), tree(self.source))

    def test_encrypted_header_writer(self):
        for files in (["payload.bin"], ["empty.txt"]):
            with self.subTest(files=files):
                (self.source / "empty.txt").write_bytes(b"")
                archive = self.pack(NEW, "7z", "-ppass123", "-mhe=on", name=f"header-writer-{files[0]}", files=files)
                self.assertNotEqual(run(REF, "l", "-pwrong", archive).returncode, 0)
                self.assertNotEqual(run(NEW, "l", archive).returncode, 0)
                destination = self.root / f"header-writer-ref-{files[0]}"
                self.unpack(REF, archive, destination, "-ppass123")
                self.assertEqual({p.name: p.read_bytes() for p in destination.iterdir()},
                                 {name: (self.source / name).read_bytes() for name in files})
                self.unpack(NEW, archive, self.root / f"header-writer-new-{files[0]}", "-ppass123")

    def test_split_volume_archive(self):
        archive = self.root / "volume.7z"
        self.successful(REF, "a", "-mx=0", "-v64k", archive, "payload.bin", cwd=self.source)
        volumes = sorted(self.root.glob("volume.7z.*"))
        self.assertGreaterEqual(len(volumes), 3)
        listing = self.successful(NEW, "l", volumes[0])
        self.assertIn("payload.bin", listing.stdout)
        self.assertEqual(self.unpack(NEW, volumes[0], self.root / "volumes"), tree(self.source))
        volumes[-1].unlink()
        self.assertNotEqual(run(NEW, "t", volumes[0]).returncode, 0)

    def test_renamed_format_detection(self):
        for fmt in ("7z", "zip", "tar", "gz", "bz2", "xz"):
            with self.subTest(format=fmt):
                archive = self.pack(REF, fmt, name=f"renamed-{fmt}")
                renamed = archive.with_suffix(".unknown")
                shutil.copyfile(archive, renamed)
                self.successful(NEW, "l", renamed)
                out = self.root / f"renamed-{fmt}-out"
                self.unpack(NEW, renamed, out)
                self.assertEqual([p.read_bytes() for p in out.rglob("*") if p.is_file()], [self.payload])

    def test_nested_archive(self):
        archive = self.pack(REF, "tar", name="nested")
        for suffix, encode in (("gz", gzip.compress), ("xz", lzma.compress)):
            with self.subTest(format=suffix):
                wrapped = self.root / f"nested.tar.{suffix}"
                wrapped.write_bytes(encode(archive.read_bytes()))
                directory = self.root / f"nested-{suffix}"
                self.unpack(NEW, wrapped, directory)
                files = [p for p in directory.rglob("*") if p.is_file()]
                self.assertEqual(len(files), 1)
                self.assertEqual(self.unpack(NEW, files[0], self.root / f"nested-{suffix}-inner"), tree(self.source))

    def test_unicode_and_empty_paths(self):
        (self.source / "空目录").mkdir()
        (self.source / "目录😀").mkdir()
        (self.source / "目录😀" / "文件.txt").write_bytes(b"Unicode payload\x00")
        (self.source / "empty.txt").write_bytes(b"")
        for fmt in ("7z", "zip", "tar"):
            with self.subTest(format=fmt):
                archive = self.pack(REF, fmt, name=f"unicode-{fmt}", files=["."])
                destination = self.root / f"unicode-{fmt}"
                self.assertEqual(self.unpack(NEW, archive, destination), tree(self.source))
                self.assertTrue((destination / "空目录").is_dir())

    def test_writer_preserves_paths(self):
        (self.source / "空目录").mkdir()
        (self.source / "目录😀").mkdir()
        (self.source / "目录😀" / "文件.txt").write_bytes(b"nested\x00")
        (self.source / "empty.txt").write_bytes(b"")
        for fmt in ("7z", "zip", "tar"):
            with self.subTest(format=fmt):
                archive = self.pack(NEW, fmt, name=f"writer-paths-{fmt}", files=["."])
                destination = self.root / f"writer-paths-{fmt}"
                self.assertEqual(self.unpack(REF, archive, destination), tree(self.source))
                self.assertTrue((destination / "空目录").is_dir())

    def test_compressible_and_empty_writer_data(self):
        for kind, data in (("repeated", (b"abc123\x00" * 400_000)), ("empty", b"")):
            (self.source / "payload.bin").write_bytes(data)
            for fmt in ("7z", "zip", "gz", "bz2", "xz"):
                with self.subTest(kind=kind, format=fmt):
                    archive = self.pack(NEW, fmt, name=f"writer-{kind}-{fmt}")
                    destination = self.root / f"writer-{kind}-{fmt}"
                    self.unpack(REF, archive, destination)
                    self.assertEqual([p.read_bytes() for p in destination.rglob("*") if p.is_file()], [data])
                    modern = self.root / f"self-{kind}-{fmt}"
                    self.unpack(NEW, archive, modern)
                    self.assertEqual([p.read_bytes() for p in modern.rglob("*") if p.is_file()], [data])

    def test_7z_methods(self):
        for method in ("Copy", "LZMA", "LZMA2", "PPMd", "BZip2", "Deflate"):
            with self.subTest(method=method):
                archive = self.pack(REF, "7z", f"-m0={method}", name=f"method-{method}")
                self.assertEqual(self.unpack(NEW, archive, self.root / f"method-{method}"), tree(self.source))

    def test_integrity_rejects_corrupt_and_truncated(self):
        for fmt in ("7z", "zip", "gz", "bz2", "xz"):
            archive = self.pack(REF, fmt, name=f"integrity-{fmt}")
            self.successful(NEW, "t", archive)
            original = archive.read_bytes()
            for kind in ("truncated", "corrupt"):
                with self.subTest(format=fmt, kind=kind):
                    bad = self.root / f"{kind}.{fmt}"
                    data = bytearray(original)
                    if kind == "truncated":
                        data = data[:len(data) // 2]
                    else:
                        data[len(data) // 2] ^= 0x55
                    bad.write_bytes(data)
                    result = run(NEW, "t", bad)
                    self.assertNotEqual(result.returncode, 0, diagnostics(result))


if __name__ == "__main__":
    print(f"CLI: {NEW}\nReference: {REF}", flush=True)
    unittest.main(verbosity=2)
