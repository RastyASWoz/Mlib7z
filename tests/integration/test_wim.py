"""Real WIM metadata, independent compressed resources and integrity failures."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from _paths import SOURCE_DIR, require_cli, require_reference
from _functional import diagnostics, run, tree

NEW, REF = require_cli(), require_reference()
FIXTURES = SOURCE_DIR / "tests/fixtures/wim"


def resource(data, offset):
    packed = int.from_bytes(data[offset:offset + 7], "little")
    return packed, data[offset + 7], *struct.unpack_from("<QQ", data, offset + 8)


class WindowsImages(unittest.TestCase):
    def test_independent_metadata_and_resources(self):
        manifest = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        for name, entry in manifest["cases"].items():
            with self.subTest(fixture=name), tempfile.TemporaryDirectory() as temporary:
                archive = FIXTURES / name
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), entry["archive_sha256"])
                encoded = archive.read_bytes()
                method = struct.unpack_from("<I", encoded, 16)[0] & 0xFFFE0000
                self.assertEqual(method, {"none": 0, "XPRESS": 0x20000, "LZX": 0x40000,
                                         "LZMS": 0x80000, "solid LZMS": 0x80000,
                                         "multi XPRESS": 0x20000}[entry["method"]])
                expected = {path: (item["bytes"], item["sha256"]) for path, item in entry["files"].items()}
                for label, executable in (("reference", REF), ("modern", NEW)):
                    destination = Path(temporary) / label
                    result = run(executable, "x", "-y", f"-o{destination}", archive, timeout=10)
                    self.assertEqual(result.returncode, 0, diagnostics(result))
                    self.assertEqual(tree(destination), expected)
                    for directory in entry["directories"]:
                        self.assertTrue((destination / directory).is_dir())
                    if name != "multi.wim":
                        self.assertAlmostEqual((destination / "branch.bin").stat().st_mtime, 1600000000, delta=2)
                result = run(NEW, "t", archive, timeout=10)
                self.assertEqual(result.returncode, 0, diagnostics(result))

    def test_reference_creation_and_empty_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root / "source"; source.mkdir()
            (source / "empty.txt").write_bytes(b"")
            (source / "空目录😀").mkdir()
            for populated in (False, True):
                if populated: (source / "data.bin").write_bytes(b"reference-created WIM\n" * 5000)
                for level in (0, 1):
                    archive = root / f"reference-{populated}-{level}.wim"
                    result = run(REF, "a", "-twim", f"-mx={level}", archive, "*", cwd=source, timeout=10)
                    self.assertEqual(result.returncode, 0, diagnostics(result))
                    destination = root / archive.stem
                    result = run(NEW, "x", "-y", f"-o{destination}", archive, timeout=10)
                    self.assertEqual(result.returncode, 0, diagnostics(result))
                    self.assertEqual(tree(destination), tree(source))
                    self.assertTrue((destination / "空目录😀").is_dir())
                    self.assertEqual(run(NEW, "t", archive, timeout=10).returncode, 0)

    def test_corrupt_resource_and_invalid_headers(self):
        original = (FIXTURES / "none.wim").read_bytes()
        table_size, _, table_offset, _ = resource(original, 48)
        entries = [offset for offset in range(table_offset, table_offset + table_size, 50)
                   if not (original[offset + 7] & 2)]
        self.assertTrue(entries)
        _, _, data_offset, _ = resource(original, entries[0])
        for kind in ("payload", "truncated", "offset", "chunk-size", "metadata-hash", "missing-resource"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                data = bytearray(original)
                if kind == "payload": data[data_offset] ^= 0x31
                elif kind == "truncated": data = data[:-20]
                elif kind == "offset": struct.pack_into("<Q", data, 56, len(data) + 100)
                elif kind == "chunk-size": struct.pack_into("<I", data, 20, 12345)
                elif kind == "metadata-hash":
                    index = next(i for i in range(table_offset, table_offset + table_size, 50) if data[i + 7] & 2)
                    data[index + 30] ^= 1
                else: data[entries[0] + 30] ^= 1
                path = Path(temporary) / "bad.wim"; path.write_bytes(data)
                self.assertIn(run(NEW, "t", path, timeout=10).returncode, (1, 2))

    def test_compressed_damage_reports_error_without_crash(self):
        for name in ("xpress.wim", "lzx.wim", "lzms.wim", "solid.esd"):
            original = (FIXTURES / name).read_bytes()
            table_size, _, table_offset, _ = resource(original, 48)
            for index in range(table_offset, table_offset + table_size, 50):
                packed, flags, offset, size = resource(original, index)
                if not (flags & (4 | 16)) or size == 0:
                    continue
                self.assertLess(packed, size)
                for kind in ("header", "tail", "missing"):
                    with self.subTest(fixture=name, resource=index, kind=kind), tempfile.TemporaryDirectory() as temporary:
                        data = bytearray(original)
                        # Exercise the decoder and per-resource SHA-1, independently
                        # of the optional container-wide integrity table.
                        data[124:148] = bytes(24)
                        if kind == "header": data[offset:offset + min(16, packed)] = b"\xff" * min(16, packed)
                        elif kind == "tail": data[offset + packed - 1] ^= 0xF3
                        else: data = data[:offset + packed - 2]
                        path = Path(temporary) / "bad.wim"; path.write_bytes(data)
                        self.assertIn(run(NEW, "t", path, timeout=10).returncode, (1, 2))

    def test_chunk_offsets_and_metadata_cycle(self):
        original = (FIXTURES / "none.wim").read_bytes()
        table_size, _, table_offset, _ = resource(original, 48)
        meta = next(i for i in range(table_offset, table_offset + table_size, 50) if original[i + 7] & 2)
        size, _, offset, _ = resource(original, meta)
        for kind in ("cycle", "record-length", "bad-name", "security-count"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                data = bytearray(original); data[124:148] = bytes(24)
                security = struct.unpack_from("<I", data, offset)[0]
                root = offset + ((max(security, 8) + 7) & ~7)
                if kind == "cycle": struct.pack_into("<Q", data, root + 16, root - offset)
                elif kind == "record-length": struct.pack_into("<Q", data, root, 0xFFFFFFFFFFFFFFF8)
                elif kind == "bad-name": struct.pack_into("<H", data, root + 100, 0xFFFE)
                else: struct.pack_into("<II", data, offset, 0, 0xFFFFFFFF)
                data[meta + 30:meta + 50] = hashlib.sha1(data[offset:offset + size]).digest()
                path = Path(temporary) / "bad.wim"; path.write_bytes(data)
                self.assertIn(run(NEW, "t", path, timeout=10).returncode, (1, 2))
        original = (FIXTURES / "lzx.wim").read_bytes()
        table_size, _, table_offset, _ = resource(original, 48)
        index = next(i for i in range(table_offset, table_offset + table_size, 50)
                     if original[i + 7] == 4 and resource(original, i)[3] > 32768)
        _, _, offset, _ = resource(original, index)
        with tempfile.TemporaryDirectory() as temporary:
            data = bytearray(original); data[124:148] = bytes(24)
            struct.pack_into("<I", data, offset, 0xFFFFFFFF)
            path = Path(temporary) / "bad.wim"; path.write_bytes(data)
            self.assertIn(run(NEW, "t", path, timeout=10).returncode, (1, 2))


if __name__ == "__main__":
    unittest.main(verbosity=2)
