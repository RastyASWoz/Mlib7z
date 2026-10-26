"""Real CHM directory pages, section metadata and LZX reset groups."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from _paths import SOURCE_DIR, require_cli, require_reference
from _functional import diagnostics, run, tree

NEW, REF = require_cli(), require_reference()
FIXTURES = SOURCE_DIR / "tests/fixtures/chm"


def raw_entries(data):
    directory = struct.unpack_from("<Q", data, 72)[0]
    header = struct.unpack_from("<I", data, directory + 8)[0]
    chunk_size = struct.unpack_from("<I", data, directory + 16)[0]
    count = struct.unpack_from("<I", data, directory + 44)[0]
    content = struct.unpack_from("<Q", data, 88)[0]
    result = {}
    def integer(position):
        value = 0
        while True:
            byte = data[position]; position += 1; value = (value << 7) | (byte & 127)
            if byte < 128: return value, position
    for i in range(count):
        start = directory + header + i * chunk_size
        if data[start:start + 4] != b"PMGL": continue
        limit = start + chunk_size - struct.unpack_from("<I", data, start + 4)[0]
        position = start + 20
        while position < limit:
            size, position = integer(position)
            name = data[position:position + size].decode(); position += size
            section, position = integer(position); offset, position = integer(position); size, position = integer(position)
            result[name] = section, content + offset, size
    return result


class HelpFiles(unittest.TestCase):
    def test_independent_pages_and_contents(self):
        manifest = json.loads((FIXTURES / "manifest.json").read_text())
        for name, entry in manifest["cases"].items():
            with self.subTest(fixture=name), tempfile.TemporaryDirectory() as temporary:
                path = FIXTURES / name
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), entry["archive_sha256"])
                expected = {name: (file["bytes"], file["sha256"]) for name, file in entry["files"].items()}
                for label, tool in (("reference", REF), ("modern", NEW)):
                    destination = Path(temporary) / label
                    result = run(tool, "x", "-y", f"-o{destination}", path, timeout=10)
                    self.assertEqual(result.returncode, 0, diagnostics(result))
                    self.assertEqual(tree(destination), expected)
                self.assertEqual(run(NEW, "t", path, timeout=10).returncode, 0)

    def test_truncated_and_invalid_directory(self):
        original = (FIXTURES / "small.chm").read_bytes()
        directory = struct.unpack_from("<Q", original, 72)[0]
        header = struct.unpack_from("<I", original, directory + 8)[0]
        for kind in ("truncated", "chunk-size", "quickref", "varint", "section-offset"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                data = bytearray(original)
                if kind == "truncated": data = data[:-20]
                elif kind == "chunk-size": struct.pack_into("<I", data, directory + 16, 0xFFFFFFFF)
                elif kind == "quickref": struct.pack_into("<I", data, directory + header + 4, 0xFFFFFFFF)
                elif kind == "varint": data[directory + header + 20:directory + header + 30] = b"\xff" * 10
                else: struct.pack_into("<Q", data, 88, len(data) + 100)
                path = Path(temporary) / "bad.chm"; path.write_bytes(data)
                self.assertIn(run(NEW, "t", path, timeout=10).returncode, (1, 2))

    def test_reset_metadata_and_lzx_errors(self):
        original = (FIXTURES / "small.chm").read_bytes()
        entries = raw_entries(original)
        prefix = "::DataSpace/Storage/MSCompressed/"
        control = entries[prefix + "ControlData"][1]
        reset = next(value[1] for name, value in entries.items() if name.endswith("/ResetTable"))
        content = entries[prefix + "Content"][1]
        for kind in ("control-length", "window", "reset-size", "offset", "lzx"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                data = bytearray(original)
                if kind == "control-length": struct.pack_into("<I", data, control, 0)
                elif kind == "window": struct.pack_into("<I", data, control + 16, 0)
                elif kind == "reset-size": struct.pack_into("<Q", data, reset + 32, 0)
                elif kind == "offset": struct.pack_into("<Q", data, reset + 40, len(data) + 10)
                else: data[content:content + 16] = b"\xff" * 16
                path = Path(temporary) / "bad.chm"; path.write_bytes(data)
                self.assertIn(run(NEW, "t", path, timeout=10).returncode, (1, 2))


if __name__ == "__main__":
    unittest.main(verbosity=2)
