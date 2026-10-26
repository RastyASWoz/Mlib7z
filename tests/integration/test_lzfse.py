"""LZFSE UDIF: independently encoded contents, reference subset and strict errors."""
import hashlib
import json
import plistlib
import struct
import unittest
import zlib
from _paths import SOURCE_DIR
from _functional import diagnostics, run, tree
import test_comprehensive as base

NEW, REF = base.NEW, base.REF
ROOT = SOURCE_DIR / "tests/fixtures/lzfse"
CASES = json.loads((ROOT / "manifest.json").read_text())["cases"]


def reframe(source, encoded):
    """Replace one chunk while preserving the expected decoded content checksum."""
    trailer = bytearray(source[-512:])
    offset, length = struct.unpack_from(">QQ", trailer, 216)
    plist = plistlib.loads(source[offset:offset + length])
    table = bytearray(plist["resource-fork"]["blkx"][0]["Data"])
    struct.pack_into(">Q", table, 204 + 32, len(encoded))
    plist["resource-fork"]["blkx"][0]["Data"] = bytes(table)
    xml = plistlib.dumps(plist)
    struct.pack_into(">QQ", trailer, 24, 0, len(encoded))
    struct.pack_into(">I", trailer, 88, zlib.crc32(encoded))
    struct.pack_into(">QQ", trailer, 216, len(encoded), len(xml))
    return encoded + xml + trailer


class Lzfse(unittest.TestCase):
    setUp = base.FunctionalTests.setUp
    successful = base.FunctionalTests.successful

    def unpack(self, binary, name, out):
        self.successful(binary, "x", "-y", "-tDmg", f"-o{out}", ROOT / name)
        case = CASES[name]
        self.assertEqual(tree(out), {k: (v["size"], v["sha256"]) for k, v in case["files"].items()})
        self.successful(binary, "t", "-tDmg", ROOT / name)

    def rejects(self, source, frames):
        original = (ROOT / source).read_bytes()
        for index, frame in enumerate(frames):
            with self.subTest(source=source, index=index):
                path = self.root / f"bad-{index}.dmg"
                path.write_bytes(reframe(original, frame))
                for command in ("t", "x"):
                    result = run(NEW, command, "-tDmg", "-y", f"-o{self.root / 'bad-out'}", path, timeout=15)
                    self.assertIn(result.returncode, (1, 2), diagnostics(result))

    def test_standard_frames_and_multiblock_history(self):
        for name in ("lzvn", "v2", "raw", "large", "hfs"):
            with self.subTest(name=name):
                self.unpack(NEW, name + ".dmg", self.root / name)

    def test_extended_v1_mixed_and_table_reuse(self):
        # These three streams were byte-checked by the separately built upstream
        # decoder. 7-Zip 26.01 rejects them; see the fixture provenance record.
        for name in ("v1", "mixed", "reuse"):
            with self.subTest(name=name):
                self.unpack(NEW, name + ".dmg", self.root / name)

    def test_reference_decoder_interoperability(self):
        # Reference RAW is also rejected; see validate_reference.py / provenance.
        for name in ("lzvn", "v2", "large", "hfs"):
            with self.subTest(name=name):
                self.unpack(REF, name + ".dmg", self.root / name)

    def test_nested_hfs_contents(self):
        out = self.root / "disk"
        self.unpack(NEW, "hfs.dmg", out)
        files = json.loads((ROOT.parent / "hfs-dmg/manifest.json").read_text())["cases"]["plus.hfs"]["files"]
        expected = {k: (v["size"], v["sha256"]) for k, v in files.items() if ":" not in k}
        for index, binary in enumerate((NEW, REF)):
            target = self.root / f"hfs-{index}"
            self.successful(binary, "x", "-y", "-tHFS", f"-o{target}", out / "0.hfs")
            self.assertEqual(tree(target), expected)

    def test_missing_end_trailing_and_bad_magic(self):
        for name in ("lzvn", "v2", "raw", "v1", "mixed", "reuse"):
            data = (ROOT / (name + ".lzfse")).read_bytes()
            self.rejects(name + ".dmg", [data[:-1], data[:-4], data + b"\0", data + b"bvx$", b"oops" + data[4:], data[:31]])

    def test_declared_sizes_and_frequency_errors(self):
        for name in ("v2", "v1", "lzvn"):
            data = (ROOT / (name + ".lzfse")).read_bytes()
            frames = []
            raw = int.from_bytes(data[4:8], "little")
            for size in (0, raw - 1, raw + 1, 0xffffffff):
                bad = bytearray(data); struct.pack_into("<I", bad, 4, size); frames.append(bad)
            if name == "v2":
                for size in (0, 31, 753, 0xffffffff):
                    bad = bytearray(data); struct.pack_into("<I", bad, 24, size); frames.append(bad)
                header = int.from_bytes(data[24:28], "little")
                bad = bytearray(data[:32] + data[header:]); struct.pack_into("<I", bad, 24, 32); frames.append(bad)
            if name == "v1":
                bad = bytearray(data); struct.pack_into("<H", bad, 50, 1); frames.append(bad)
                for offset in (12, 16, 20, 24):
                    bad = bytearray(data); struct.pack_into("<I", bad, offset, 0xffffffff); frames.append(bad)
            self.rejects(name + ".dmg", frames)

    def test_container_and_decoded_checksums(self):
        original = (ROOT / "raw.dmg").read_bytes()
        # Repaired data-fork checksum allows the raw payload to decode, then
        # the original decoded CRC must fail in both t and x modes.
        frame = bytearray((ROOT / "raw.lzfse").read_bytes()); frame[8] ^= 1
        self.rejects("raw.dmg", [frame])
        data = bytearray(original); data[-512 + 88] ^= 1
        path = self.root / "bad-pack.dmg"; path.write_bytes(data)
        for command in ("t", "x"):
            result = run(NEW, command, "-tDmg", "-y", f"-o{self.root / 'bad-pack'}", path)
            self.assertIn(result.returncode, (1, 2), diagnostics(result))

    def test_detection_selection_and_readonly(self):
        path = self.root / "renamed.blob"; path.write_bytes((ROOT / "v2.dmg").read_bytes())
        self.successful(NEW, "t", path)
        listing = self.successful(NEW, "l", "-slt", "-tDmg", path)
        self.assertIn("0.free", listing.stdout)
        out = self.root / "selected"
        self.successful(NEW, "x", "-y", "-tDmg", f"-o{out}", path, "0.free")
        expected = (ROOT / "expected/v2.bin").read_bytes()
        self.assertEqual((out / "0.free").read_bytes(), expected)
        before = hashlib.sha256(path.read_bytes()).digest()
        result = run(NEW, "a", "-tDmg", path, self.source / "payload.bin")
        self.assertIn(result.returncode, (1, 2), diagnostics(result))
        self.assertEqual(hashlib.sha256(path.read_bytes()).digest(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
