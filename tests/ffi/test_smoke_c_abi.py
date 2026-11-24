#!/usr/bin/env python3
"""Smoke-test the modern Archive C ABI using only Python's standard library."""

import argparse
from contextlib import contextmanager
import ctypes as C
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "tests" / "corpus"
OK, INVALID_ARG, FILE_NOT_FOUND = 0, 5, 105
Handle = C.c_void_p
BytePointer = C.POINTER(C.c_uint8)


class ItemInfo(C.Structure):
    _fields_ = [
        ("name", C.c_char_p),
        ("size", C.c_uint64),
        ("packed_size", C.c_uint64),
        ("mtime_unix", C.c_uint32),
        ("is_dir", C.c_int),
        ("encrypted", C.c_int),
        ("crc32", C.c_uint32),
        ("has_crc", C.c_int),
        ("sym_link", C.c_char_p),
        ("hard_link", C.c_char_p),
    ]


def find_library(explicit):
    if explicit:
        path = Path(explicit).resolve()
        if not path.is_file():
            raise FileNotFoundError(path)
        return path
    for build in (Path.cwd(), ROOT / "build-clean", ROOT / "build"):
        for output in (build / "Release", build):
            for name in ("lib7z_ffi.dll", "liblib7z_ffi.so", "liblib7z_ffi.dylib"):
                path = output / name
                if path.is_file():
                    return path.resolve()
    raise FileNotFoundError("Cannot find lib7z_ffi; pass --library <shared-library>")


def load_library(path):
    lib = C.CDLL(str(path))
    signatures = {
        "open_file": (C.c_int, [C.c_char_p, C.c_char_p, C.POINTER(Handle)]),
        "open_memory": (C.c_int, [BytePointer, C.c_size_t, C.c_char_p, C.POINTER(Handle)]),
        "close": (None, [Handle]),
        "format_name": (C.c_int, [Handle, C.POINTER(C.c_char), C.POINTER(C.c_size_t)]),
        "item_count": (C.c_int, [Handle, C.POINTER(C.c_size_t)]),
        "item_info": (C.c_int, [Handle, C.c_size_t, C.POINTER(ItemInfo)]),
        "extract_item_to_memory": (
            C.c_int, [Handle, C.c_size_t, C.POINTER(BytePointer), C.POINTER(C.c_size_t)]
        ),
        "free_memory": (None, [BytePointer]),
        "extract_all": (C.c_int, [Handle, C.c_char_p]),
    }
    for name, (restype, argtypes) in signatures.items():
        function = getattr(lib, "mlib7z_" + name)
        function.restype, function.argtypes = restype, argtypes
    return lib


def file_tree(root):
    return {
        path.relative_to(root).as_posix(): None if path.is_dir() else path.read_bytes()
        for path in root.rglob("*")
    }


class SmokeCAbi(unittest.TestCase):
    library_path = None

    @classmethod
    def setUpClass(cls):
        cls.lib = load_library(cls.library_path)

    @contextmanager
    def open_file(self, name):
        handle = Handle()
        status = self.lib.mlib7z_open_file(
            str(CORPUS / "archives" / name).encode("utf-8"), None, C.byref(handle)
        )
        try:
            self.assertEqual(status, OK)
            self.assertTrue(handle.value)
            yield handle
        finally:
            self.lib.mlib7z_close(handle)

    def format_name(self, handle):
        length = C.c_size_t()
        self.assertEqual(self.lib.mlib7z_format_name(handle, None, C.byref(length)), OK)
        self.assertGreater(length.value, 1)
        required = length.value
        short = C.create_string_buffer(b"!")
        length.value = 1
        self.assertNotEqual(self.lib.mlib7z_format_name(handle, short, C.byref(length)), OK)
        self.assertEqual(short.value, b"!")
        self.assertEqual(length.value, required)
        buffer = C.create_string_buffer(required)
        self.assertEqual(self.lib.mlib7z_format_name(handle, buffer, C.byref(length)), OK)
        self.assertEqual(length.value, len(buffer.value) + 1)
        return buffer.value.decode("utf-8")

    def listing(self, handle, name):
        count = C.c_size_t()
        self.assertEqual(self.lib.mlib7z_item_count(handle, C.byref(count)), OK)
        self.assertGreater(count.value, 0)
        expected = file_tree(CORPUS / "expected" / name)
        items, files = [], {}
        for index in range(count.value):
            info = ItemInfo()
            self.assertEqual(self.lib.mlib7z_item_info(handle, index, C.byref(info)), OK)
            self.assertTrue(info.name)
            path = info.name.decode("utf-8").replace("\\", "/").rstrip("/")
            self.assertIn(path, expected)
            self.assertIn(info.is_dir, (0, 1))
            self.assertEqual(info.encrypted, 0)
            self.assertGreater(info.mtime_unix, 0)
            self.assertEqual(bool(info.is_dir), expected[path] is None)
            if not info.is_dir:
                self.assertEqual(info.size, len(expected[path]))
                files[path] = info.size
            items.append((index, path, info))
        self.assertEqual(files, {path: len(data) for path, data in expected.items() if data is not None})
        return items

    def extract(self, handle, index):
        data, size = BytePointer(), C.c_size_t()
        status = self.lib.mlib7z_extract_item_to_memory(handle, index, C.byref(data), C.byref(size))
        try:
            self.assertEqual(status, OK)
            self.assertTrue(data or size.value == 0)
            return C.string_at(data, size.value) if size.value else b""
        finally:
            self.lib.mlib7z_free_memory(data)

    def test_open_file_and_list(self):
        with self.open_file("test_7z.7z") as handle:
            self.assertEqual(self.format_name(handle), "7z")
            self.listing(handle, "test_7z.7z")

    def test_extract_to_memory(self):
        name = "test_7z.7z"
        with self.open_file(name) as handle:
            items = self.listing(handle, name)
            index, path, info = next(item for item in items if not item[2].is_dir)
            # Keep a raw borrowed name pointer across other queries/extraction.
            pointer = C.c_void_p.from_address(C.addressof(info) + ItemInfo.name.offset).value
            borrowed_name = C.string_at(pointer)
            self.assertEqual(self.extract(handle, index), (CORPUS / "expected" / name / path).read_bytes())
            self.listing(handle, name)
            self.assertEqual(C.string_at(pointer), borrowed_name)

    def test_extract_all(self):
        name = "test_7z.7z"
        with self.open_file(name) as handle, tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "unpacked"
            self.assertEqual(self.lib.mlib7z_extract_all(handle, str(destination).encode("utf-8")), OK)
            self.assertEqual(file_tree(destination), file_tree(CORPUS / "expected" / name))

    def test_open_memory(self):
        name = "test_zip.zip"
        payload = (CORPUS / "archives" / name).read_bytes()
        # Archive::openMemory borrows this storage until close.
        storage = (C.c_uint8 * len(payload)).from_buffer_copy(payload)
        handle = Handle()
        status = self.lib.mlib7z_open_memory(storage, len(storage), b"", C.byref(handle))
        try:
            self.assertEqual(status, OK)
            self.assertTrue(handle.value)
            self.assertEqual(self.format_name(handle).lower(), "zip")
            with zipfile.ZipFile(CORPUS / "archives" / name) as reference:
                for index, path, info in self.listing(handle, name):
                    self.assertEqual(info.packed_size, reference.getinfo(info.name.decode("utf-8")).compress_size)
                    if not info.is_dir:
                        self.assertEqual(self.extract(handle, index), (CORPUS / "expected" / name / path).read_bytes())
        finally:
            self.lib.mlib7z_close(handle)

    def test_error_handling(self):
        with tempfile.TemporaryDirectory() as temporary:
            handle = Handle(1)
            missing = str(Path(temporary) / "missing.7z").encode("utf-8")
            self.assertEqual(self.lib.mlib7z_open_file(missing, None, C.byref(handle)), FILE_NOT_FOUND)
            self.assertFalse(handle.value)
        handle = Handle(1)
        self.assertEqual(self.lib.mlib7z_open_file(None, None, C.byref(handle)), INVALID_ARG)
        self.assertFalse(handle.value)
        self.assertEqual(self.lib.mlib7z_open_file(b"unused.7z", None, None), INVALID_ARG)
        handle = Handle(1)
        self.assertEqual(self.lib.mlib7z_open_memory(None, 0, None, C.byref(handle)), INVALID_ARG)
        self.assertFalse(handle.value)
        storage = (C.c_uint8 * 1)(0)
        self.assertEqual(self.lib.mlib7z_open_memory(storage, 1, None, None), INVALID_ARG)
        self.assertEqual(self.lib.mlib7z_open_memory(storage, 0, None, C.byref(handle)), INVALID_ARG)
        self.assertFalse(handle.value)
        self.assertNotEqual(self.lib.mlib7z_open_memory(storage, 1, None, C.byref(handle)), OK)
        self.assertFalse(handle.value)
        count, info = C.c_size_t(99), ItemInfo()
        self.assertEqual(self.lib.mlib7z_item_count(None, C.byref(count)), INVALID_ARG)
        self.assertEqual(count.value, 0)
        self.assertEqual(self.lib.mlib7z_item_info(None, 0, C.byref(info)), INVALID_ARG)
        self.assertEqual(self.lib.mlib7z_format_name(None, None, C.byref(count)), INVALID_ARG)
        self.assertEqual(self.lib.mlib7z_extract_all(None, b"unused"), INVALID_ARG)
        with self.open_file("test_7z.7z") as handle:
            self.assertEqual(self.lib.mlib7z_item_count(handle, None), INVALID_ARG)
            self.assertEqual(self.lib.mlib7z_format_name(handle, None, None), INVALID_ARG)
            self.assertEqual(self.lib.mlib7z_item_info(handle, 0, None), INVALID_ARG)
            self.assertEqual(self.lib.mlib7z_item_info(handle, C.c_size_t(-1), C.byref(info)), INVALID_ARG)
            self.assertFalse(info.name)
            for destination in (None, b""):
                self.assertEqual(self.lib.mlib7z_extract_all(handle, destination), INVALID_ARG)
            for archive, index in ((None, 0), (handle, C.c_size_t(-1))):
                data, size = C.cast(C.c_void_p(1), BytePointer), C.c_size_t(99)
                self.assertEqual(self.lib.mlib7z_extract_item_to_memory(
                    archive, index, C.byref(data), C.byref(size)), INVALID_ARG)
                self.assertFalse(data)
                self.assertEqual(size.value, 0)
            self.assertEqual(self.lib.mlib7z_extract_item_to_memory(handle, 0, None, C.byref(count)), INVALID_ARG)
            self.assertEqual(self.lib.mlib7z_extract_item_to_memory(handle, 0, C.byref(data), None), INVALID_ARG)
        self.lib.mlib7z_free_memory(None)
        self.lib.mlib7z_close(None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", help="Path to the lib7z_ffi shared library")
    args = parser.parse_args()
    SmokeCAbi.library_path = find_library(args.library)
    unittest.main(argv=[sys.argv[0]], verbosity=2)
