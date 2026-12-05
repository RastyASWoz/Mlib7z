#!/usr/bin/env python3
"""Cross-language contract tests for the C ABI, using only the standard library."""

import argparse
from contextlib import contextmanager
import ctypes as C
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib


ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "tests" / "corpus"
ENCRYPTION = ROOT / "tests" / "fixtures" / "header-encryption"
LIB7Z_OK = 0
CRC_ERROR, UNSUPPORTED, INVALID_ARG, FAIL, WRONG_PASSWORD = 3, 4, 5, 11, 100
FILE_NOT_FOUND, PASSWORD_REQUIRED = 105, 107
ABORT, SKIP_AND_CONTINUE = 0, 1
OVERWRITE_ALWAYS, OVERWRITE_SKIP, OVERWRITE_RENAME_OUTPUT, OVERWRITE_RENAME_EXISTING = 0, 1, 2, 3
Handle = C.c_void_p
BytePointer = C.POINTER(C.c_uint8)
SizePointer = C.POINTER(C.c_size_t)
ProgressCallback = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_void_p)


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


class ExtractOptions(C.Structure):
    _fields_ = [
        ("overwrite_policy", C.c_int),
        ("preserve_timestamps", C.c_int),
        ("preserve_posix_attributes", C.c_int),
        ("preserve_links", C.c_int),
        ("strip_path", C.c_int),
        ("error_policy", C.c_int),
        ("preserve_alternate_streams", C.c_int),
        ("progress_cb", ProgressCallback),
        ("user_data", C.c_void_p),
    ]


class CreateOptions(C.Structure):
    _fields_ = [
        ("format", C.c_char_p),
        ("compression_level", C.c_int),
        ("method", C.c_char_p),
        ("solid", C.c_int),
        ("password", C.c_char_p),
        ("header_encryption", C.c_int),
        ("encryption_method", C.c_char_p),
        ("base_dir", C.c_char_p),
        ("volume_size", C.c_uint64),
        ("progress_cb", ProgressCallback),
        ("user_data", C.c_void_p),
    ]


def find_library(explicit=None):
    if explicit is not None:
        path = Path(explicit).resolve()
        if not path.is_file():
            raise FileNotFoundError(path)
        return path
    for build in (ROOT / "build-clean", ROOT / "build", Path.cwd()):
        for output in (build / "Release", build):
            for name in ("lib7z_ffi.dll", "liblib7z_ffi.so", "liblib7z_ffi.dylib"):
                path = output / name
                if path.is_file():
                    return path.resolve()
    raise FileNotFoundError("Cannot find lib7z_ffi; pass --library <shared-library>")


def load_library(path):
    lib = C.CDLL(str(path))
    string_buffer = C.POINTER(C.c_char)
    signatures = {
        "mlib7z_open_file": (C.c_int, [C.c_char_p, C.c_char_p, C.POINTER(Handle)]),
        "mlib7z_open_memory": (C.c_int, [BytePointer, C.c_size_t, C.c_char_p, C.POINTER(Handle)]),
        "mlib7z_close": (None, [Handle]),
        "mlib7z_is_header_encrypted": (C.c_int, [Handle]),
        "mlib7z_unlock": (C.c_int, [Handle, C.c_char_p]),
        "mlib7z_format_name": (C.c_int, [Handle, string_buffer, SizePointer]),
        "mlib7z_set_encoding": (C.c_int, [Handle, C.c_char_p]),
        "mlib7z_get_encoding": (C.c_int, [Handle, string_buffer, SizePointer]),
        "mlib7z_item_count": (C.c_int, [Handle, SizePointer]),
        "mlib7z_volume_count": (C.c_int, [Handle, SizePointer]),
        "mlib7z_root_item_count": (C.c_int, [Handle, SizePointer]),
        "mlib7z_has_single_root_folder": (C.c_int, [Handle, C.POINTER(C.c_int)]),
        "mlib7z_root_folder_name": (C.c_int, [Handle, string_buffer, SizePointer]),
        "mlib7z_item_info": (C.c_int, [Handle, C.c_size_t, C.POINTER(ItemInfo)]),
        # Use void* for the borrowed raw bytes: c_char_p would hide embedded NULs.
        "mlib7z_item_raw_name": (C.c_int, [Handle, C.c_size_t, C.POINTER(C.c_void_p), SizePointer]),
        "mlib7z_extract_item_to_memory": (
            C.c_int, [Handle, C.c_size_t, C.POINTER(BytePointer), SizePointer]
        ),
        "mlib7z_free_memory": (None, [BytePointer]),
        "mlib7z_extract_all": (C.c_int, [Handle, C.c_char_p]),
        "mlib7z_extract_all_ex": (C.c_int, [Handle, C.c_char_p, C.c_int]),
        "mlib7z_extract_options_init": (None, [C.POINTER(ExtractOptions)]),
        "mlib7z_extract_all_with_options": (C.c_int, [Handle, C.c_char_p, C.POINTER(ExtractOptions)]),
        "mlib7z_extract_indices": (
            C.c_int, [Handle, SizePointer, C.c_size_t, C.c_char_p, C.POINTER(ExtractOptions), SizePointer, SizePointer]
        ),
        "mlib7z_extract_item_to_file": (C.c_int, [Handle, C.c_size_t, C.c_char_p, C.POINTER(ExtractOptions)]),
        "mlib7z_test": (C.c_int, [Handle, SizePointer, C.c_size_t, SizePointer, SizePointer]),
        "mlib7z_create_options_init": (None, [C.POINTER(CreateOptions)]),
        "mlib7z_create_archive": (
            C.c_int, [C.c_char_p, C.POINTER(C.c_char_p), C.c_size_t, C.c_char_p]
        ),
        "mlib7z_create_archive_ex": (
            C.c_int, [C.c_char_p, C.POINTER(C.c_char_p), C.c_size_t, C.POINTER(CreateOptions)]
        ),
        "mlib7z_create_archive_from_directory": (C.c_int, [C.c_char_p, C.c_char_p, C.c_char_p]),
        "mlib7z_create_archive_from_directory_ex": (
            C.c_int, [C.c_char_p, C.c_char_p, C.POINTER(CreateOptions)]
        ),
        "lib7z_writer_create": (C.c_int, [C.POINTER(Handle), C.c_char_p, C.c_char_p]),
        "lib7z_writer_add_file": (C.c_int, [Handle, C.c_char_p, C.c_char_p]),
        "lib7z_writer_add_data": (C.c_int, [Handle, C.c_char_p, BytePointer, C.c_size_t, C.c_int]),
        "lib7z_writer_finish": (C.c_int, [Handle]),
        "lib7z_writer_close": (None, [Handle]),
    }
    for name, (restype, argtypes) in signatures.items():
        function = getattr(lib, name)
        function.restype, function.argtypes = restype, argtypes
    return lib


def utf8(path):
    return str(path).encode("utf-8")


def tree(root):
    return {
        path.relative_to(root).as_posix(): None if path.is_dir() else path.read_bytes()
        for path in root.rglob("*")
    }


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(64 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def borrowed_name(info):
    return C.c_void_p.from_address(C.addressof(info) + ItemInfo.name.offset).value


def peak_memory_reader():
    """Return native process peak RSS in bytes, including C++ allocations."""
    if os.name == "nt":
        from ctypes import wintypes

        class ProcessMemoryCounters(C.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, C.c_size_t) for name in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                    "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                    "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
                )
            ]

        kernel = C.WinDLL("kernel32", use_last_error=True)
        psapi = C.WinDLL("psapi", use_last_error=True)
        kernel.GetCurrentProcess.argtypes = []
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE, C.POINTER(ProcessMemoryCounters), wintypes.DWORD
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

        def read():
            counters = ProcessMemoryCounters()
            counters.cb = C.sizeof(counters)
            if not psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), C.byref(counters), counters.cb):
                raise C.WinError(C.get_last_error())
            return counters.PeakWorkingSetSize

        return read

    import resource

    # macOS reports bytes; Linux and the other supported Unix builds use KiB.
    scale = 1 if sys.platform == "darwin" else 1024
    return lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale


class PythonBindingTests(unittest.TestCase):
    library_path = None

    @classmethod
    def setUpClass(cls):
        cls.lib = load_library(cls.library_path or find_library())

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="mlib7z-python-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)

    @contextmanager
    def opened(self, path, *, memory=False, password=None, status=LIB7Z_OK):
        handle = Handle()
        # The local ctypes array must outlive the borrowed memory archive.
        storage = None
        try:
            if memory:
                payload = path.read_bytes()
                storage = (C.c_uint8 * len(payload)).from_buffer_copy(payload)
                actual = self.lib.mlib7z_open_memory(storage, len(storage), password, C.byref(handle))
            else:
                actual = self.lib.mlib7z_open_file(utf8(path), password, C.byref(handle))
            self.assertEqual(actual, status, str(path))
            self.assertTrue(handle.value)
            yield handle
        finally:
            self.lib.mlib7z_close(handle)

    def count(self, handle, function="mlib7z_item_count"):
        count = C.c_size_t(999)
        self.assertEqual(getattr(self.lib, function)(handle, C.byref(count)), LIB7Z_OK)
        return count.value

    def text(self, handle, function):
        query = getattr(self.lib, function)
        length = C.c_size_t()
        self.assertEqual(query(handle, None, C.byref(length)), LIB7Z_OK)
        required = length.value
        self.assertGreaterEqual(required, 1)
        short = C.create_string_buffer(b"!")
        length.value = 0
        self.assertEqual(query(handle, short, C.byref(length)), FAIL)
        self.assertEqual(length.value, required)
        self.assertEqual(short.raw, b"!\0")
        output = C.create_string_buffer(required)
        self.assertEqual(query(handle, output, C.byref(length)), LIB7Z_OK)
        self.assertEqual(length.value, len(output.value) + 1)
        return output.value.decode("utf-8")

    def items(self, handle):
        result = []
        for index in range(self.count(handle)):
            info = ItemInfo()
            self.assertEqual(self.lib.mlib7z_item_info(handle, index, C.byref(info)), LIB7Z_OK)
            result.append(info)
        return result

    def extract(self, handle, index, status=LIB7Z_OK):
        data, size = BytePointer(), C.c_size_t(999)
        try:
            actual = self.lib.mlib7z_extract_item_to_memory(handle, index, C.byref(data), C.byref(size))
            self.assertEqual(actual, status)
            if status != LIB7Z_OK:
                self.assertFalse(data)
                self.assertEqual(size.value, 0)
                return None
            self.assertEqual(bool(data), size.value != 0)
            return C.string_at(data, size.value) if size.value else b""
        finally:
            self.lib.mlib7z_free_memory(data)

    def create(self, target, sources, password=None):
        paths = (C.c_char_p * len(sources))(*(utf8(path) for path in sources))
        self.assertEqual(
            self.lib.mlib7z_create_archive(utf8(target), paths, len(paths), password), LIB7Z_OK
        )

    def verify_roundtrip(self, target, expected, password=None):
        with self.opened(target, password=password) as handle:
            self.assertEqual(self.count(handle), len(expected))
            actual = {
                info.name.decode("utf-8"): self.extract(handle, index)
                for index, info in enumerate(self.items(handle)) if not info.is_dir
            }
            self.assertEqual(actual, expected)
            destination = self.work / (target.name + "-out")
            self.assertEqual(self.lib.mlib7z_extract_all(handle, utf8(destination)), LIB7Z_OK)
            self.assertEqual({p: data for p, data in tree(destination).items() if data is not None}, expected)
        # Check newly written ZIP/TAR files with an independent standard-library decoder.
        if password is None and target.suffix == ".zip":
            with zipfile.ZipFile(target) as archive:
                self.assertEqual({item.filename: archive.read(item) for item in archive.infolist()}, expected)
        if password is None and target.suffix == ".tar":
            with tarfile.open(target) as archive:
                self.assertEqual({item.name: archive.extractfile(item).read() for item in archive}, expected)

    def test_open_file_and_memory_metadata(self):
        for name, format_name, root in (
            ("test_7z.7z", "7z", "input"),
            ("test_zip.zip", "zip", "input"),
            ("test_tar.tar", "tar", "input"),
        ):
            expected = tree(CORPUS / "expected" / name)
            files = {p: data for p, data in expected.items() if data is not None}
            # The source files in all three corpus archives have these same timestamps.
            # TAR records UTC seconds directly; ZIP's DOS date is local time.
            with tarfile.open(CORPUS / "archives" / "test_tar.tar") as reference:
                timestamps = {
                    Path(item.name).name: int(item.mtime) for item in reference if item.isfile()
                }
            for memory in (False, True):
                with self.subTest(archive=name, memory=memory), self.opened(
                    CORPUS / "archives" / name, memory=memory
                ) as handle:
                    self.assertEqual(self.text(handle, "mlib7z_format_name").lower(), format_name)
                    self.assertEqual(self.count(handle), len(files))
                    self.assertEqual(self.count(handle, "mlib7z_volume_count"), 1)
                    self.assertEqual(self.count(handle, "mlib7z_root_item_count"), 1)
                    single = C.c_int()
                    self.assertEqual(self.lib.mlib7z_has_single_root_folder(handle, C.byref(single)), LIB7Z_OK)
                    self.assertEqual(single.value, 1)
                    self.assertEqual(self.text(handle, "mlib7z_root_folder_name"), root)
                    infos = self.items(handle)
                    self.assertEqual({info.name.decode("utf-8") for info in infos}, set(files))
                    for index, info in enumerate(infos):
                        path = info.name.decode("utf-8")
                        self.assertEqual(info.size, len(files[path]))
                        self.assertEqual(info.mtime_unix, timestamps[Path(path).name])
                        self.assertEqual(info.is_dir, 0)
                        self.assertEqual(info.encrypted, 0)
                        raw, length = C.c_void_p(), C.c_size_t()
                        self.assertEqual(self.lib.mlib7z_item_raw_name(
                            handle, index, C.byref(raw), C.byref(length)), LIB7Z_OK)
                        raw_name = C.string_at(raw, length.value).decode(
                            "utf-16-le" if format_name == "7z" else "utf-8")
                        self.assertEqual(raw_name.replace("\\", "/"), path)
                    if format_name == "zip":
                        with zipfile.ZipFile(CORPUS / "archives" / name) as reference:
                            for info in infos:
                                self.assertEqual(info.packed_size, reference.getinfo(info.name.decode()).compress_size)

    def test_encoding_directories_and_borrowed_pointers(self):
        path = self.work / "names.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("root/", b"")
            archive.writestr("root/文件.txt", b"UTF-8\x00\xff")
            for index in range(16):
                archive.writestr(f"root/entry-{index}.txt", b"")
        with self.opened(path, memory=True) as handle:
            saved = []
            infos = []
            for index in range(self.count(handle)):
                info, raw, length = ItemInfo(), C.c_void_p(), C.c_size_t()
                self.assertEqual(self.lib.mlib7z_item_info(handle, index, C.byref(info)), LIB7Z_OK)
                self.assertEqual(self.lib.mlib7z_item_raw_name(handle, index, C.byref(raw), C.byref(length)), LIB7Z_OK)
                saved.append((borrowed_name(info), info.name, raw.value, length.value, C.string_at(raw, length.value)))
                infos.append(info)
            self.assertEqual(infos[0].is_dir, 1)
            self.assertEqual(infos[0].size, 0)
            self.assertEqual(self.extract(handle, 1), b"UTF-8\x00\xff")
            self.assertEqual(self.extract(handle, 2), b"")
            self.assertEqual(self.text(handle, "mlib7z_get_encoding"), "")
            self.assertNotEqual(self.lib.mlib7z_set_encoding(handle, b"no-such-encoding"), LIB7Z_OK)
            for index in reversed(range(len(saved))):
                name_ptr, name_bytes, raw_ptr, raw_size, raw_bytes = saved[index]
                info, raw, length = ItemInfo(), C.c_void_p(), C.c_size_t()
                self.assertEqual(self.lib.mlib7z_item_info(handle, index, C.byref(info)), LIB7Z_OK)
                self.assertEqual(borrowed_name(info), name_ptr)
                self.assertEqual(C.string_at(name_ptr), name_bytes)
                self.assertEqual(self.lib.mlib7z_item_raw_name(handle, index, C.byref(raw), C.byref(length)), LIB7Z_OK)
                self.assertEqual((raw.value, length.value), (raw_ptr, raw_size))
                self.assertEqual(C.string_at(raw_ptr, raw_size), raw_bytes)
            # Successful conversion invalidates old pointers; obtain new descriptors.
            for encoding in (b"CP437", b""):
                self.assertEqual(self.lib.mlib7z_set_encoding(handle, encoding), LIB7Z_OK)
                self.assertEqual(self.text(handle, "mlib7z_get_encoding"), encoding.decode())
                self.assertEqual([info.name for info in self.items(handle)], [entry[1] for entry in saved])

    def test_extract_items_and_directory_tree(self):
        for name in ("test_7z.7z", "test_zip.zip", "test_tar.tar"):
            with self.subTest(archive=name), self.opened(CORPUS / "archives" / name) as handle:
                expected = tree(CORPUS / "expected" / name)
                for index, info in enumerate(self.items(handle)):
                    if not info.is_dir:
                        self.assertEqual(self.extract(handle, index), expected[info.name.decode()])
                destination = self.work / name
                self.assertEqual(self.lib.mlib7z_extract_all(handle, utf8(destination)), LIB7Z_OK)
                self.assertEqual(tree(destination), expected)

    def test_extraction_error_policies(self):
        path = self.work / "policies.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("first.txt", b"first")
            archive.writestr("../outside.txt", b"must not escape")
            archive.writestr("last.txt", b"last")
        with self.opened(path) as handle:
            abort, skip, invalid = (self.work / name for name in ("abort", "skip", "invalid"))
            self.assertEqual(self.lib.mlib7z_extract_all_ex(handle, utf8(abort), ABORT), INVALID_ARG)
            self.assertFalse((abort / "last.txt").exists())
            self.assertEqual(self.lib.mlib7z_extract_all_ex(handle, utf8(skip), SKIP_AND_CONTINUE), LIB7Z_OK)
            self.assertEqual(tree(skip), {"first.txt": b"first", "last.txt": b"last"})
            self.assertFalse((self.work / "outside.txt").exists())
            self.assertEqual(self.lib.mlib7z_extract_all_ex(handle, utf8(invalid), 99), INVALID_ARG)
            self.assertFalse(invalid.exists())

    def make_source(self):
        source = self.work / "输入"
        (source / "nested").mkdir(parents=True)
        contents = {"hello.txt": b"hello\n", "empty.txt": b"", "nested/文件.bin": bytes(range(256))}
        for name, data in contents.items():
            (source / name).write_bytes(data)
        return source, contents

    def test_create_archive_file_list_roundtrip(self):
        source, contents = self.make_source()
        for extension in ("7z", "zip", "tar"):
            with self.subTest(format=extension):
                target = self.work / ("list." + extension)
                self.create(target, [source / "hello.txt", source / "empty.txt", source / "nested"])
                self.verify_roundtrip(target, contents)

    def test_create_archive_from_directory_roundtrip(self):
        source, contents = self.make_source()
        expected = {source.name + "/" + name: data for name, data in contents.items()}
        for extension in ("7z", "zip", "tar"):
            with self.subTest(format=extension):
                target = self.work / ("directory." + extension)
                self.assertEqual(self.lib.mlib7z_create_archive_from_directory(
                    utf8(target), utf8(source), None), LIB7Z_OK)
                self.verify_roundtrip(target, expected)

    def test_encrypted_header_unlock(self):
        for memory in (False, True):
            with self.subTest(memory=memory), self.opened(
                ENCRYPTION / "headers.7z", memory=memory, status=PASSWORD_REQUIRED
            ) as handle:
                self.assertEqual(self.lib.mlib7z_is_header_encrypted(handle), 1)
                self.assertEqual(self.count(handle), 0)
                count = C.c_size_t(999)
                self.assertEqual(self.lib.mlib7z_root_item_count(handle, C.byref(count)), PASSWORD_REQUIRED)
                self.assertEqual(count.value, 0)
                self.assertEqual(self.lib.mlib7z_unlock(handle, b"wrong"), WRONG_PASSWORD)
                self.assertEqual(self.lib.mlib7z_is_header_encrypted(handle), 1)
                self.assertEqual(self.count(handle), 0)
                self.assertEqual(self.lib.mlib7z_unlock(handle, b"secret"), LIB7Z_OK)
                self.assertEqual(self.lib.mlib7z_is_header_encrypted(handle), 0)
                self.assertEqual(self.count(handle), 3)
                items = self.items(handle)
                index = next(index for index, info in enumerate(items) if info.name == b"payload.txt")
                self.assertEqual(items[index].encrypted, 1)
                self.assertEqual(self.extract(handle, index), b"Encrypted metadata unlock test\n")

    def test_encrypted_data_password_errors(self):
        with self.opened(ENCRYPTION / "data-only.7z") as handle:
            self.assertEqual(self.lib.mlib7z_is_header_encrypted(handle), 0)
            self.assertEqual(self.count(handle), 3)
            index = next(i for i, info in enumerate(self.items(handle)) if info.name == b"payload.txt")
            self.extract(handle, index, PASSWORD_REQUIRED)
            self.assertEqual(self.lib.mlib7z_unlock(handle, b"wrong"), LIB7Z_OK)
            self.extract(handle, index, WRONG_PASSWORD)
            self.assertEqual(self.lib.mlib7z_unlock(handle, b"secret"), LIB7Z_OK)
            self.assertEqual(self.extract(handle, index), b"Encrypted metadata unlock test\n")

    def test_create_password_protected_archives(self):
        source, contents = self.make_source()
        for extension in ("7z", "zip"):
            with self.subTest(format=extension):
                target = self.work / ("encrypted." + extension)
                self.create(target, [source / "hello.txt"], b"secret")
                for password, status in ((None, PASSWORD_REQUIRED), (b"wrong", WRONG_PASSWORD)):
                    with self.opened(target, password=password) as handle:
                        info = self.items(handle)[0]
                        self.assertEqual(info.encrypted, 1)
                        self.extract(handle, 0, status)
                self.verify_roundtrip(target, {"hello.txt": contents["hello.txt"]}, b"secret")

    def test_writer_memory_copy_and_deferred_file(self):
        source, target = self.work / "source.bin", self.work / "writer.tar"
        source.write_bytes(b"before")
        writer = Handle()
        try:
            self.assertEqual(self.lib.lib7z_writer_create(C.byref(writer), utf8(target), b"tar"), LIB7Z_OK)
            payload = (C.c_uint8 * 4)(0, 1, 128, 255)
            self.assertEqual(self.lib.lib7z_writer_add_data(writer, b"copy.bin", payload, 4, 0), LIB7Z_OK)
            payload[0] = 42
            self.assertEqual(self.lib.lib7z_writer_add_data(writer, b"empty.txt", None, 0, 0), LIB7Z_OK)
            self.assertEqual(self.lib.lib7z_writer_add_file(writer, b"disk.bin", utf8(source)), LIB7Z_OK)
            source.write_bytes(b"read at finish\0\xff")
            self.assertEqual(self.lib.lib7z_writer_finish(writer), LIB7Z_OK)
            self.assertEqual(self.lib.lib7z_writer_finish(writer), INVALID_ARG)
        finally:
            self.lib.lib7z_writer_close(writer)
        self.verify_roundtrip(target, {"copy.bin": bytes((0, 1, 128, 255)),
                                       "empty.txt": b"", "disk.bin": b"read at finish\0\xff"})

    def test_large_file_roundtrip(self):
        source = self.work / "large-input"
        source.mkdir()
        block = bytes(range(256)) * 256
        # Several 8 MiB files expose aggregate FFI preloading without a stress corpus.
        for index in range(6):
            with (source / f"part-{index}.bin").open("wb") as stream:
                for _ in range(128):
                    stream.write(block)
        expected = {path.name: (path.stat().st_size, file_hash(path)) for path in source.iterdir()}
        for mode in ("writer", "facade"):
            with self.subTest(api=mode):
                target = self.work / (mode + ".tar")
                # Fresh processes keep previous tests' allocations out of peak RSS.
                result = subprocess.run(
                    [sys.executable, "-B", str(Path(__file__).resolve()),
                     "--library", str(self.library_path or find_library()),
                     "--stream-worker", mode, str(source), str(target)],
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                metrics = json.loads(result.stdout)
                if mode == "writer":
                    self.assertLess(metrics["queue_growth"], 4 * 1024 * 1024,
                                    "add_file must queue paths without loading file contents")
                # TAR currently buffers one entry in core. Bound the entire write/open/
                # disk-extract cycle by that entry size, below the 48 MiB archive total.
                # This catches aggregate buffering without claiming constant-space TAR.
                largest = max(size for size, _ in expected.values())
                budget = 3 * largest + 8 * 1024 * 1024
                self.assertLess(metrics["total_growth"], budget,
                                f"Native peak must fit the per-entry budget: {metrics}")
                extracted = self.work / (mode + "-extracted")
                actual = {
                    path.relative_to(extracted).as_posix(): (path.stat().st_size, file_hash(path))
                    for path in extracted.rglob("*") if path.is_file()
                }
                self.assertEqual(actual, expected)

    def test_invalid_arguments_and_output_reset(self):
        handle = Handle(1)
        self.assertEqual(self.lib.mlib7z_open_file(utf8(self.work / "missing.7z"), None, C.byref(handle)), FILE_NOT_FOUND)
        self.assertFalse(handle.value)
        self.assertEqual(self.lib.mlib7z_open_memory(None, 0, None, C.byref(handle)), INVALID_ARG)
        self.assertFalse(handle.value)
        count = C.c_size_t(999)
        self.assertEqual(self.lib.mlib7z_item_count(None, C.byref(count)), INVALID_ARG)
        self.assertEqual(count.value, 0)
        with self.opened(CORPUS / "archives" / "test_zip.zip") as handle:
            index = self.count(handle)
            info = ItemInfo()
            self.assertEqual(self.lib.mlib7z_item_info(handle, index, C.byref(info)), INVALID_ARG)
            self.assertFalse(info.name)
            raw, size = C.c_void_p(1), C.c_size_t(999)
            self.assertEqual(self.lib.mlib7z_item_raw_name(handle, index, C.byref(raw), C.byref(size)), INVALID_ARG)
            self.assertFalse(raw.value)
            self.assertEqual(size.value, 0)
            self.extract(handle, index, INVALID_ARG)
        failed = Handle(1)
        self.assertEqual(self.lib.mlib7z_open_file(utf8(ENCRYPTION / "headers.7z"), b"wrong", C.byref(failed)), WRONG_PASSWORD)
        self.assertFalse(failed.value)
        self.lib.mlib7z_close(None)
        self.lib.mlib7z_free_memory(None)

    def test_create_options_and_multivolume_ffi(self):
        source, contents = self.make_source()
        large = self.work / "payload.bin"
        large_data = (b"MLIB7Z-COMPRESSIBLE-BLOCK-" * 400)
        large.write_bytes(large_data)
        sources = (C.c_char_p * 2)(utf8(source / "hello.txt"), utf8(large))

        # Explicit format override + 7z options (level, non-solid, header encryption, method)
        opts = CreateOptions()
        self.lib.mlib7z_create_options_init(C.byref(opts))
        opts.format = b"7z"
        opts.compression_level = 9
        opts.method = b"Copy"
        opts.solid = 0
        opts.password = b"mhe-secret"
        opts.header_encryption = 1
        out_bin = self.work / "custom.bin"
        self.assertEqual(self.lib.mlib7z_create_archive_ex(utf8(out_bin), sources, 2, C.byref(opts)), LIB7Z_OK)
        with self.opened(out_bin, status=PASSWORD_REQUIRED) as locked:
            self.assertEqual(self.lib.mlib7z_is_header_encrypted(locked), 1)
        with self.opened(out_bin, password=b"mhe-secret") as handle:
            self.assertEqual(self.text(handle, "mlib7z_format_name"), "7z")
            infos = self.items(handle)
            self.assertEqual(len(infos), 2)
            for info in infos:
                self.assertEqual(info.has_crc, 1)
                self.assertGreater(info.packed_size, 0)
            self.assertEqual(infos[1].crc32, zlib.crc32(large_data))
            self.assertEqual(infos[1].packed_size, len(large_data))

        # ZIP ZipCrypto + Store level 0
        zip_opts = CreateOptions()
        self.lib.mlib7z_create_options_init(C.byref(zip_opts))
        zip_opts.compression_level = 0
        zip_opts.method = b"Store"
        zip_opts.password = b"zip-pwd"
        zip_opts.encryption_method = b"ZipCrypto"
        out_zip = self.work / "zipcrypto.zip"
        self.assertEqual(self.lib.mlib7z_create_archive_ex(utf8(out_zip), sources, 2, C.byref(zip_opts)), LIB7Z_OK)
        with zipfile.ZipFile(out_zip) as zf:
            zf.setpassword(b"zip-pwd")
            self.assertEqual(zf.read("payload.bin"), large_data)

        # Multi-volume split writer via directory_ex + tgz writer
        mv_opts = CreateOptions()
        self.lib.mlib7z_create_options_init(C.byref(mv_opts))
        mv_opts.compression_level = 0
        mv_opts.method = b"Copy"
        mv_opts.solid = 0
        mv_opts.volume_size = 4096
        mv_base = self.work / "split_dir.7z"
        (source / "big.bin").write_bytes(large_data)
        self.assertEqual(
            self.lib.mlib7z_create_archive_from_directory_ex(utf8(mv_base), utf8(source), C.byref(mv_opts)),
            LIB7Z_OK,
        )
        part1 = self.work / "split_dir.7z.001"
        self.assertTrue(part1.is_file())
        self.assertTrue((self.work / "split_dir.7z.002").is_file())
        with self.opened(part1) as mv_handle:
            self.assertGreaterEqual(self.count(mv_handle, "mlib7z_volume_count"), 2)
            ok, err = C.c_size_t(), C.c_size_t()
            self.assertEqual(self.lib.mlib7z_test(mv_handle, None, 0, C.byref(ok), C.byref(err)), LIB7Z_OK)
            self.assertEqual(ok.value, 4)
            self.assertEqual(err.value, 0)

        # GzWriter .tgz extension
        tgz_path = self.work / "bundle.tgz"
        single_arr = (C.c_char_p * 1)(utf8(large))
        self.assertEqual(self.lib.mlib7z_create_archive(utf8(tgz_path), single_arr, 1, None), LIB7Z_OK)
        with self.opened(tgz_path) as tgz_handle:
            self.assertEqual(self.text(tgz_handle, "mlib7z_format_name"), "GZip")
            self.assertEqual(self.extract(tgz_handle, 0), large_data)

    def test_extract_options_indices_test_and_item_metadata(self):
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for name, data in (("dir/a.txt", b"alpha"), ("dir/b.txt", b"beta")):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            sym = tarfile.TarInfo("dir/link.txt")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "a.txt"
            tf.addfile(sym)
            hard = tarfile.TarInfo("dir/hard.txt")
            hard.type = tarfile.LNKTYPE
            hard.linkname = "dir/a.txt"
            tf.addfile(hard)
        tar_path = self.work / "links.tar"
        tar_path.write_bytes(tar_buf.getvalue())

        with self.opened(tar_path) as handle:
            infos = self.items(handle)
            self.assertEqual(infos[0].has_crc, 0)
            self.assertIsNone(infos[0].sym_link)
            self.assertEqual(infos[2].sym_link, b"a.txt")
            self.assertEqual(infos[3].hard_link, b"dir/a.txt")

            ext_opts = ExtractOptions()
            self.lib.mlib7z_extract_options_init(C.byref(ext_opts))
            ext_opts.strip_path = 1
            ext_opts.preserve_links = 0
            selected = (C.c_size_t * 2)(0, 2)
            dest = self.work / "selected"
            ok, err = C.c_size_t(), C.c_size_t()
            self.assertEqual(
                self.lib.mlib7z_extract_indices(handle, selected, 2, utf8(dest), C.byref(ext_opts), C.byref(ok), C.byref(err)),
                LIB7Z_OK,
            )
            self.assertEqual((ok.value, err.value), (2, 0))
            self.assertEqual((dest / "a.txt").read_bytes(), b"alpha")
            self.assertFalse((dest / "b.txt").exists())
            self.assertFalse((dest / "link.txt").exists())

            dest_one = self.work / "selected_one"
            one = (C.c_size_t * 1)(1)
            self.assertEqual(
                self.lib.mlib7z_extract_indices(handle, one, 1, utf8(dest_one), C.byref(ext_opts), C.byref(ok), C.byref(err)),
                LIB7Z_OK,
            )
            self.assertEqual((ok.value, err.value), (1, 0))
            self.assertEqual((dest_one / "b.txt").read_bytes(), b"beta")
            self.assertFalse((dest_one / "a.txt").exists())

            (dest / "a.txt").write_bytes(b"existing")
            ext_opts.overwrite_policy = OVERWRITE_SKIP
            self.assertEqual(self.lib.mlib7z_extract_all_with_options(handle, utf8(dest), C.byref(ext_opts)), LIB7Z_OK)
            self.assertEqual((dest / "a.txt").read_bytes(), b"existing")

            ext_opts.overwrite_policy = OVERWRITE_RENAME_OUTPUT
            self.assertEqual(self.lib.mlib7z_extract_all_with_options(handle, utf8(dest), C.byref(ext_opts)), LIB7Z_OK)
            self.assertEqual((dest / "a.txt").read_bytes(), b"existing")
            self.assertEqual((dest / "a_1.txt").read_bytes(), b"alpha")

            ext_opts.overwrite_policy = OVERWRITE_RENAME_EXISTING
            self.assertEqual(self.lib.mlib7z_extract_all_with_options(handle, utf8(dest), C.byref(ext_opts)), LIB7Z_OK)
            self.assertEqual((dest / "a.txt").read_bytes(), b"alpha")
            self.assertEqual((dest / "a_2.txt").read_bytes(), b"existing")

            single_out = self.work / "single_b.txt"
            self.assertEqual(self.lib.mlib7z_extract_item_to_file(handle, 1, utf8(single_out), None), LIB7Z_OK)
            self.assertEqual(single_out.read_bytes(), b"beta")

        with self.opened(ENCRYPTION / "data-only.7z") as handle:
            index = next(i for i, info in enumerate(self.items(handle)) if info.name == b"payload.txt")
            idx_c = C.c_size_t(index)
            self.assertEqual(self.lib.mlib7z_test(handle, C.byref(idx_c), 1, None, None), PASSWORD_REQUIRED)
            self.assertEqual(self.lib.mlib7z_unlock(handle, b"wrong"), LIB7Z_OK)
            self.assertEqual(self.lib.mlib7z_test(handle, C.byref(idx_c), 1, None, None), WRONG_PASSWORD)
            self.assertEqual(self.lib.mlib7z_unlock(handle, b"secret"), LIB7Z_OK)
            ok, err = C.c_size_t(), C.c_size_t()
            self.assertEqual(self.lib.mlib7z_test(handle, None, 0, C.byref(ok), C.byref(err)), LIB7Z_OK)
            self.assertEqual((ok.value, err.value), (3, 0))

        bad_tar = self.work / "garbage.tar"
        bad_tar.write_bytes(b"\xff" * 1024)
        bad_handle = Handle()
        self.assertNotEqual(self.lib.mlib7z_open_file(utf8(bad_tar), None, C.byref(bad_handle)), LIB7Z_OK)
        self.assertFalse(bad_handle.value)


def stream_worker(library, mode, source, target):
    """Isolate native memory peaks; disk extraction and hashing avoid whole-file Python buffers."""
    case = PythonBindingTests()
    case.lib = load_library(library)
    sources = sorted(source.iterdir())
    memory = peak_memory_reader()
    start = memory()
    queue_growth = 0
    if mode == "writer":
        writer = Handle()
        try:
            case.assertEqual(case.lib.lib7z_writer_create(C.byref(writer), utf8(target), b"tar"), LIB7Z_OK)
            for path in sources:
                case.assertEqual(case.lib.lib7z_writer_add_file(writer, utf8(path.name), utf8(path)), LIB7Z_OK)
            queue_growth = memory() - start
            case.assertEqual(case.lib.lib7z_writer_finish(writer), LIB7Z_OK)
        finally:
            case.lib.lib7z_writer_close(writer)
    elif mode == "facade":
        case.create(target, sources)
    else:
        raise ValueError(f"Unknown stream worker: {mode}")
    write_growth = memory() - start
    with case.opened(target) as handle:
        case.assertEqual(case.count(handle), len(sources))
        for info in case.items(handle):
            case.assertEqual(info.size, (source / info.name.decode("utf-8")).stat().st_size)
        destination = target.parent / (mode + "-extracted")
        case.assertEqual(case.lib.mlib7z_extract_all(handle, utf8(destination)), LIB7Z_OK)
    print(json.dumps({"queue_growth": queue_growth, "write_growth": write_growth,
                      "total_growth": memory() - start}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", help="Exact shared library to test")
    parser.add_argument("--stream-worker", nargs=3, metavar=("MODE", "SOURCE", "OUTPUT"), help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    PythonBindingTests.library_path = find_library(arguments.library)
    if arguments.stream_worker:
        mode, source, target = arguments.stream_worker
        stream_worker(PythonBindingTests.library_path, mode, Path(source), Path(target))
    else:
        unittest.main(argv=[sys.argv[0]], verbosity=2)
