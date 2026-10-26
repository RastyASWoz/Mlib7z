#!/usr/bin/env python3
"""Exercise the shared C ABI from Python, verifying real archive contents."""
import argparse
import ctypes as C
import io
import tarfile
import tempfile
from pathlib import Path
from _paths import require_library

if not __debug__:
    raise RuntimeError("Run C ABI checks without Python -O so assertions execute")

OK, INVALID_ARG, ABORTED = 0, 5, 10
ALL_ITEMS = 0xFFFFFFFF
Handle = C.c_void_p
ExtractCallback = C.CFUNCTYPE(C.c_int, C.c_char_p, C.POINTER(C.c_uint8), C.c_size_t, C.c_void_p)
FormatCallback = C.CFUNCTYPE(None, C.c_char_p, C.c_char_p, C.c_void_p)
CodecCallback = C.CFUNCTYPE(None, C.c_char_p, C.c_uint32, C.c_int, C.c_void_p)


def load_library(path):
    lib = C.CDLL(str(require_library(path)))
    signatures = {
        "init": (C.c_int32, []),
        "cleanup": (None, []),
        "error_string": (C.c_char_p, [C.c_int32]),
        "reader_open_file": (C.c_int32, [C.POINTER(Handle), C.c_char_p]),
        "reader_open_memory": (C.c_int32, [C.POINTER(Handle), C.c_void_p, C.c_size_t]),
        "reader_close": (None, [Handle]),
        "reader_num_items": (C.c_uint32, [Handle]),
        "reader_item_name": (C.c_int32, [Handle, C.c_uint32, C.c_void_p, C.POINTER(C.c_size_t)]),
        "reader_item_size": (C.c_int32, [Handle, C.c_uint32, C.POINTER(C.c_uint64)]),
        "reader_extract": (C.c_int32, [Handle, C.POINTER(C.c_uint32), C.c_uint32, ExtractCallback, C.c_void_p]),
        "writer_create": (C.c_int32, [C.POINTER(Handle), C.c_char_p, C.c_char_p]),
        "writer_add_data": (C.c_int32, [Handle, C.c_char_p, C.c_void_p, C.c_size_t, C.c_int]),
        "writer_add_file": (C.c_int32, [Handle, C.c_char_p, C.c_char_p]),
        "writer_finish": (C.c_int32, [Handle]),
        "writer_close": (None, [Handle]),
        "list_formats": (None, [FormatCallback, C.c_void_p]),
        "list_codecs": (None, [CodecCallback, C.c_void_p]),
    }
    for name, (restype, argtypes) in signatures.items():
        function = getattr(lib, "lib7z_" + name)
        function.restype, function.argtypes = restype, argtypes
    return lib


def make_tar(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in entries.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return output.getvalue()


def extract(lib, reader):
    result, calls = {}, []

    @ExtractCallback
    def collect(name, data, size, _userdata):
        calls.append(name)
        result[name.decode("utf-8")] = C.string_at(data, size) if size else b""
        return 0

    assert lib.lib7z_reader_extract(reader, None, ALL_ITEMS, collect, None) == OK
    assert len(calls) == lib.lib7z_reader_num_items(reader), "Missing or duplicate callbacks"
    return result


def test_registry(lib):
    formats, codecs = [], []

    @FormatCallback
    def format_callback(name, _extensions, _userdata):
        formats.append(name)

    @CodecCallback
    def codec_callback(name, _method, _encoder, _userdata):
        codecs.append(name)

    assert lib.lib7z_init() == OK
    assert lib.lib7z_error_string(OK)
    lib.lib7z_list_formats(format_callback, None)
    lib.lib7z_list_codecs(codec_callback, None)
    assert b"Tar" in formats and b"Zip" in formats, formats
    assert b"LZMA" in codecs, codecs


def test_tar_memory(lib):
    expected = {"payload.bin": bytes(range(256)) * 300, "empty.txt": b""}
    archive = make_tar(expected)  # Keep memory alive until the reader is closed.
    reader = Handle()
    assert lib.lib7z_reader_open_memory(C.byref(reader), archive, len(archive)) == OK
    try:
        assert lib.lib7z_reader_num_items(reader) == 2
        name, capacity = C.create_string_buffer(256), C.c_size_t(256)
        assert lib.lib7z_reader_item_name(reader, 0, name, C.byref(capacity)) == OK
        assert name.value == b"payload.bin"
        size = C.c_uint64()
        assert lib.lib7z_reader_item_size(reader, 0, C.byref(size)) == OK
        assert size.value == len(expected["payload.bin"])
        assert extract(lib, reader) == expected
    finally:
        lib.lib7z_reader_close(reader)


def test_tar_file(lib):
    expected = {"reference.txt": b"Created with Python's tarfile\n"}
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "reference.tar"
        path.write_bytes(make_tar(expected))
        reader = Handle()
        assert lib.lib7z_reader_open_file(C.byref(reader), str(path).encode("utf-8")) == OK
        try:
            assert extract(lib, reader) == expected
        finally:
            lib.lib7z_reader_close(reader)


def test_writer_roundtrip(lib):
    expected = {"文件.bin": bytes(range(256)) * 5000, "empty.txt": b"", "disk.txt": b"from disk\x00\xff"}
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "written.tar"
        source = Path(temporary) / "input.bin"
        source.write_bytes(expected["disk.txt"])
        writer = Handle()
        assert lib.lib7z_writer_create(C.byref(writer), str(path).encode("utf-8"), b"tar") == OK
        try:
            for name in ("文件.bin", "empty.txt"):
                payload = expected[name]
                assert lib.lib7z_writer_add_data(writer, name.encode("utf-8"), payload or None, len(payload), 0) == OK
            assert lib.lib7z_writer_add_file(writer, b"disk.txt", str(source).encode("utf-8")) == OK
            assert lib.lib7z_writer_finish(writer) == OK
            assert lib.lib7z_writer_finish(writer) == INVALID_ARG
        finally:
            lib.lib7z_writer_close(writer)

        # Independent decoder verifies paths and bytes, so matching bugs in
        # our own reader and writer cannot hide incorrect output.
        with tarfile.open(path, "r:") as archive:
            actual = {item.name: archive.extractfile(item).read() for item in archive}
        assert actual == expected
        reader = Handle()
        assert lib.lib7z_reader_open_file(C.byref(reader), str(path).encode("utf-8")) == OK
        try:
            assert extract(lib, reader) == expected
        finally:
            lib.lib7z_reader_close(reader)


def test_extract_errors(lib):
    archive = make_tar({"first": b"one", "second": b"two"})
    reader, calls = Handle(), []

    @ExtractCallback
    def abort(name, _data, _size, _userdata):
        calls.append(name)
        return 1

    assert lib.lib7z_reader_open_memory(C.byref(reader), archive, len(archive)) == OK
    try:
        assert lib.lib7z_reader_extract(reader, None, 1, abort, None) == INVALID_ARG
        invalid = C.c_uint32(99)
        assert lib.lib7z_reader_extract(reader, C.byref(invalid), 1, abort, None) == INVALID_ARG
        assert not calls
        assert lib.lib7z_reader_extract(reader, None, ALL_ITEMS, abort, None) == ABORTED
        assert calls == [b"first"]
    finally:
        lib.lib7z_reader_close(reader)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, help="Exact shared library to test; missing files fail")
    args = parser.parse_args()
    path = require_library(args.library)
    print(f"Mlib7z C ABI library: {path}")
    lib = load_library(path)
    tests = [test_registry, test_tar_memory, test_tar_file, test_writer_roundtrip, test_extract_errors]
    try:
        for test in tests:
            test(lib)
            print(f"  {test.__name__} PASSED")
    finally:
        lib.lib7z_cleanup()
    print(f"All {len(tests)} Python C ABI checks passed")


if __name__ == "__main__":
    main()
