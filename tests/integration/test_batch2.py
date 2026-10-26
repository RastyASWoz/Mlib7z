#!/usr/bin/env python3
"""Batch 2 format verification tests — 10 target formats against reference 7z.exe."""
import subprocess, tempfile, os, hashlib, sys, stat
from pathlib import Path

from _paths import require_cli, require_reference

REF_7Z = require_reference()
NEW_7Z = require_cli()

PASS, FAIL, SKIP = 0, 0, 0

def check(name, condition, detail=""):
    global PASS, FAIL
    if condition:
        PASS += 1; print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""))
    else:
        FAIL += 1; print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))

def skip(name, reason):
    global SKIP; SKIP += 1; print(f"  [SKIP] {name} — {reason}")

def run7z(binary, *args, timeout=60):
    try:
        r = subprocess.run([str(binary)] + list(args), capture_output=True,
                           timeout=timeout, encoding="utf-8", errors="replace")
        return r.stdout, r.stderr, r.returncode
    except subprocess.TimeoutExpired:
        return "", "TIMEOUT", -1
    except FileNotFoundError:
        return "", "NOT FOUND", -1

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def make_testdata(tdp, name="test.txt", content=None, mb=0):
    """Create test data file(s)."""
    if content is None:
        content = f"Hello from {name}\nThis is test content for format verification.\n"
    (tdp / name).write_text(content)
    if mb:
        big = tdp / f"large_{name}"
        with open(str(big), "w") as f:
            for i in range(mb * 200):
                f.write(f"Line {i}: The quick brown fox jumps over the lazy dog. "
                        f"This is compressible test data for format verification.\n")


def test_format_7z():
    print("\n=== Format: 7z ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp)
        make_testdata(tdp, "second.txt", "Second file content with some repetition. " * 10)
        arch = tdp / "test.7z"
        o, e, rc = run7z(REF_7Z, "a", "-mx=5", str(arch),
                         str(tdp / "test.txt"), str(tdp / "second.txt"), timeout=30)
        if rc != 0: skip("ref creates .7z", f"rc={rc}"); return
        check("ref creates .7z", arch.stat().st_size > 0)

        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .7z", rc == 0, f"size={arch.stat().st_size}")

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .7z", rc == 0)
        if out_d.exists():
            files = list(out_d.iterdir())
            check("extracted files exist", len(files) >= 2, f"found {len(files)} files")
            for f in files:
                check(f"extracted {f.name}", f.stat().st_size > 0, f"{f.stat().st_size} bytes")


def test_format_zip():
    print("\n=== Format: Zip ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp)
        make_testdata(tdp, "second.txt", "Second file " * 50)
        arch = tdp / "test.zip"
        o, e, rc = run7z(REF_7Z, "a", "-tzip", "-mx=5", str(arch),
                         str(tdp / "test.txt"), str(tdp / "second.txt"), timeout=30)
        if rc != 0: skip("ref creates .zip", f"rc={rc}"); return
        check("ref creates .zip", arch.stat().st_size > 0)

        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .zip", rc == 0)

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .zip", rc == 0)
        if out_d.exists():
            files = list(out_d.iterdir())
            check("extracted files exist", len(files) >= 2, f"{len(files)} files")


def test_format_tar():
    print("\n=== Format: Tar ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp)
        make_testdata(tdp, "second.txt", "Second\n")
        arch = tdp / "test.tar"
        o, e, rc = run7z(REF_7Z, "a", "-ttar", str(arch),
                         str(tdp / "test.txt"), str(tdp / "second.txt"), timeout=30)
        if rc != 0: skip("ref creates .tar", f"rc={rc}"); return
        check("ref creates .tar", arch.stat().st_size > 0)

        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .tar", rc == 0)

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .tar", rc == 0)
        files = list(out_d.iterdir()) if out_d.exists() else []
        check("extracted files exist", len(files) >= 2, f"{len(files)} files")


def test_format_gz():
    print("\n=== Format: GZip ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp, "data.txt")
        arch = tdp / "test.gz"
        # Gz is single-stream; compress a single file
        o, e, rc = run7z(REF_7Z, "a", "-tgzip", "-mx=5", str(arch),
                         str(tdp / "data.txt"), timeout=30)
        if rc != 0: skip("ref creates .gz", f"rc={rc}"); return
        check("ref creates .gz", arch.stat().st_size > 0)

        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .gz", rc == 0)

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .gz", rc == 0)
        extracted = out_d / "data.txt" if out_d.exists() else Path("")
        if extracted.exists():
            orig_hash = sha256(tdp / "data.txt")
            ext_hash = sha256(extracted)
            check("gz content matches", orig_hash == ext_hash)


def test_format_xz():
    print("\n=== Format: XZ ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp, "data.txt")
        arch = tdp / "test.xz"
        o, e, rc = run7z(REF_7Z, "a", "-txz", "-mx=5", str(arch),
                         str(tdp / "data.txt"), timeout=30)
        if rc != 0: skip("ref creates .xz", f"rc={rc}"); return
        check("ref creates .xz", arch.stat().st_size > 0)

        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .xz", rc == 0)

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .xz", rc == 0)
        extracted = out_d / "data.txt" if out_d.exists() else Path("")
        if extracted.exists():
            orig_hash = sha256(tdp / "data.txt")
            ext_hash = sha256(extracted)
            check("xz content matches", orig_hash == ext_hash)


def test_format_bz2():
    print("\n=== Format: BZip2 ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp, "data.txt")
        arch = tdp / "test.bz2"
        o, e, rc = run7z(REF_7Z, "a", "-tbzip2", "-mx=5", str(arch),
                         str(tdp / "data.txt"), timeout=30)
        if rc != 0: skip("ref creates .bz2", f"rc={rc}"); return
        check("ref creates .bz2", arch.stat().st_size > 0)

        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .bz2", rc == 0, f"size={arch.stat().st_size}")

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .bz2", rc == 0)
        extracted = out_d / "data.txt" if out_d.exists() else Path("")
        if extracted.exists():
            orig_hash = sha256(tdp / "data.txt")
            ext_hash = sha256(extracted)
            check("bz2 content matches", orig_hash == ext_hash)


def test_format_zstd():
    print("\n=== Format: Zstd ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp, "data.txt")
        # Try standalone zstd via 7z
        arch = tdp / "test.zst"
        o, e, rc = run7z(REF_7Z, "a", "-tzstd", "-mx=3", str(arch),
                         str(tdp / "data.txt"), timeout=30)
        if rc != 0:
            # Try as 7z with zstd codec
            arch7z = tdp / "test.zst.7z"
            o, e, rc = run7z(REF_7Z, "a", "-m0=zstd", str(arch7z),
                             str(tdp / "data.txt"), timeout=30)
            if rc != 0:
                skip("ref creates .zst", "ref 7z may not have zstd codec")
                return
            else:
                # Use the 7z-with-zstd archive
                check("ref creates .zst (in 7z container)", arch7z.stat().st_size > 0)
                o, e, rc = run7z(NEW_7Z, "l", str(arch7z))
                check("new lists .zst (7z)", rc == 0)
                out_d = tdp / "out"; out_d.mkdir()
                o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch7z), timeout=30)
                check("new extracts .zst (7z)", rc == 0)
                return

        check("ref creates .zst", arch.stat().st_size > 0)
        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .zst", rc == 0)

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .zst", rc == 0)
        extracted = out_d / "data.txt" if out_d.exists() else Path("")
        if extracted.exists():
            orig_hash = sha256(tdp / "data.txt")
            ext_hash = sha256(extracted)
            check("zst content matches", orig_hash == ext_hash)


def test_format_ar():
    print("\n=== Format: Ar ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp, "alpha.txt")
        make_testdata(tdp, "beta.txt", "Beta content\n")
        arch = tdp / "test.a"
        o, e, rc = run7z(REF_7Z, "a", "-tar", str(arch),
                         str(tdp / "alpha.txt"), str(tdp / "beta.txt"), timeout=30)
        if rc != 0:
            skip("ref creates .a", f"rc={rc} — ref 7z may not support ar creation")
            return
        check("ref creates .a", arch.stat().st_size > 0)
        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .a", rc == 0)

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .a", rc == 0)
        files = list(out_d.iterdir()) if out_d.exists() else []
        check("extracted files exist", len(files) >= 2, f"{len(files)} files")


def test_format_cpio():
    print("\n=== Format: Cpio ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp, "hello.txt")
        make_testdata(tdp, "world.txt", "World\n")
        arch = tdp / "test.cpio"
        o, e, rc = run7z(REF_7Z, "a", "-tcpio", str(arch),
                         str(tdp / "hello.txt"), str(tdp / "world.txt"), timeout=30)
        if rc != 0:
            skip("ref creates .cpio", f"rc={rc} — ref 7z may not support cpio creation")
            return
        check("ref creates .cpio", arch.stat().st_size > 0)
        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .cpio", rc == 0)

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .cpio", rc == 0)
        files = list(out_d.iterdir()) if out_d.exists() else []
        check("extracted files exist", len(files) >= 2, f"{len(files)} files")


def test_format_lzh():
    print("\n=== Format: Lzh ===")
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        make_testdata(tdp, "file.txt")
        arch = tdp / "test.lzh"
        o, e, rc = run7z(REF_7Z, "a", "-tlzh", str(arch),
                         str(tdp / "file.txt"), timeout=30)
        if rc != 0:
            skip("ref creates .lzh", f"rc={rc}")
            return
        check("ref creates .lzh", arch.stat().st_size > 0)
        o, e, rc = run7z(NEW_7Z, "l", str(arch))
        check("new lists .lzh", rc == 0)

        out_d = tdp / "out"; out_d.mkdir()
        o, e, rc = run7z(NEW_7Z, "x", f"-o{out_d}", "-y", str(arch), timeout=30)
        check("new extracts .lzh", rc == 0)
        extracted = out_d / "file.txt" if out_d.exists() else Path("")
        if extracted.exists():
            orig_hash = sha256(tdp / "file.txt")
            ext_hash = sha256(extracted)
            check("lzh content matches", orig_hash == ext_hash)


if __name__ == "__main__":
    print("=" * 60)
    print("lib7z Batch 2 Format Verification Tests (10 formats)")
    print("=" * 60)
    print(f"Ref: {REF_7Z} ({'exists' if REF_7Z.exists() else 'NOT FOUND'})")
    print(f"New: {NEW_7Z} ({'exists' if NEW_7Z.exists() else 'NOT FOUND'})")
    if not REF_7Z.exists():
        print("\n  [SKIP ALL] Reference 7z.exe not found")
        sys.exit(0)

    test_format_7z()
    test_format_zip()
    test_format_tar()
    test_format_gz()
    test_format_xz()
    test_format_bz2()
    test_format_zstd()
    test_format_ar()
    test_format_cpio()
    test_format_lzh()

    print("\n" + "=" * 60)
    total = PASS + FAIL + SKIP
    print(f"Results: {PASS} pass, {FAIL} fail, {SKIP} skip ({total} total)")
    if FAIL > 0:
        print(f"\n{FAIL} TEST(S) FAILED")
        sys.exit(1)
    else:
        print("All tests passed!")
        sys.exit(0)
