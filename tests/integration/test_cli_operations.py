#!/usr/bin/env python3
"""Mutation and option semantics, including original-archive preservation."""
import hashlib
import os
import subprocess
import re
import zipfile
import unittest
from pathlib import Path
import test_comprehensive as base
from _functional import diagnostics, run, tree

NEW, REF = base.NEW, base.REF


class CliOperations(unittest.TestCase):
    def test_7z_method_and_non_solid_writer_options(self):
        (self.source/'payload.bin').write_bytes(b'common compressible data\n'*4000)
        (self.source/'second.bin').write_bytes(bytes(range(256))*170)
        (self.source/'empty.txt').write_bytes(b'');(self.source/'空目录').mkdir()
        for method in ('Copy','LZMA2','LZMA'):
            with self.subTest(method=method):
                archive=self.pack(NEW,'7z',f'-m0={method}','-ms=off',name='options-'+method,files=['.'])
                listing=self.successful(REF,'l','-slt',archive).stdout
                methods={m.strip() for m in re.findall(r'^Method = (.+)',listing,re.M)}
                self.assertTrue(methods and all(m.startswith(method) for m in methods),listing)
                self.assertIn('Solid = -',listing);self.assertIn('Blocks = 2',listing)
                for label,binary in (('new',NEW),('ref',REF)):
                    self.assertEqual(self.unpack(binary,archive,self.root/(method+label)),tree(self.source));self.successful(binary,'t',archive)
        archive=self.pack(NEW,'7z','-m0=Copy','-ms=on',name='options-solid',files=['.'])
        self.assertIn('Solid = +',self.successful(REF,'l','-slt',archive).stdout)
        for method in ('Copy','LZMA2'):
            archive=self.pack(NEW,'7z',f'-m0={method}','-ms=off','-ppass123','-mhe=on',name='encrypted-'+method,files=['.'])
            self.assertNotEqual(run(REF,'l','-pwrong',archive).returncode,0)
            listing=self.successful(REF,'l','-slt','-ppass123',archive).stdout;self.assertIn('Solid = -',listing);self.assertIn('Blocks = 2',listing)
            for label,binary in (('new',NEW),('ref',REF)):
                self.assertEqual(self.unpack(binary,archive,self.root/('encrypted-'+method+label),'-ppass123'),tree(self.source))

    def test_zip_store_and_zero_level_writer_options(self):
        (self.source/'payload.bin').write_bytes(b'normal ZIP payload\n'*6000)
        (self.source/'empty.txt').write_bytes(b'');(self.source/'directory').mkdir()
        for index,switch in enumerate(('-mm=Copy','-mm=Store','-mx=0','-mm=Deflate')):
            with self.subTest(switch=switch):
                archive=self.pack(NEW,'zip',switch,name='store-'+str(index),files=['.'])
                with zipfile.ZipFile(archive) as reader:
                    for item in reader.infolist():
                        wanted=zipfile.ZIP_DEFLATED if switch=='-mm=Deflate' and not item.is_dir() else zipfile.ZIP_STORED
                        self.assertEqual(item.compress_type,wanted)
                        if not item.is_dir():self.assertEqual(reader.read(item),(self.source/item.filename).read_bytes())
                self.assertEqual(self.unpack(REF,archive,self.root/('store-'+str(index))),tree(self.source))

    def test_zipcrypto_writer_interoperability_and_updates(self):
        (self.source/'payload.bin').write_bytes(b'ZipCrypto common bytes\n'*3000)
        (self.source/'empty.txt').write_bytes(b'');(self.source/'directory').mkdir()
        for method in ('Copy','Deflate'):
            archive=self.pack(NEW,'zip',f'-mm={method}','-mem=ZipCrypto','-ppass123',name='traditional-'+method,files=['.'])
            with zipfile.ZipFile(archive) as reader:
                for item in reader.infolist():
                    if item.is_dir():continue
                    self.assertTrue(item.flag_bits&1);self.assertEqual(item.compress_type,0 if method=='Copy' else 8)
                    self.assertEqual(reader.read(item,pwd=b'pass123'),(self.source/item.filename).read_bytes())
            self.assertIn('ZipCrypto',self.successful(REF,'l','-slt',archive).stdout)
            for label,binary in (('new',NEW),('ref',REF)):
                self.assertEqual(self.unpack(binary,archive,self.root/(method+'-crypto-'+label),'-ppass123'),tree(self.source));self.successful(binary,'t','-ppass123',archive)
                self.assertNotEqual(run(binary,'t','-pwrong',archive).returncode,0)
            (self.source/'new.txt').write_bytes(b'new member')
            self.successful(NEW,'a','-tZip','-mem=ZipCrypto','-ppass123',archive,'new.txt',cwd=self.source)
            self.assertIn('ZipCrypto',self.successful(REF,'l','-slt',archive).stdout)
            self.assertEqual(self.unpack(REF,archive,self.root/(method+'-updated'),'-ppass123'),tree(self.source))
        # Default AES and an explicit AES request remain supported.
        aes=self.pack(NEW,'zip','-mm=Copy','-mem=AES256','-ppass123',name='explicit-aes',files=['.'])
        self.assertIn('AES-256',self.successful(REF,'l','-slt',aes).stdout)
        self.assertEqual(self.unpack(REF,aes,self.root/'aes-ref','-ppass123'),tree(self.source))

    def test_invalid_writer_options_fail_without_mutating_archives(self):
        for fmt,options in (('7z',['-m0=unavailable']),('7z',['-ms=maybe']),('7z',['-m1=LZMA2']),('7z',['-mx=bad']),('7z',['-mx=10']),('7z',['-mem=ZipCrypto']),('zip',['-mm=unavailable']),('zip',['-mem=AES128']),('zip',['-ms=off'])):
            with self.subTest(fmt=fmt,options=options):
                archive=self.pack(REF,fmt,name='invalid-'+fmt);before=archive.read_bytes()
                result=run(NEW,'a',*options,archive,'payload.bin',cwd=self.source)
                self.assertNotEqual(result.returncode,0,diagnostics(result));self.assertEqual(archive.read_bytes(),before)
        target=self.root/'missing-password.zip';result=run(NEW,'a','-tZip','-mem=ZipCrypto',target,self.source/'payload.bin')
        self.assertNotEqual(result.returncode,0,diagnostics(result));self.assertFalse(target.exists())

    def test_stdout_binary_common_formats_and_no_output_files(self):
        payload=b'\x00\xff\r\n\n'+bytes(range(256))*800
        (self.source/'payload.bin').write_bytes(payload)
        for fmt in ('7z','zip','tar','gz','bz2','xz'):
            with self.subTest(fmt=fmt):
                archive=self.pack(REF,fmt,name='stdout-'+fmt);out=self.root/('must-not-exist-'+fmt)
                result=subprocess.run([str(NEW),'x','-so',f'-o{out}',str(archive)],cwd=self.source,capture_output=True)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'));self.assertEqual(result.stdout,payload);self.assertFalse(out.exists())
                self.assertEqual(set(p.name for p in self.source.iterdir()),{'payload.bin'})

    def test_stdout_selection_and_concatenated_files(self):
        (self.source/'first.bin').write_bytes(b'first\x00\n');(self.source/'second.bin').write_bytes(b'second\xff\r\n')
        archive=self.pack(REF,'zip',name='stdout-select',files=['first.bin','second.bin'])
        for command in ('x','e'):
            result=subprocess.run([str(NEW),command,'-so',str(archive),'second.bin'],cwd=self.source,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'));self.assertEqual(result.stdout,b'second\xff\r\n')
        result=subprocess.run([str(NEW),'x','-so',str(archive),'first.bin','second.bin'],cwd=self.source,capture_output=True)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'));self.assertEqual(result.stdout,b'first\x00\nsecond\xff\r\n')

    def test_stdout_unsupported_usage_does_not_create_archive(self):
        archive=self.root/'must-not-create.zip'
        result=run(NEW,'a','-so',archive,self.source/'payload.bin')
        self.assertNotEqual(result.returncode,0,diagnostics(result));self.assertFalse(archive.exists())

    setUp = base.FunctionalTests.setUp
    successful = base.FunctionalTests.successful
    pack = base.FunctionalTests.pack
    unpack = base.FunctionalTests.unpack

    def fixture(self):
        self.files = {"payload.bin": self.payload, "nested/keep.txt": b"keep", "nested/remove.txt": b"remove",
                      "other/keep.txt": b"different", "empty.txt": b""}
        for name, data in self.files.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        (self.source / "empty-dir").mkdir()

    def contents(self, archive, name):
        directory = self.root / name
        self.unpack(REF, archive, directory)
        return {p.relative_to(directory).as_posix(): p.read_bytes() for p in directory.rglob("*") if p.is_file()}

    def test_delete_preserves_paths_and_directories(self):
        self.fixture()
        for fmt in ("7z", "zip", "tar"):
            with self.subTest(format=fmt):
                archive = self.pack(REF, fmt, name=f"delete-{fmt}", files=["."])
                self.successful(NEW, "d", archive, "nested/remove.txt")
                expected = {k: v for k, v in self.files.items() if k != "nested/remove.txt"}
                self.assertEqual(self.contents(archive, f"deleted-{fmt}"), expected)
                self.assertTrue((self.root / f"deleted-{fmt}" / "empty-dir").is_dir())
                self.assertFalse(Path(str(archive) + ".tmpdir").exists())

    def test_rename_file_and_directory(self):
        self.fixture()
        for fmt in ("7z", "zip", "tar"):
            with self.subTest(format=fmt):
                archive = self.pack(REF, fmt, name=f"rename-{fmt}", files=["."])
                self.successful(NEW, "rn", archive, "nested", "目录😀", "empty.txt", "空.txt")
                expected = {k.replace("nested/", "目录😀/") if k.startswith("nested/") else
                            ("空.txt" if k == "empty.txt" else k): v for k, v in self.files.items()}
                self.assertEqual(self.contents(archive, f"renamed-{fmt}"), expected)

    def test_failed_mutation_preserves_original(self):
        self.fixture()
        for index, args in enumerate((("rn", "nested/keep.txt", "../escape.txt"),
                     ("rn", "nested/keep.txt", "other/keep.txt"),
                     ("rn", "nested", "renamed", "unpaired"),
                     ("a", "missing-file.txt"))):
            with self.subTest(args=args):
                archive = self.pack(REF, "7z", name="unchanged-" + str(index), files=["."])
                before = hashlib.sha256(archive.read_bytes()).digest()
                result = run(NEW, args[0], archive, *args[1:], cwd=self.source)
                self.assertNotEqual(result.returncode, 0, diagnostics(result))
                self.assertEqual(hashlib.sha256(archive.read_bytes()).digest(), before)

    def test_add_updates_existing_archive(self):
        self.fixture()
        for fmt in ("7z", "zip", "tar"):
            with self.subTest(format=fmt):
                archive = self.pack(REF, fmt, name=f"update-{fmt}", files=["."])
                (self.source / "nested/keep.txt").write_bytes(b"updated")
                (self.source / "new.txt").write_bytes(b"new")
                self.successful(NEW, "a", archive, "nested/keep.txt", "new.txt", cwd=self.source)
                expected = dict(self.files, **{"nested/keep.txt": b"updated", "new.txt": b"new"})
                self.assertEqual(self.contents(archive, f"updated-{fmt}"), expected)

    def test_write_command_validation_and_exit_codes(self):
        archive = self.pack(REF, "zip")
        before = archive.read_bytes()
        for command in ("a", "d", "rn"):
            for arguments in ((), (archive,)):
                with self.subTest(command=command, arguments=arguments):
                    result = run(NEW, command, *arguments, cwd=self.source)
                    self.assertEqual(result.returncode, 1, diagnostics(result))
        for command, arguments in (("a", ["missing.txt"]), ("d", ["payload.bin"]),
                                   ("rn", ["payload.bin", "renamed.bin"])):
            result = run(NEW, command, self.root / "missing.zip", *arguments, cwd=self.source)
            self.assertEqual(result.returncode, 1, diagnostics(result))
            result = run(NEW, command, "-tunknown", archive, *arguments, cwd=self.source)
            self.assertEqual(result.returncode, 2, diagnostics(result))
        for arguments in (("payload.bin",), ("payload.bin", "../escape.bin")):
            result = run(NEW, "rn", archive, *arguments)
            self.assertEqual(result.returncode, 1, diagnostics(result))
        self.assertEqual(archive.read_bytes(), before)

    def test_write_input_collection_and_entry_name_normalization(self):
        (self.source / "nested").mkdir()
        (self.source / "a.txt").write_bytes(b"top")
        (self.source / "nested" / "b.txt").write_bytes(b"nested")
        archive = self.source / "inside.zip"
        for _ in range(2):
            result = self.successful(NEW, "a", archive, ".", cwd=self.source)
            self.assertEqual(result.stdout, "Updated archive\n")
            with zipfile.ZipFile(archive) as reader:
                self.assertEqual(set(reader.namelist()), {"payload.bin", "a.txt", "nested/", "nested/b.txt"})
        renamed = self.successful(NEW, "rn", archive, "./nested/", "./renamed/")
        self.assertEqual(renamed.stdout, "Updated archive\n")
        deleted = self.successful(NEW, "d", archive, "./renamed\\b.txt")
        self.assertEqual(deleted.stdout, "Updated archive\n")
        with zipfile.ZipFile(archive) as reader:
            self.assertIn("renamed/", reader.namelist())
            self.assertNotIn("renamed/b.txt", reader.namelist())
        for recursive, expected in (("-r-", {"a.txt"}), ("-r", {"a.txt", "nested/b.txt"})):
            selected = self.root / (recursive + ".zip")
            self.successful(NEW, "a", recursive, selected, "?.txt", cwd=self.source)
            with zipfile.ZipFile(selected) as reader:
                self.assertEqual(set(reader.namelist()), expected)

    def test_delete_all_creates_valid_empty_archive(self):
        for fmt in ("7z", "zip", "tar"):
            with self.subTest(format=fmt):
                archive = self.pack(REF, fmt, name=f"delete-all-{fmt}")
                self.successful(NEW, "d", archive, "*")
                self.successful(NEW, "t", archive)
                self.assertEqual(self.contents(archive, f"delete-all-out-{fmt}"), {})

    def test_encrypted_mutation(self):
        self.fixture()
        for fmt in ("7z", "zip"):
            with self.subTest(format=fmt):
                switches = ["-mhe=on"] if fmt == "7z" else ["-mem=AES256"]
                archive = self.pack(REF, fmt, "-ppass123", *switches, name=f"encrypted-update-{fmt}", files=["."])
                self.successful(NEW, "d", "-ppass123", archive, "nested/remove.txt")
                destination = self.root / f"encrypted-delete-{fmt}"
                self.unpack(REF, archive, destination, "-ppass123")
                self.assertEqual((destination / "nested/keep.txt").read_bytes(), b"keep")
                self.assertFalse((destination / "nested/remove.txt").exists())
                self.assertNotEqual(run(NEW, "t", "-pwrong", archive).returncode, 0)
                if fmt == "7z":
                    self.assertNotEqual(run(REF, "l", "-pwrong", archive).returncode, 0)

    def test_glob_selection_and_input(self):
        self.fixture()
        archive = self.pack(REF, "zip", name="select", files=["."])
        self.successful(NEW, "x", "-y", f"-o{self.root / 'selected'}", archive, "nested/*.txt")
        self.assertEqual(set(tree(self.root / "selected")), {"nested/keep.txt", "nested/remove.txt"})
        created = self.root / "glob.zip"
        self.successful(NEW, "a", created, "nested/*.txt", cwd=self.source)
        self.assertEqual(set(self.contents(created, "glob-out")), {"nested/keep.txt", "nested/remove.txt"})

    def test_overwrite_skip_and_rename(self):
        archive = self.pack(REF, "zip")
        for option in ("-aos", "-aoa", "-aou", "-aot"):
            with self.subTest(option=option):
                directory = self.root / option[1:]
                directory.mkdir()
                (directory / "payload.bin").write_bytes(b"original")
                self.unpack(NEW, archive, directory, option)
                if option == "-aos": self.assertEqual((directory / "payload.bin").read_bytes(), b"original")
                elif option == "-aoa": self.assertEqual((directory / "payload.bin").read_bytes(), self.payload)
                else: self.assertEqual(sorted(p.read_bytes() for p in directory.iterdir()), sorted([b"original", self.payload]))

    def test_hash_all_files_and_missing_error(self):
        second = self.root / "second.bin"
        second.write_bytes(b"second")
        first = self.source / "payload.bin"
        result = self.successful(NEW, "h", "-mm=SHA256", first, second)
        for path in (first, second): self.assertIn(hashlib.sha256(path.read_bytes()).hexdigest(), result.stdout)
        self.assertNotEqual(run(NEW, "h", self.root / "missing").returncode, 0)

    def test_mtime_extract_create_and_update(self):
        stamp = 1_600_000_000
        payload = self.source / "payload.bin"
        os.utime(payload, (stamp, stamp))
        (self.source / "second.txt").write_bytes(b"second")
        for fmt in ("7z", "zip", "tar"):
            with self.subTest(format=fmt):
                archive = self.pack(REF, fmt, name=f"mtime-{fmt}")
                destination = self.root / f"mtime-{fmt}"
                self.unpack(NEW, archive, destination)
                self.assertAlmostEqual((destination / "payload.bin").stat().st_mtime, stamp, delta=2)
                self.successful(NEW, "a", archive, "second.txt", cwd=self.source)
                reference = self.root / f"mtime-updated-{fmt}"
                self.unpack(REF, archive, reference)
                self.assertAlmostEqual((reference / "payload.bin").stat().st_mtime, stamp, delta=2)
                written = self.pack(NEW, fmt, name=f"mtime-written-{fmt}")
                target = self.root / f"mtime-written-{fmt}"
                self.unpack(REF, written, target)
                self.assertAlmostEqual((target / "payload.bin").stat().st_mtime, stamp, delta=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
