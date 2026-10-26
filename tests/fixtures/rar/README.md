# Independent RAR fixtures

Generated with the local **RAR 6.24 x64** command-line tool under `archive/2026-10-23-f6/tools/rar624/`. The tool was extracted from the vendor's [WinRAR 6.24 package](https://www.win-rar.com/fileadmin/winrar-versions/winrar-x64-624.exe); no system installation was performed. Its executable and package fingerprints are retained with the archive provenance. RAR is used only as an external generator; no encoder or external RAR runtime is linked to Mlib7z.

`generate.py` defines every original byte: branch instruction patterns, seeded random / repetitive data, identical contents at different paths, Unicode names, empty files and empty directories. File mtime is Unix time 1600000000; archive timestamps / salt / IV and directory metadata may vary on regeneration. `manifest.json` records encoded hashes and every expected output path / size / SHA-256, compiler options and test passwords.

21 cases cover RAR4 containers (RAR3 decoding) and RAR5: stored, ordinary / solid compressed data, data encryption / encrypted headers, long passwords, forced PPMd / E8 / Delta / Audio and BLAKE2sp, including encrypted BLAKE2sp. Both bundled reference 7-Zip and Mlib7z must extract all expected files exactly, create empty directories and restore mtime. Tests assert actual PPMd stream presence and reference compression / solid declarations.

Regenerate from the workspace root:

```powershell
python -B 7z2601-src/test/fixtures/rar/generate.py archive/2026-10-23-f6/tools/rar624/Rar.exe
```

Runtime tests do not need RAR. Passwords in this manifest are public fixture inputs. Mutations test missing / wrong passwords, header CRC, truncated input, data CRC and malformed fields after repairing the outer header CRC. A native test covers persistent Reader reuse, changed-password key invalidation, invalid arguments and selected extraction from a solid archive.

This stage does not establish RAR multi-volume / SFX, old RAR1 / RAR2 methods, RAR7, arbitrary VM programs, links / service records or every metadata combination. Current Readers / codecs buffer resources and solid history; large input resource limits still require work. RAR writing remains outside the reference library's capabilities and is not added.
