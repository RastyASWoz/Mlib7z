# Independent NSIS fixtures

These eight executables were compiled from owned inputs by **NSIS 3.13**, obtained from the [upstream release](https://sourceforge.net/projects/nsis/files/NSIS%203/3.13/nsis-3.13.zip/download). The downloaded ZIP SHA-256 matches the release page: `ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`. Tools and license files are kept in `archive/2026-10-22-f5/tools/`, outside active source and build inputs.

`generate.py` defines all source bytes and scripts. Variants cover copy, zlib / bzip2 / lzma, each compressed method with and without solid mode, plus an alternate solid zlib header. The inputs include branch instructions, seeded random data, high compression ratios, duplicated data, an empty file, nested paths and a Unicode filename. File mtime is Unix time 1600000000. Scripts use `Unicode true`, `CRCCheck force` and static `SetOutPath` / `File` commands. **Tests only list or extract the executables as archives. They never run the installers.**

Every archive and expected output path / size / SHA-256 is in `manifest.json`; the compiler executable hash is recorded too. Seven cases are extracted by both the bundled reference 7-Zip and Mlib7z, then compared to known source hashes. Method and solid declarations are checked in the reference listing.

One case, `zlib-solid.exe`, has a compressed prefix whose fourth byte is `0x80`. Reference 7-Zip 26.01 misidentifies it as a non-solid header length and cannot open it. It remains a positive Mlib7z test. Python's independent zlib decoder and the known source hashes validate its decompressed blocks; the manifest explicitly marks this reference limitation. It is **not counted as reference extraction success**. `zlib-solid-alt.exe` supplies ordinary reference-compatible solid Deflate coverage.

Additional tests insert a larger PE stub and rename the archive, damage CRC / truncate inputs, and corrupt internal structures while recomputing the outer CRC. Normal failure codes 1 / 2 are required; crashes do not count as rejection.

Regenerate from the workspace root:

```powershell
python -B 7z2601-src/test/fixtures/nsis/generate.py archive/2026-10-22-f5/tools/nsis/nsis-3.13/makensis.exe
```

Runtime tests do not require makensis. These fixtures do not establish NSIS 1 / 2, ANSI filename encodings, 64-bit metadata, all script variables / branches, uninstallers, external data blocks or every BCJ combination. Data currently decodes into memory; large archive resource limits remain work for the main TODO.
