# Current encoder compatibility fixtures

Six archives produced from owned content by RAR 7.23, extracted from the vendor package at `https://www.rarlab.com/rar/winrar-x64-723.exe`. The local generator and license files are in `archive/2026-10-23-f8/tools/rar723/`; hashes are recorded in the manifest and archive provenance. It is not a linked or runtime test dependency.

Cases cover ordinary / solid, encrypted contents / headers, BLAKE2sp and stored data, with repeated seeded random bytes, branch instructions, Unicode names and empty items. Every output path / size / SHA-256 and every encoded archive hash is in `manifest.json`. Both reference 7-Zip and Mlib7z extract exactly that tree; truncated inputs and wrong passwords fail.

**These are v6-compatible streams produced by a newer encoder.** Tests assert the real reference method declaration. They do not establish RAR7's extended distance alphabet or dictionaries above 4 GiB. The generator can reduce dictionaries for small inputs; its version or requested size is not a coverage oracle.

```powershell
python -B 7z2601-src/test/fixtures/rar-modern/generate.py archive/2026-10-23-f8/tools/rar723/Rar.exe
```
