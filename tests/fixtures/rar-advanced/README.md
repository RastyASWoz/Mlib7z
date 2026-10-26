# Independent RAR volumes and SFX

Generated from owned inputs by the same archived RAR 6.24 tool used in F6. Runtime tests use only the bundled reference 7-Zip and Mlib7z; no installer is ever executed. `generate.py` creates 13 combinations: RAR4 / RAR5 stored and solid volumes, encrypted data / headers in solid volumes, ordinary / encrypted-header SFX, and RAR4 `.rar` / `.r00` naming.

Every volume's bytes / SHA-256 and the first volume name are recorded in `manifest.json`, together with all decoded paths, lengths, hashes, directories and public test passwords. Payloads are branch instructions, seeded random data, repeated contents and an empty file, with nested Unicode paths. Both decoders must recover the entire known tree from the first volume or SFX.

```powershell
python -B 7z2601-src/test/fixtures/rar-advanced/generate.py archive/2026-10-23-f6/tools/rar624/Rar.exe
```

Tests additionally rename volumes to `.part01.rar`, rename SFX to `.bin`, remove / reorder volumes, mix RAR families, corrupt a part and corrupt an embedded RAR header. Failures must return normal error codes, including for encrypted inputs with the correct password. A native test also supplies volume streams directly through `ConcatenatedReader`.

Random salt / IV, executable timestamps and directory metadata can change on regeneration. This does not establish arbitrary external volume callbacks, all naming / SFX variants, RAR1 / RAR2 / RAR7 or large input resource bounds. SFX extraction only reads the embedded archive.
