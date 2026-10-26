# Compound / OLE CFB fixtures (F25)

Nine CFB containers created and independently reopened using Windows
`StgCreateStorageEx` / `StgOpenStorageEx` / `IStorage` / `IStream` in
[native_storage.cpp](native_storage.cpp). That tool is compiled separately under
`archive/2026-10-25-f25/tools` at the workspace root. Mlib7z's active core and
CLI do not compile or call it and do not depend on COM / ole32.

| Fixture | Coverage |
|---|---|
| empty-v3 / empty-v4 | minimal valid empty containers, 512 / 4096 sectors |
| basic-v3 / basic-v4 | 50 streams, three storages, nested / empty directories, zero / 64 / 65 / 4095 / 4096 byte streams, large stream, Unicode surrogate pair, 31 UTF-16-unit name and control-name display |
| fragmented-v3 | complete independent physical-sector permutation, updating header / FAT / directory references |
| hole-v3 | relocated directory SID leaving an unused slot before active entries |
| minifat-zero | valid MiniFAT at physical sector ID zero |
| difat-v3 | 9 MiB stream requiring more than 109 FAT sectors and an additional DIFAT |
| msi-names | packed MSI-style names, special `!` display, single-character encoding and a frozen makecab MSZIP payload |

[generate.py](generate.py) creates known binary payloads and native input plans,
then independently transforms valid sector / directory layouts. It reopens
**all nine** through ole32 and compares every planned stream's bytes and size.
Directory times are set through the native API after child handles close.
`manifest.json` records archive / stream SHA-256, original bytes, expected
paths, directories and key layout counts. Per-container `.expected.tsv` files
give the native C++ tests direct known-byte oracles; empty containers have
empty descriptors. The raw MSI-style names are constructed CFB names, not a
fully installable MSI database.

Reference 7-Zip 26.01 and the new CLI both extract / test all nine with matching
relative paths, lengths and hashes. Empty files / directories, storage times,
short reads / writes, errors / retries / reopen and cancellation also have
native API tests. The embedded Cabinet is independently extracted as the next
layer and compared with the frozen F3 makecab manifest.

Format references: Microsoft's [CFB header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/05060311-bfce-4b12-874d-71fd4ce63aea),
[directory sectors](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/a94d7445-c4be-49cd-b6b9-2f4abc663817)
and [directory entries](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/60fe8611-66c3-496b-b70d-a504c94c9ace).
The retained reference `CPP/7zip/Archive/ComHandler.cpp` supplies the legacy
MSI display convention; it is not compiled into the new reader.

```powershell
cmake -S archive/2026-10-25-f25/tools -B archive/2026-10-25-f25/tools/build -G "Visual Studio 18 2026" -A x64
cmake --build archive/2026-10-25-f25/tools/build --config Release
python -B 7z2601-src/test/fixtures/compound/generate.py
ctest --test-dir 7z2601-src/build-core -C Release -R "Compound|compound" --output-on-failure
```

These are CFB container tests. Full Office / MSI application semantics,
historical recovery, complete Unicode name ordering / folding, large v4
64-bit streams and platform coverage remain open. CFB does not supply a
general stream content CRC; structure checks cannot detect arbitrary payload
changes. No Compound Writer or new public C ABI is provided.
