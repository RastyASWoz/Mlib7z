# Standalone VHDX fixtures (F26)

Nine compressed containers plus eight compressed small raw-byte oracles.
[manifest.json](manifest.json) records the encoded / container / virtual-image
SHA-256, sector / block sizes, BAT states and reference coverage.

| Fixture | Coverage |
|---|---|
| qemu-fixed / qemu-dynamic | QEMU fixed / dynamic images around frozen FAT12 / FAT16 payloads; 1 / 2 MiB blocks, present and zero blocks |
| qemu-tail | QEMU dynamic image, holes and a final 512-byte logical tail |
| qemu-empty | QEMU create, unallocated NOT_PRESENT blocks and a zero virtual image |
| logical-4096 | Independent logical / physical sector metadata change on a known QEMU image |
| bat-states | Independent NOT_PRESENT / UNDEFINED / ZERO / UNMAPPED states, with known zero-read contents |
| relocated-regions | Swapped BAT / metadata locations and an unknown optional region |
| single-header | One CRC-invalid header, leaving the other valid |
| chunk-boundary | Independent 4 GiB + 512-byte image with allocated first / last blocks and an intervening sector-bitmap BAT slot |

[generate_linux.py](generate_linux.py) uses locally extracted Ubuntu
`qemu-utils 1:8.2.2+ds-0ubuntu1.18`; runtime dependencies are also only extracted
under `archive/2026-10-25-f26/tools`. No package is installed, and the new
Windows core does not call or link QEMU. Package / executable hashes are in
the tools' `provenance.json`, licenses in the extracted package documentation.
The four base containers come from QEMU; the other five are explicitly
modified / constructed fixtures, not claimed QEMU-generated originals.

Independent verification:

- QEMU `check` and full `compare` against known raw bytes pass for **8/9**.
  QEMU 8.2 rejects logical 4096, so that case is separately byte-checked by the
  reference 7-Zip. [validate_linux.py](validate_linux.py) rechecks existing
  fixtures without regenerating them.
- Reference 7-Zip 26.01 extracts / tests **5/9** with exact paths, sizes and
  hashes: fixed, dynamic, empty, logical-4096 and relocated-regions. It rejects
  the two odd-sector-length tail / state fixtures, the odd-length 4 GiB case,
  and the single-header recovery case. Those four pass QEMU and exact known
  contents; they are not reference passes. [Reference validator](validate_reference.py)
  records this distinction.
- The new native test compares every output byte for all nine. For the large
  case it uses a bounded counting writer: first 512 bytes are `0x39`, last
  512 bytes are `0xA7`, everything between is zero. This crosses the BAT bitmap
  slot and checks 64-bit output length without writing a 4 GiB file.
  QEMU compares that case to a temporary sparse Linux raw oracle, then removes
  it. No giant fixture or extracted output is retained.

FAT payloads are frozen F9 files and their inner files are checked again after
VHDX extraction. A raw view with a boot signature is named `.mbr`; other views
use `.img` for these tested cases. CFB / legacy binaries and frozen payloads
are not modified by these tests.

Format references: Microsoft's [VHDX header section](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/f0efbb98-f555-4efc-8374-4e77945ad422),
[metadata entries](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/2b46bf83-0887-4025-a9b0-d18b29f1fa9b)
and [payload states](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/01da203b-b3d7-487d-928b-22a460bbe177).
The new reader is independently written modern C++; retained legacy code and
QEMU are references / oracles, not active build sources.

```powershell
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/vhdx/validate_linux.py
python -B 7z2601-src/test/fixtures/vhdx/validate_reference.py
ctest --test-dir 7z2601-src/build-core -C Release -R "Vhdx|vhdx" --output-on-failure
```

Parent / differencing chains, partial-block bitmap merging and log replay
remain unsupported and explicitly fail. Complete 64 TiB / resource / platform
coverage and broader raw-view naming remain open. VHDX metadata CRC32C does
not provide a payload checksum; arbitrary data changes are not guaranteed
detectable by `t`. No Writer or new public C ABI is provided.
