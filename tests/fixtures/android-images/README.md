# Android Sparse / LP images (F30)

Thirteen compressed standalone samples. [manifest.json](manifest.json) contains
encoded / container hashes, complete logical payloads and LP slot-specific
original-byte oracles. [generate_linux.py](generate_linux.py) uses locally
extracted AOSP libsparse tools and separate sparse / LP format constructors.

| Cases | Coverage |
|---|---|
| tool-4096 / tool-1024 | Native img2simg outputs around the frozen FAT12 image |
| mixed | RAW / nonzero FILL / DONT_CARE and two cumulative CRC32 chunks, full image checksum |
| extended-headers | Valid larger file / chunk headers |
| zero / empty | All-zero sparse region and zero-byte logical output |
| lp-basic / lp-v12 | Independently constructed LP 10.0 / 10.2, fragmented FAT partition, ZERO + LINEAR vendor partition, empty partition |
| lp-slots | Different slot 0 / slot 1 metadata and known contents |
| lp-empty | No partitions, valid complete tables / device metadata |
| lp-geometry-backup / lp-metadata-backup | Invalid primary checksum with usable backup |
| sparse-super | Native sparse wrapper around the constructed LP image |

LP files are **not claimed lpmake outputs**. Their layouts follow official AOSP
metadata structures, with independent SHA-256 and known physical fragments.
All metadata slots are re-read by a separate Python parser in
[validate.py](validate.py), then their reconstructed bytes are compared with
original payloads. Official format headers / source URLs and package hashes
are retained under `archive/2026-10-25-f30/tools` at the workspace root.

Independent tools and explicit limits:

- **10/13** cases pass reference extraction with exact paths, sizes and SHA-256.
  The reference rejects extended sparse headers and returns errors for the two
  LP recovery cases. Any output accompanying an error is not counted as a pass.
- Native `simg2img` completely reconstructs **six nonempty sparse** cases.
  It rejects the empty sparse stream; that case is verified against reference
  and original zero bytes, not counted as a native-tool pass.
- Native C++ tests compare all 13 logical outputs / partitions, exercise slot 1
  through the existing Reader property and test short I/O / retries / reopen /
  cancellation. Pure zero extents need no payload I/O after metadata is read.
- CLI tests decode Sparse → LP → FAT and compare all inner files, repaired-hash
  corruptions, CRC failures, empty partitions, selection and read-only behavior.

The LP reader's default slot is 0; the low-level C++ Reader accepts UInt32
`slot` before reopening. This is format functionality, not a newly delivered
high-level API. Partition names remain the stored metadata names in this
archive view; automatic suffix / active-device management is not claimed.

Format references: AOSP [sparse format](https://android.googlesource.com/platform/system/core/+/refs/heads/android14-release/libsparse/sparse_format.h)
and [LP metadata](https://android.googlesource.com/platform/system/core/+/refs/heads/android14-release/fs_mgr/liblp/include/liblp/metadata_format.h).

```powershell
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/android-images/validate_linux.py
python -B 7z2601-src/test/fixtures/android-images/validate.py
ctest --test-dir 7z2601-src/build-core -C Release -R "AndroidImage|android_images|FormatParsers" --output-on-failure
```

No tools are installed or called by the active core. Multiple backing devices,
snapshot / retrofit / active-slot semantics, other sparse combinations and
cross-platform / universal large-input policies remain open. CRC32 and metadata
SHA-256 checks cover their declared scope, not general payload authentication.
No Writer is provided; high-level API / C ABI work remains separate.
