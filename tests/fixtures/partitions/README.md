# Reference-validated partition tables

Five images are independently constructed by `generate.py`: MBR at 512 / 4096-byte logical sectors, a linked EBR extended partition, and GPT at 512 / 4096-byte sectors. Payloads are the independently verified FAT12 / FAT16 images from the sibling fixture folder. GPT has real primary / backup headers and arrays with CRCs, fixed GUIDs and a Unicode partition name. MBR images end at the last partition to avoid unrelated unallocated-tail output in the reference representation.

The generator extracts every image with reference 7-Zip and verifies that the entire raw output matches the known partition payloads. It specifies `-tMBR` / `-tGPT`; reference 7-Zip's GPT auto signature only covers 512-byte sectors, although its explicit GPT reader accepts 4kn. Runtime tests preserve this distinction: reference uses the known type, Mlib7z also has to auto-detect renamed / 4kn images. Expected paths / lengths / SHA-256 are recorded, along with encoded and full image hashes. Images are XZ-compressed for storage and independently decoded by Python before testing.

```powershell
python -B 7z2601-src/test/fixtures/partitions/generate.py 7z2601-src/test/ref/7z.exe
```

Tests then extract the returned raw partitions with the FAT Reader and verify their original files. Bad primary GPT CRC / table CRC / signature / ranges, repaired-CRC overlaps, oversized counts, truncated media, MBR bounds / overlaps / flags and EBR cycles must fail normally. Explicit `-t` selection is also tested. These cases do not cover every hybrid / damaged-table recovery policy, and MBR has no checksum for arbitrary valid-looking metadata or payload bytes.
