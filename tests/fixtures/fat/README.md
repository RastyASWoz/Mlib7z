# Reference-validated FAT filesystem images

`generate.py` independently builds BPB, FAT tables, VFAT directory records and fragmented data chains, then extracts each complete image with the reference 7-Zip and compares every file byte with known inputs. No Mlib7z Writer is used. The four cases cover FAT12, FAT16, FAT32 and FAT32 with mirroring disabled / second FAT active. Root and subdirectory entries include Unicode surrogate pairs, long names, lowercase short names, empty files and directories, and fixed DOS mtime.

Images are stored as `.img.xz` to avoid committing tens of MiB of unused zero sectors. Runtime tests decompress them with Python's independent standard-library lzma module before passing the image to either CLI. The manifest records both encoded and full image SHA-256, geometry, cluster chains, and every expected decoded path / size / hash. It is also used to locate mutation targets without depending on the implementation under test.

```powershell
python -B 7z2601-src/test/fixtures/fat/generate.py 7z2601-src/test/ref/7z.exe
```

Tests cover malformed BPB / declared length, truncated media, free / bad / cyclic chains, early EOF, directory cycles, invalid LFN checksum fallback and renamed images. The native test verifies partial input and output, read errors and Reader lifetime. Arbitrary data corruption is not detectable by FAT, which has no per-file content checksum; these tests reject invalid structure and verify valid content against independent hashes. More OEM encodings, unusual geometry, large clusters, allocation recovery and memory limits remain work for the matrix.
