# Independent virtual disk fixtures

`generate.py` builds 8 standalone containers around the already reference-validated FAT12 / FAT16 payload images: fixed and dynamic VHD, fixed and dynamic VDI v1, monolithic sparse VMDK, QCOW2 v2 / v3, and QCOW2 v3 with raw-Deflate compressed clusters. It constructs format-standard headers / checksums / allocation tables directly, independently of Mlib7z. Each container is then extracted by reference 7-Zip; its only raw disk item must exactly match the known payload bytes. The samples are not claimed to originate from QEMU / VirtualBox / VMware.

Containers are XZ-compressed for storage. Runtime tests use Python's standard-library lzma to recover them, verify full encoded / container hashes, and compare reference and new output path / size / SHA-256. They also extract the returned FAT image and verify all inner files. Sparse holes, explicit zero entries, VHD bitmaps and mixed compressed / uncompressed QCOW2 clusters are represented. The compressed case asserts nonzero compressed-cluster coverage.

```powershell
python -B 7z2601-src/test/fixtures/virtual-disks/generate.py 7z2601-src/test/ref/7z.exe
```

Additional tests cover renamed containers, invalid allocated ranges, footer checksum, truncated data, corrupted compressed bytes, and unsupported parent / backing references. Native tests use partial input/output and inject a read error after open, then retry the same Reader and compare the entire image.

These tests do not establish differencing / backing chains, QCOW1, all snapshots / feature bits, VMDK external or streamOptimized extents, VDI extra-block layouts, or VHDX. Raw virtual disk formats generally have no per-file content checksum; intact-looking content changes are checked against known bytes in positive tests, not assumed detectable by container metadata alone.
