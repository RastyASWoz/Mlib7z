# Changelog

All notable changes to **Mlib7z** are documented in this file.

## [v1.3.0] - 2026-12-02

### Performance
- **Streaming Multi-File Concurrent Extraction (RAR5 & ZIP)**:
  - Added optional, ABI/vtable-preserving concurrent extraction callback (`include/lib7z/archive/ConcurrentExtract.h`) and bounded worker-pool dispatcher (`src/lib7z_core/Archive/ParallelExtract.h`).
  - Enabled multi-threaded file-level parallel extraction for non-solid RAR5 archives (`RarHandler.cpp`) while preserving strict sequential decoding for solid chains.
  - Enabled streaming parallel extraction for large (`> 16 MiB`) ZIP entries (`ZipHandler.cpp`), including chunked ZipCrypto and WinZip AES-256 authentication without whole-file RAM buffering.
- **Lock-Free Independent Input Handle Cloning**:
  - Added RTTI-free (`/GR-` compatible) capability registry for cloning `FileInStream` (Win32 `ReOpenFile`), `ConcatenatedReader`, `OffsetSubStream`, and `MemoryReader`, eliminating global read-mutex contention and redundant `SetFilePointerEx` syscalls during concurrent multi-volume reads.
- **Direct Concurrent Output & Preallocation**:
  - Concurrent worker streams write large chunks directly to their own `FileOutStream`, eliminating single-thread `DiskWriteQueue` contention and redundant full-file `memcpy`.
  - Enabled `FileOutStream::preallocate()` for large (`>= 1 MiB`) output files to reduce NTFS metadata lock contention.
- **RAR5 & Deflate Decoder Hot-Loop Optimizations**:
  - Upgraded RAR5 Huffman primary lookup table to 11-bit, added 32-bit batch bit-buffer refills, batched literal window writes, enlarged output chunks to 512 KiB, and dynamically tightened non-solid dictionary allocation (`Rar5Memory.h`) with a 256 MiB concurrent batch budget.
  - Restored 256 KiB read/write chunks in `DeflateDecoder` when progress callbacks are attached.
- **Adaptive Progress Throttling**:
  - Added 16 ms / 4 MiB adaptive throttling to `ProgressState` (`src/lib7z_core/Progress.h`) while preserving immediate boundary/phase/cancellation reporting, eliminating millions of redundant cross-FFI progress allocations.

### Benchmark Highlights (Ryzen 7 9700X + PCIe 4.0 NVMe)
- `rar5_nonsolid_split` (5.37 GiB high-entropy multi-volume): **22.51s -> 2.75s** (**1,995 MiB/s**, **8.17× faster**, 74.4 MiB peak RSS; 3.17× faster than Bandizip, 2.41× faster than UnRAR).
- `zip_deflate_gemma` (5.37 GiB high-entropy multi-file): **9.45s -> 2.42s** (**2,271 MiB/s**, **3.90× faster**, 12.2 MiB peak RSS; 1.93× faster than Bandizip).
- `rar5_silesia_m5` (202 MiB Best non-solid): **0.66s -> 0.41s** (**488 MiB/s**, matching Bandizip / UnRAR / 7-Zip).

## [v1.2.0] - 2026-11-28

### Highlights
- Hardware-accelerated AES/SHA-1/SHA-256 and 4-lane PCLMULQDQ CRC32 across archive handlers.
- Optional `LzmaDecOpt` assembly backend (MASM x64, ARM64 GAS, ELF64) and Release LTCG/LTO.
- Multi-folder 7z parallel decode, 64-bit 2-level Deflate decoder, XZ/BZip2 parallel decode, async `DiskWriteQueue`, and improved format/error retention.
