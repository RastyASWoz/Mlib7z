# Architecture Guide

[English](ARCHITECTURE.md) | [中文说明](ARCHITECTURE_zh.md)

**Version**: 1.5.0

---

## 1. Layered Design

Mlib7z separates responsibilities into four unidirectional layers so C++ applications, C/FFI bindings, and the CLI share one core engine without circular dependencies.

```text
+-------------------------------------------------------------------+
|                        External Consumers                         |
|             C++17 Apps / Rust / Python / Go / C# / C              |
+---------------------------------+---------------------------------+
                                  |
             +--------------------+--------------------+
             |                                         |
             v                                         v
+-------------------------------+       +---------------------------+
|      L3-A: 7z CLI Frontend    |       |   L3-B: Pure C-ABI FFI    |
|  - Argument parsing & output  |       |  - Opaque handles         |
|  - Benchmark runner (7z b)    |       |  - Exception firewall     |
|  - Thin wrapper over L2       |       |  - Shared library export  |
+---------------+---------------+       +-------------+-------------+
                |                                     |
                +------------------+------------------+
                                   |
                                   v
+-------------------------------------------------------------------+
|                     L2: Modern C++17 Facade                       |
|                  (mlib7z::Archive / Transaction)                  |
|  - RAII ownership & Result<T> error propagation                   |
|  - Format detection via magic headers & split-volume resolution   |
|  - Transactional updates with atomic file replacement             |
|  - Synchronous progress reporting & clean cancellation            |
|  - Bounded asynchronous disk-write pipeline                       |
+----------------------------------+--------------------------------+
                                   |
                                   v
+-------------------------------------------------------------------+
|                  L1: Core Engine (lib7z_core)                     |
|  - Archive readers/writers (7z, ZIP, TAR, GZip, BZip2, XZ)        |
|  - Multi-threaded codec & filter pipelines                        |
|  - Cross-platform FileIO (Win32 / POSIX) & iconv charset support  |
|  - Static registry linkage anchors for ordinary static linking    |
+----------------------------------+--------------------------------+
                                   |
                                   v
+-------------------------------------------------------------------+
|              L0: Algorithm Backend (lib7z_algo)                   |
|  - Portable C89/C99 codecs, hashes, and crypto primitives         |
|  - Runtime-dispatched SIMD (AES-NI/VAES, PCLMULQDQ CRC32, SHA)    |
|  - Optional LZMA decoder ASM (MASM x64 / UASM ELF64 / ARM64 GAS)  |
+-------------------------------------------------------------------+
```

---

## 2. Layer Responsibilities

### L0 — Algorithm Backend (`third_party/7z-algo/`)
- Provides core compression, hash, and cipher primitives (`LZMA`, `LZMA2`, `PPMd7`, `BwtSort`, `XZ`, `AES`, `SHA-1/256`, `CRC32/64`, `XXH64`).
- Dispatches hardware acceleration at runtime based on CPUID / feature probes, with portable C fallbacks on every target.
- Uses optional `LzmaDecOpt` assembly on Windows x64 (`ml64`), Linux x64 (`uasm`/`asmc`, with `.note.GNU-stack` metadata), and Linux/macOS ARM64 (`LzmaDecOpt.S`).

### L1 — Core Engine (`src/lib7z_core/`)
- Implements archive readers/writers, stream abstractions, multi-folder / multi-block worker pools, and format detection.
- **Cross-platform I/O**:
  - Windows: extended-length `\\?\` paths, `FILE_FLAG_SEQUENTIAL_SCAN`, in-handle `SetFileTime`, and 2 MiB `MEM_LARGE_PAGES` with automatic fallback.
  - Linux / macOS: `posix_fadvise(POSIX_FADV_SEQUENTIAL)`, `EINTR`-safe read/write/preallocate loops, `futimens`, and Linux 2 MiB Transparent Huge Pages (`MADV_HUGEPAGE`).
- **Static Registration**: Uses generated translation-unit anchors so ordinary static-library consumers link all registered handlers cleanly across MSVC, GCC, and Clang (including LTO/ThinLTO).

### L2 — Modern C++17 Facade (`include/lib7z/mlib7z.hpp`)
- Exposes value-semantic `Result<T>` APIs, `mlib7z::Archive`, and `mlib7z::ArchiveTransaction`.
- Enforces archive safety boundaries: relative path validation, symlink/hardlink root containment, bounded in-memory extraction, and rollback on cancellation.
- Decouples disk writes from decoding via a bounded background write queue (`DiskWriteQueue`) while preserving strict flush/drain ordering.

### L3 — CLI & C-ABI Frontends (`src/7z/`, `src/lib7z_ffi/`)
- **CLI (`7z`)**: Parses switches, drives L2 facade operations, and implements the `7z b` codec benchmark.
- **C ABI (`lib7z_ffi`)**: Exports pure `extern "C"` functions with opaque handles (`mlib7z_archive_t`), versioned SONAME (`liblib7z_ffi.so.1.5.0 -> .so.1`), `pkg-config` (`mlib7z.pc`), and full `try/catch` boundaries.

---

## 3. Build Profiles & Licensing Boundaries

Mlib7z partitions format modules through independent CMake build options:

1. **Default Core Profile (`MLIB7Z_ENABLE_EXTENDED_FORMATS=OFF`, `MLIB7Z_ENABLE_UNRAR=OFF`)**:
   - Compiles the 6 core formats (`7z`, `ZIP`, `TAR`, `GZip`, `BZip2`, `XZ`) plus split-volume resolution.
   - Effective license: **MIT** (Mlib7z code) + **Public Domain / BSD** (algorithm backend).
2. **Extended Read-Only Profile (`MLIB7Z_ENABLE_EXTENDED_FORMATS=ON`)**:
   - Adds optional read-only container/image handlers (`CAB`, `WIM`, `CHM`, `DMG`, `ISO`, `HFS`, `RPM`, `AR`, `CPIO`, `Z`, `Zstd`).
   - Effective license: **LGPL-2.1-or-later**.
3. **Optional RAR Read-Only Profile (`MLIB7Z_ENABLE_UNRAR=ON`)**:
   - Adds read-only `RAR4` / `RAR5` decompression.
   - Effective license: **LGPL-2.1-or-later + unRAR restrictions**.
