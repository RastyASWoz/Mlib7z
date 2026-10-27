# Mlib7z

[English](README.md) | [中文说明](README_zh.md)

Mlib7z is a modern C++17 library and pure C ABI wrapper for the 7-Zip compression and archiving engine. It decouples the upstream 7-Zip algorithm implementation from legacy Windows COM-like interfaces, providing standard CMake build infrastructure, RAII-governed memory management, fine-grained progress and cancellation controls, and cross-language FFI bindings.

---

## 1. Design Objectives and Architecture

Upstream 7-Zip provides reference implementations for LZMA, LZMA2, and container formats. However, embedding it into modern multi-platform projects presents several challenges:
- Strong coupling with Windows COM abstractions (`IInArchive`, `ISequentialInStream`, `PROPVARIANT`, custom GUIDs).
- Absence of standard CMake integration and cross-platform target export.
- Entanglement of command-line user interface logic with archive parsing and extraction routines.

Mlib7z resolves these issues through a layered architecture:

```text
+-------------------------------------------------------------+
|                      External Consumers                     |
|           C++ Applications / Rust / Python / Go / C#        |
+------------------------------+------------------------------+
                               |
            +------------------+------------------+
            |                                     |
            v                                     v
+-------------------------------+   +-------------------------+
|     L3-A: 7z CLI Frontend     |   |   L3-B: Pure C-ABI FFI  |
| - Command parsing & telemetry |   | - Opaque handle paradigm|
| - Standard terminal I/O       |   | - Zero exception escape |
| - Thin wrapper over L2 facade |   | - Dynamic library export|
+---------------+---------------+   +-------------+-----------+
                |                                 |
                +----------------+----------------+
                                 |
                                 v
+-------------------------------------------------------------+
|                   L2: Modern C++17 Facade                   |
|                   (namespace mlib7z::Archive)               |
| - Resource management via RAII                              |
| - Value semantics with Result<T> error returns              |
| - Format detection via magic headers                        |
| - Transactional modifications (ArchiveTransaction)          |
| - Synchronous progress callbacks and cancellation tokens    |
+------------------------------+------------------------------+
                               |
                               v
+-------------------------------------------------------------+
|               L1: Core Engine SPI (lib7z_core)              |
| - Archive handlers and stream abstraction                   |
| - Codec registries and cross-platform iconv charset support |
| - Long-path and decompression bomb safety enforcement       |
+------------------------------+------------------------------+
                               |
                               v
+-------------------------------------------------------------+
|            L0: C Algorithm Backend (lib7z_algo)             |
| - Optimized C89 algorithms (LZMA, LZMA2, Deflate, BZip2)    |
| - Architecture-specific assembly routines (x86_64, ARM64)   |
+-------------------------------------------------------------+
```

---

## 2. Format Support Matrix

Mlib7z focuses on core container and stream formats.

| Format | Type | Read / List | Extraction | Creation | Modification | Encryption |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **7z** | Container | Supported | Supported | Supported (LZMA/LZMA2/Copy) | Supported (Atomic repack) | AES-256 (Data & Header) |
| **ZIP** | Container | Supported | Supported | Supported (Deflate/Store) | Supported (Atomic repack) | ZipCrypto / AES-256 |
| **TAR** | Container | Supported | Supported (Symlinks/Hardlinks)| Supported (POSIX ustar) | Supported (Repack) | Not applicable |
| **GZip** | Stream | Supported | Supported | Supported | Not applicable | Not applicable |
| **BZip2** | Stream | Supported | Supported | Supported | Not applicable | Not applicable |
| **XZ** | Stream | Supported | Supported | Supported | Not applicable | Not applicable |
| **RAR** | Container | Supported | Supported | Not supported (Format standard) | Not supported | RAR4 / RAR5 (Read-only) |
| *System Images* | Read-only | Supported | Supported | Not supported | Not supported | ISO, CAB, WIM, DMG, DEB, RPM |

---

## 3. Quick Start (C++17)

### 3.1 Extracting an Archive with Progress

```cpp
#include <lib7z/mlib7z.hpp>
#include <iostream>

int main() {
    auto opened = mlib7z::Archive::open("input.7z", "optional_password");
    if (!opened) {
        std::cerr << "Open failed with error code: " << static_cast<int>(opened.error()) << "\n";
        return 1;
    }

    auto& archive = *opened.value();

    mlib7z::ExtractOptions options;
    options.onProgress = [](const mlib7z::ProgressInfo& info) -> bool {
        std::cout << "Extracting: " << info.currentItem
                  << " (" << info.completedItems << "/" << info.totalItems << ")\r";
        return true; // Return false to abort operation and clean partial files
    };

    auto result = archive.extractAll("./output_dir", options);
    if (!result) {
        std::cerr << "Extraction failed: " << static_cast<int>(result.error()) << "\n";
        return 1;
    }

    std::cout << "\nExtraction completed successfully.\n";
    return 0;
}
```

### 3.2 Modifying an Archive Transactionally

```cpp
#include <lib7z/mlib7z.hpp>

int main() {
    mlib7z::ArchiveTransaction tx("data.zip");
    tx.addFile("local_config.json", "config/config.json");
    tx.remove("obsolete/*");
    tx.rename("old_name.txt", "new_name.txt");

    auto commitResult = tx.commit();
    return commitResult ? 0 : 1;
}
```

---

## 4. Cross-Language C-ABI

For non-C++ consumers (Python, Rust, C#, Go), `lib7z_ffi` exports pure C interfaces using opaque handles and zero-exception-escape guarantees.

Header: `<lib7z/ffi/lib7z.h>`

```c
#include <lib7z/ffi/lib7z.h>
#include <stdio.h>

int on_progress(const mlib7z_progress_info_t* info, void* user_data) {
    printf("Processed %llu bytes\r", (unsigned long long)info->total_bytes_processed);
    return 0; // Return non-zero to cancel
}

int main(void) {
    mlib7z_archive_t archive = NULL;
    lib7z_error_t err = mlib7z_open_file("archive.7z", NULL, &archive);
    if (err != LIB7Z_OK) return 1;

    size_t count = 0;
    mlib7z_item_count(archive, &count);
    printf("Item count: %zu\n", count);

    mlib7z_extract_all_with_progress(archive, "./dist", on_progress, NULL);
    mlib7z_close(archive);
    return 0;
}
```

---

## 5. Building and Verification

### 5.1 Prerequisites
- CMake 3.16 or higher
- C++17 compliant compiler (MSVC 2019+, GCC 9+, Clang 10+)
- Python 3 (required for test suite execution)

### 5.2 Build Instructions

```sh
# Configure build tree
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON -DBUILD_LIB7Z_FFI=ON

# Compile targets
cmake --build build --config Release --parallel

# Execute automated test suite
ctest --test-dir build -C Release --output-on-failure
```

### 5.3 Test Baseline
The project maintains a test suite executed via CTest, covering:
- Unit tests for stream and memory operations.
- Format detection and decompression verification across all supported formats.
- C-ABI contract tests and Python ctypes cross-language validation.
- Long path (> 260 characters) extraction with `\\?\` prefix normalization on Windows.
- Extreme boundary robustness: 0-byte files, truncated headers, and decompression bomb size defense.
- Standalone regression runner for libFuzzer seeds.

All 50 test suites pass with zero failures.

---

## 6. Benchmark and Performance Analysis

Mlib7z incorporates a benchmark tool (`7z b`) designed to directly align with the official 7-Zip benchmark methodology. Automated side-by-side evaluations are conducted using `tools/bench_compare.py` against official 7-Zip (v26.01 x64) under identical algorithmic conditions.

### 6.1 Benchmark Methodology and Alignment
- **Workload Pattern**: Exact port of 7-Zip's native `CBenchRandomGenerator::GenerateLz` pseudo-random text/binary generator (`A1 = 362436069, A2 = 521288629`), preserving real-world matching and redundancy properties.
- **Scoring Complexity**: Standard 7-Zip MIPS rating formulas ($870 + 5 \times (\text{dictBits} - 18)^2$ for compression; $190 \times \text{inSize} + 4 \times \text{outSize}$ for decompression).
- **Environment**: AMD Ryzen 7 9700X 8-Core (16 Threads), Windows 11 x64, `-md16` (64 KiB dictionary).

### 6.2 Performance Comparison Results

| Configuration | Metric | Mlib7z (`Release/7z.exe`) | Official (`7z.exe 26.01`) | Difference |
| :--- | :--- | :---: | :---: | :---: |
| **Single-Thread (`-mmt1`)** | Compression Speed | 17,203 KiB/s | 17,962 KiB/s | **-4.2%** |
| | Compression Rating | 15,326 MIPS | 16,002 MIPS | **-4.2%** |
| | Decompression Speed | 60,964 KiB/s | 145,272 KiB/s | **-58.0%** |
| | Decompression Rating | 6,262 MIPS | 11,523 MIPS | **-45.7%** |
| | Total Rating | 10,794 MIPS | 13,762 MIPS | **-21.6%** |
| **Multi-Thread (`-mmt4`)** | Compression Speed | 55,235 KiB/s | 43,958 KiB/s | **+25.7%** |
| | Compression Rating | 49,208 MIPS | 39,162 MIPS | **+25.7%** |
| | Decompression Speed | 237,181 KiB/s | 554,141 KiB/s | **-57.2%** |
| | Decompression Rating | 24,317 MIPS | 44,016 MIPS | **-44.8%** |
| | Total Rating | 36,763 MIPS | 41,589 MIPS | **-11.6%** |

### 6.3 Technical Analysis and Optimization Roadmap
- **Compression Throughput**: Mlib7z closely matches official single-thread compression throughput and achieves **+25.7% higher multi-thread throughput** under 4 threads. This gain is enabled by modern C++ `std::async` worker thread scheduling, which eliminates legacy COM thread-state and lock contention.
- **Decompression Gap**: Decompression currently trails official 7-Zip by ~57%. Root-cause profiling indicates two primary factors:
  1. *Decoding Pipeline*: The current wrapper uses chunked `LzmaDec_DecodeToBuf` (with 64 KiB stack buffering and intermediate memory shuffling) rather than zero-copy sliding dictionary direct decoding (`LzmaDec_DecodeToDic`).
  2. *Sink Overhead*: The benchmark path allocates concrete memory destinations and performs full byte-by-byte memory verification, whereas official `7z b` writes to a virtual null CRC sink.
- **Subsequent Optimization**: Refactoring `LzmaDecoder` to stream directly via `LzmaDec_DecodeToDic` with page-aligned sliding windows is planned as the immediate follow-up optimization.

---

## 7. Technical Specifications

Detailed architectural notes and interface specifications are available in the `docs/` directory:
- [Architecture Charter](docs/ARCHITECTURE.md): Detailed structural principles and dependency flow.
- [API Specification](docs/API_SPEC.md): Full C++17 and C-ABI functional reference.

---

## 8. License

This project incorporates the 7-Zip algorithm implementation by Igor Pavlov.
- Core algorithms and library files are licensed under the GNU LGPL v2.1 (or later), with unRAR restrictions applying to RAR decompression code.
- Modern C++ facade, abstractions, and C-ABI components are licensed under the MIT License.
