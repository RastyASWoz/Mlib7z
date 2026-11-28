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

> [!TIP]
> **Performance & Benchmarks**: The 2026-11-28 Release measurements show LZMA single-thread decompression at **146,672 KiB/s (+1.6%)** and Deflate at **554,110 KiB/s (+78.4%)** versus official 7-Zip 26.01. See [Section 6](#6-benchmark-and-performance-analysis) for codec ratings and end-to-end archive results.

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

---

## 6. Benchmark and Performance Analysis

Measurements below were taken on **2026-11-28** with the synchronized v1.2.0 source and official **7-Zip 26.01 x64**. Environment: AMD Ryzen 7 9700X (8 cores / 16 threads), Windows 11 x64 (build 26200), MSVC 14.44 Release, LTO enabled, and the MASM x64 LZMA decoder enabled.

### 6.1 Codec Benchmark Methodology

- Both binaries use the native `7z b` workload, aligned `GenerateLz` input and 26.01 MIPS rating constants. Results average **3 iterations** at **1 and 4 threads**.
- LZMA uses a **64 KiB dictionary**: `7z b 3 -md16 -mmt1` (repeat with `-mmt4`).
- Deflate uses `-mm=Deflate:x5` and the **4 MiB + 64 KiB** workload. Mlib7z adds `-md22`; official 7-Zip omits `-md` and the comparison selects row 22 from its 22–25 buffer sweep.
- Difference = `(Mlib7z / official - 1) × 100%`; positive means higher speed or rating. Codec benchmarks measure in-memory codec work; archive and disk operations are measured separately below.

The codec comparison launches each executable sequentially and reads its native benchmark output. For LZMA, use the `Avr` speed and rating columns and the `Tot` rating; for Deflate, average the three rows labelled `22:` from each executable. Replace the executable paths below with your Release build and official 7-Zip installation:

```powershell
$mlib = "E:\path\to\mlib7z\7z.exe"
$official = "E:\path\to\official-7zip\7z.exe"
foreach ($threads in 1, 4) {
    & $mlib b 3 -md16 "-mmt$threads"
    & $official b 3 -md16 "-mmt$threads"
    & $mlib b 3 "-mm=Deflate:x5" "-mmt$threads" -md22
    & $official b 3 "-mm=Deflate:x5" "-mmt$threads"
}
```

### 6.2 Codec Results

#### LZMA (`-md16`)

| Threads | Metric | Mlib7z | Official 7-Zip 26.01 | Difference |
|---|---|---:|---:|---:|
| `-mmt1` | Compression speed | 18,322 KiB/s | 17,809 KiB/s | +2.9% |
|  | Decompression speed | 146,672 KiB/s | 144,429 KiB/s | +1.6% |
|  | Compression rating | 16,323 MIPS | 15,866 MIPS | +2.9% |
|  | Decompression rating | 11,634 MIPS | 11,456 MIPS | +1.6% |
|  | Total rating | 13,978 MIPS | 13,661 MIPS | +2.3% |
| `-mmt4` | Compression speed | 45,803 KiB/s | 44,162 KiB/s | +3.7% |
|  | Decompression speed | 573,535 KiB/s | 561,944 KiB/s | +2.1% |
|  | Compression rating | 40,805 MIPS | 39,344 MIPS | +3.7% |
|  | Decompression rating | 45,556 MIPS | 44,636 MIPS | +2.1% |
|  | Total rating | 43,180 MIPS | 41,990 MIPS | +2.8% |

#### Deflate (`-mm=Deflate:x5`)

| Threads | Metric | Mlib7z | Official 7-Zip 26.01 | Difference |
|---|---|---:|---:|---:|
| `-mmt1` | Compression speed | 74,373 KiB/s | 43,337 KiB/s | +71.6% |
|  | Decompression speed | 554,110 KiB/s | 310,567 KiB/s | +78.4% |
|  | Compression rating | 28,635 MIPS | 16,686 MIPS | +71.6% |
|  | Decompression rating | 21,522 MIPS | 11,731 MIPS | +83.5% |
|  | Total rating | 25,079 MIPS | 14,208 MIPS | +76.5% |
| `-mmt4` | Compression speed | 285,331 KiB/s | 150,159 KiB/s | +90.0% |
|  | Decompression speed | 2,111,718 KiB/s | 1,105,715 KiB/s | +91.0% |
|  | Compression rating | 109,859 MIPS | 57,815 MIPS | +90.0% |
|  | Decompression rating | 81,986 MIPS | 41,733 MIPS | +96.5% |
|  | Total rating | 95,923 MIPS | 49,774 MIPS | +92.7% |

### 6.3 End-to-End Archive Results

One run with synthetic mixed and structured data, including archive parsing, codecs, encryption where indicated, CRC, and disk output for extraction. Throughput uses uncompressed input size. Time ratio = `Mlib7z elapsed / official elapsed`; **below 1.00 is faster**. GZip list/open throughput expresses payload size divided by open time, rather than decompression speed.

The end-to-end workload is generated before timing:

| Workload | Data and archive settings |
|---|---|
| Solid encrypted split 7z | Four 32 MiB files. Each 1 MiB combines 512 KiB of random bytes, a 256 KiB low-entropy transformation, and its reverse. Official 7-Zip creates the archive with `-t7z -m0=lzma2 -mx5 -pBench123 -mhe=on -v60m`. |
| Independent 7z folders | Sixteen 8 MiB structured files; `-t7z -m0=lzma2:d=4m -ms=off -pBench123 -mx5`. |
| Small files | 500 files, each containing 4,096 random bytes followed by 200 repetitions of `archive benchmark`; create 7z and ZIP with `-mx5`. |
| ZIP | Sixteen 4 MiB structured files; `-tzip -mx5`, adding `-mem=AES256 -pBench123` for the encrypted case. |
| Streams | One 32 MiB structured file; GZip uses Python gzip level 5, while XZ and BZip2 creation uses `-txz -mx5` and `-tbzip2 -mx5`. |

Structured data repeats a 1 MiB block containing random segments and transformed low-entropy bytes, with an 8 KiB patch for each MiB. Both tools receive the same generated files; random bytes are regenerated for each run.

For read/test comparisons, both tools process the same archive created by official 7-Zip, except GZip, which is created with Python. Run `t` for integrity testing, `x -y -o<directory>` for extraction, and `l` for GZip opening/listing, supplying the password where needed. Time each subprocess from launch to exit with `time.perf_counter()`, running official 7-Zip first and Mlib7z second. Data preparation and output verification are outside the timed region; extraction uses separate output directories. XZ/BZip2 compression times each tool's own archive creation instead.

| Scenario | Mlib7z (MiB/s) | Official 7-Zip (MiB/s) | Time ratio |
|---|---:|---:|---:|
| 7z LZMA2 + AES split, test (128 MiB) | 145.3 | 157.6 | 1.09x |
| 7z LZMA2 + AES split, extract (128 MiB) | 136.4 | 149.4 | 1.10x |
| 7z 16 folders + AES, test (128 MiB) | 946.2 | 410.6 | 0.43x |
| 7z 16 folders + AES, extract (128 MiB) | 784.2 | 365.2 | 0.47x |
| 7z 500 small files, extract | 15.3 | 10.6 | 0.69x |
| ZIP 500 small files, extract | 12.0 | 12.0 | 1.00x |
| ZIP Deflate 16 files, test (64 MiB) | 632.6 | 341.7 | 0.54x |
| ZIP Deflate 16 files, extract (64 MiB) | 513.7 | 287.1 | 0.56x |
| ZIP WinZip AES 16 files, test (64 MiB) | 587.5 | 318.2 | 0.54x |
| GZip list/open (32 MiB) | 763.2 | 1980.2 | 2.59x |
| GZip test (32 MiB) | 274.0 | 292.7 | 1.07x |
| XZ compress (32 MiB) | 110.8 | 102.8 | 0.93x |
| XZ test (32 MiB) | 747.0 | 654.2 | 0.88x |
| BZip2 compress (32 MiB) | 155.4 | 149.1 | 0.96x |
| BZip2 test (32 MiB) | 122.2 | 82.7 | 0.68x |

### 6.4 Implementation Notes

- LZMA decoding uses the selected architecture-specific assembly backend, with a portable C fallback on other configurations.
- Deflate uses compact Huffman lookup tables and contiguous copies. Real archive paths also use hardware crypto/CRC, folder-level parallel decoding, and asynchronous output.
- The measurements show stronger Deflate and independent-folder performance; solid encrypted split 7z and GZip open/test remain slower than the reference in this run.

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
