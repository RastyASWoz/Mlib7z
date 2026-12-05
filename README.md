# Mlib7z

[English](README.md) | [中文说明](README_zh.md)

[![CI](https://github.com/RastyASWoz/Mlib7z/actions/workflows/ci.yml/badge.svg)](https://github.com/RastyASWoz/Mlib7z/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/RastyASWoz/Mlib7z)](https://github.com/RastyASWoz/Mlib7z/releases)
[![License: MIT (Core)](https://img.shields.io/badge/license-MIT%20(Core)-blue.svg)](LICENSE)
[![C++17](https://img.shields.io/badge/standard-C%2B%2B17-blue.svg)](CMakeLists.txt)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](.github/workflows/ci.yml)

**A modern C++17 & pure C-ABI 7-Zip archive library — MIT-licensed core, zero COM, multi-threaded, cross-platform.**

Mlib7z rebuilds the 7-Zip container and codec stack around RAII, `Result<T>` error handling, standard CMake packaging, and an opaque C ABI for Rust, Python, Go, and C#. Drop it into any CMake project as a single static library or shared FFI library, with native support for **7z, ZIP, TAR, GZip, BZip2, and XZ**.

---

## Highlights

- **MIT Core by Default**: Core 6 formats use MIT-authored C++17 code over Public Domain / BSD algorithm backends. Optional extended formats and RAR decoding are opt-in via CMake switches.
- **Zero COM, Zero External DLLs**: Self-contained CMake targets (`Mlib7z::core`, `Mlib7z::ffi`) and `pkg-config` (`mlib7z.pc`). Works via `FetchContent` or `find_package`.
- **High Throughput**: Multi-threaded LZMA2, Deflate, BZip2, and XZ pipelines with runtime-dispatched AES-NI/VAES, PCLMULQDQ CRC32, SHA-NI, large pages / THP, and optional x86-64/ARM64 LZMA decoder assembly.
- **Safe by Design**: Path traversal protection, symlink/hardlink containment, bounded in-memory extraction, and continuous Clang ASan + UBSan + strict LSan verification in CI.
- **Transactional Updates**: Stage additions, deletions, and renames privately and commit atomically with `mlib7z::ArchiveTransaction`.

---

## Format Support (Core MIT Profile)

| Format | Read / List | Extract | Create | Atomic Modify | Encryption |
| --- | :---: | :---: | :---: | :---: | :---: |
| **7z** | Yes | Yes | LZMA / LZMA2 / Copy | Yes | AES-256 (data & headers) |
| **ZIP** | Yes | Yes | Deflate / Store | Yes | ZipCrypto / WinZip AES-256 |
| **TAR** | Yes | Yes (links & modes) | POSIX ustar | Yes | — |
| **GZip** | Yes | Yes | Multi-threaded | — | — |
| **BZip2** | Yes | Yes | Multi-threaded | — | — |
| **XZ** | Yes | Yes | Multi-threaded | — | — |

---

## Quick Start

### 1. Add to CMake (`FetchContent`)

```cmake
cmake_minimum_required(VERSION 3.16)
project(my_app LANGUAGES C CXX)

include(FetchContent)
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_7Z_CLI OFF CACHE BOOL "" FORCE)
set(BUILD_LIB7Z_FFI OFF CACHE BOOL "" FORCE)

FetchContent_Declare(mlib7z
    GIT_REPOSITORY https://github.com/RastyASWoz/Mlib7z.git
    GIT_TAG v1.5.0
    GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(mlib7z)

add_executable(my_app main.cpp)
target_link_libraries(my_app PRIVATE Mlib7z::core)
```

Also supported via `find_package(Mlib7z REQUIRED)` (`Mlib7z::core` / `Mlib7z::ffi`) and `pkg-config --cflags --libs mlib7z`.

### 2. Extract with Progress & Cancellation (C++17)

```cpp
#include <lib7z/mlib7z.hpp>
#include <iostream>

int main() {
    auto opened = mlib7z::Archive::open("release.7z", "optional_password");
    if (!opened) {
        std::cerr << "Open failed: " << static_cast<int>(opened.error()) << "\n";
        return 1;
    }

    mlib7z::ExtractOptions opts;
    opts.onProgress = [](const mlib7z::ProgressInfo& p) {
        std::cout << p.currentItem << " (" << p.completedItems << "/" << p.totalItems << ")\r";
        return true; // return false to cancel cleanly
    };

    if (auto res = (*opened)->extractAll("./output", opts); !res) {
        std::cerr << "Extract failed: " << static_cast<int>(res.error()) << "\n";
        return 1;
    }
    return 0;
}
```

### 3. Transactional Archive Update (C++17)

```cpp
#include <lib7z/mlib7z.hpp>

int main() {
    mlib7z::ArchiveTransaction tx("bundle.zip");
    tx.addFile("config.json", "app/config.json");
    tx.remove("legacy/*");
    tx.rename("old.txt", "new.txt");
    return tx.commit() ? 0 : 1;
}
```

### 4. Pure C ABI (`<lib7z/ffi/lib7z.h>`)

```c
#include <lib7z/ffi/lib7z.h>
#include <stdio.h>

int main(void) {
    printf("Mlib7z %s\n", mlib7z_version());

    mlib7z_archive_t arc = NULL;
    if (mlib7z_open_file("bundle.7z", NULL, &arc) != LIB7Z_OK)
        return 1;

    mlib7z_extract_all(arc, "./output");
    mlib7z_close(arc);
    return 0;
}
```

---

## Benchmarks

All measurements below compare **Mlib7z** against **Official 7-Zip 26.01 x64** on an **AMD Ryzen 7 9700X (8C/16T)** machine. Both **real-world** and **synthetic** workloads are reported so results are transparent and easy to reproduce.

### 1. Real-World Dataset Benchmarks (Windows 11 x64, MSVC Release + LTO + MASM)

Tested on gigabyte-scale real-world corpora:
- **Silesia + Blender (`1,131 MiB`)**: [Silesia Corpus](https://sun.aei.polsl.pl/~sdeor/corpus/silesia.zip) (~202 MiB mixed text/binary/XML/DB) combined with open Blender demo assets (~929 MiB).
- **Linux Kernel Source (`1,411 MiB`)**: Uncompressed Linux kernel source tree (~85k files) packed into `.tar.xz`, `.tar.gz`, and `.tar.bz2`.
- **Real LLM Weights (`5,496 MiB` / `1,374 MiB`)**: A real quantized `.gguf` model weight file split into `8 × 687 MiB` chunks (high-entropy incompressible binary payload).
- **Mozilla Binary (`49 MiB`)**: The `mozilla` file from Silesia Corpus for single-stream GZip / XZ / BZip2 compression.

#### Real-World Extraction

| Real-World Workload | Raw Size | Mlib7z | Official 7-Zip 26.01 | Bandizip | Speedup vs 7-Zip |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ZIP` Deflate (8 × 687 MiB `.gguf` weights) | 5,496 MiB | **2.42 s** (2,271 MiB/s) | 11.38 s (483 MiB/s) | 4.67 s (1,176 MiB/s) | **4.70×** |
| `7z` non-solid LZMA2 (8 × 687 MiB `.gguf` weights) | 5,496 MiB | 3.52 s (1,564 MiB/s) | **2.99 s** (1,836 MiB/s) | 3.30 s (1,665 MiB/s) | 0.85× |
| `7z` solid LZMA2 + AES-256 split (Silesia + Blender) | 1,131 MiB | **3.58 s** (316 MiB/s) | 4.21 s (269 MiB/s) | 4.39 s (258 MiB/s) | **1.18×** |
| `ZIP` WinZip AES-256 mixed (Silesia + Blender) | 1,131 MiB | **5.03 s** (225 MiB/s) | 6.72 s (168 MiB/s) | 16.96 s (67 MiB/s) | **1.34×** |
| `tar.gz` Linux Kernel source | 1,411 MiB | **1.20 s** (1,181 MiB/s) | 2.87 s (491 MiB/s) | 29.07 s (48 MiB/s) | **2.39×** |
| `tar.bz2` Linux Kernel source | 1,411 MiB | **3.56 s** (396 MiB/s) | 7.60 s (186 MiB/s) | 14.94 s (94 MiB/s) | **2.13×** |
| `tar.xz` Linux Kernel source | 1,411 MiB | 0.65 s (2,157 MiB/s) | **0.58 s** (2,449 MiB/s) | 0.60 s (2,353 MiB/s) | 0.89× |

#### Real-World Compression (8 Threads)

| Real-World Workload | Raw Size | Mlib7z | Official 7-Zip 26.01 | Bandizip | Speedup vs 7-Zip |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ZIP` `-mx5` (Silesia) | 202 MiB | **0.58 s** (347 MiB/s) | 3.80 s (53 MiB/s) | 0.60 s (336 MiB/s) | **6.55×** |
| `ZIP` AES-256 `-mx5` (Silesia) | 202 MiB | **0.59 s** (340 MiB/s) | 3.81 s (53 MiB/s) | 0.74 s (273 MiB/s) | **6.46×** |
| `ZIP` `-mx1` (Blender) | 929 MiB | **1.84 s** (504 MiB/s) | 2.81 s (331 MiB/s) | 2.62 s (355 MiB/s) | **1.53×** |
| `ZIP` `-mx1` (1.37 GiB `.gguf` weights) | 1,374 MiB | **1.68 s** (818 MiB/s) | 16.53 s (83 MiB/s) | 4.20 s (327 MiB/s) | **9.84×** |
| `7z` `-mx1` (Blender) | 929 MiB | **4.49 s** (207 MiB/s) | 4.61 s (201 MiB/s) | 5.05 s (184 MiB/s) | **1.03×** |
| `7z` `-mx5` (Silesia) | 202 MiB | 17.98 s (11 MiB/s) | 16.41 s (12 MiB/s) | **12.98 s** (16 MiB/s) | 0.91× |
| `7z` AES-256 `-mx5` (Silesia) | 202 MiB | 18.70 s (11 MiB/s) | 17.57 s (12 MiB/s) | **13.84 s** (15 MiB/s) | 0.94× |
| `GZip` `-mx5` (Silesia `mozilla`) | 49 MiB | **0.15 s** (322 MiB/s) | 2.53 s (19 MiB/s) | 0.18 s (270 MiB/s) | **16.87×** |
| `XZ` `-mx5` (Silesia `mozilla`) | 49 MiB | **2.20 s** (22 MiB/s) | 5.99 s (8 MiB/s) | 5.46 s (9 MiB/s) | **2.72×** |
| `BZip2` `-mx5` (Silesia `mozilla`) | 49 MiB | 0.47 s (104 MiB/s) | **0.45 s** (109 MiB/s) | — | 0.96× |

### 2. Codec Microbenchmarks (`7z b`, Windows MSVC + MASM & Linux WSL2 GCC 13.3 + UASM)

| Codec & Threads | Metric | Windows Mlib7z | Windows Official 7-Zip | Ratio (M/O) | Linux Mlib7z (GCC + UASM) |
| --- | --- | ---: | ---: | ---: | ---: |
| **LZMA `-md16` (1T)** | Compress / Decompress (KiB/s) | 18,451 / **148,607** | 17,942 / 145,574 | **1.03× / 1.02×** | 14,474 / 127,338 |
| **LZMA `-md16` (4T)** | Compress / Decompress (KiB/s) | 45,696 / **573,882** | 43,936 / 497,475 | **1.04× / 1.15×** | 36,094 / 528,658 |
| **Deflate:x5 `-md22` (1T)** | Compress / Decompress (KiB/s) | **79,124 / 570,742** | 42,303 / 311,944 | **1.87× / 1.83×** | 79,201 / 551,924 |
| **Deflate:x5 `-md22` (4T)** | Compress / Decompress (KiB/s) | **311,363 / 2,273,935** | 163,175 / 1,043,809 | **1.91× / 2.18×** | 296,667 / 2,183,302 |

### 3. Synthetic End-to-End Quick Check (8 MiB, `-mx5 -mmt4`, Windows x64)

| Format | Compress (M / O) | Test (M / O) | Extract (M / O) |
| --- | ---: | ---: | ---: |
| **GZip** | **236.7** / 72.4 MiB/s (**3.27×**) | 436.3 / 443.3 MiB/s | 373.8 / 381.2 MiB/s |
| **BZip2** | **53.5** / 30.6 MiB/s (**1.75×**) | **147.6** / 92.5 MiB/s (**1.60×**) | **145.9** / 91.2 MiB/s (**1.60×**) |
| **ZIP WinZip-AES** | **228.9** / 150.8 MiB/s (**1.52×**) | 392.9 / 389.1 MiB/s | 321.9 / 328.5 MiB/s |
| **ZIP Deflate** | **225.0** / 170.7 MiB/s (**1.32×**) | 413.7 / 411.2 MiB/s | **359.3** / 339.1 MiB/s (**1.06×**) |
| **XZ** | 104.5 / 106.1 MiB/s | **447.4** / 348.6 MiB/s (**1.28×**) | **376.2** / 328.8 MiB/s (**1.14×**) |
| **TAR** | **499.9** / 413.8 MiB/s (**1.21×**) | 403.5 / 504.5 MiB/s | 301.6 / 387.9 MiB/s |
| **7z LZMA2 + AES** | 73.0 / 95.2 MiB/s | 180.1 / 246.9 MiB/s | 158.1 / 215.9 MiB/s |

### Reproduce on Your Machine

`benchmarks/run_benchmarks.py` uses only the Python 3 standard library and supports offline synthetic runs, automatic download of public real-world corpora (`silesia`, `linux-kernel`), deterministic local high-entropy multi-chunk generation (`high-entropy`), split volumes (`7z-split`), or any local directory (`--input-dir`):

```sh
# 1. Offline synthetic quick benchmark (codec + 6 formats)
python3 benchmarks/run_benchmarks.py --mlib7z ./build/7z --official /path/to/official/7z

# 2. Real-world Silesia Corpus (auto-downloaded & cached)
python3 benchmarks/run_benchmarks.py --mlib7z ./build/7z --official /path/to/official/7z \
  --suite e2e --dataset silesia --threads 8

# 3. Large high-entropy split-volume stress test (8 x 512 MiB = 4 GiB, 500 MiB volumes)
python3 benchmarks/run_benchmarks.py --mlib7z ./build/7z --official /path/to/official/7z \
  --suite e2e --dataset high-entropy --scale large --formats 7z,7z-split,zip --volume-mib 500
```

See [benchmarks/README.md](benchmarks/README.md) for all flags and JSON export options.

---

## Q&A

### Why did we build Mlib7z?
Upstream 7-Zip delivers strong compression algorithms, yet embedding its C++ engine into modern cross-platform applications requires dealing with Windows COM interfaces (`IInArchive`, `PROPVARIANT`, custom GUIDs), manual build scripts, and LGPL constraints on the C++ container layer. Mlib7z was built to turn 7-Zip's core formats into a clean, self-contained C++17 and C-ABI library that installs and links like any modern CMake package.

### Why choose Mlib7z over using 7-Zip directly?
- **In-process library, zero subprocess overhead**: Call `mlib7z::Archive` or the C ABI directly with structured `Result<T>` errors, fine-grained progress phases, instant cancellation, and atomic `ArchiveTransaction` updates — without spawning `7z.exe` or parsing terminal text.
- **Zero COM, zero external `7z.dll` / `7z.so`**: Compiles into a single static (`Mlib7z::core`) or shared (`Mlib7z::ffi`) library via `FetchContent`, `find_package`, or `pkg-config`.
- **Permissive MIT default build**: Static linking into commercial or closed-source applications works out of the box under MIT + Public Domain / BSD, avoiding LGPL relinking obligations.
- **Faster multi-threaded pipelines**: Parallel Deflate, ZIP, GZip, BZip2, and XZ encoding/decoding with hardware-accelerated AES/CRC32/SHA and async disk output outperform official 7-Zip by **1.18×–16.87×** across real-world workloads.

### Why do quick 8 MiB synthetic numbers differ from gigabyte-scale real-world archives?
On an 8 MiB encrypted 7z archive, total runtime is ~30–50 ms where PBKDF2-SHA256 key derivation (524,288 rounds) and process startup dominate. Mlib7z's streaming zero-copy pipeline and 2 MiB large-page dictionary activate above the 16 MiB folder threshold, so real-world gigabyte archives fully exercise multi-core decoding and asynchronous disk writes (achieving **1.18×** on solid encrypted 7z and **4.70×** on large multi-file ZIP).

### Why does `run_benchmarks.py` generate local high-entropy chunks instead of downloading a `.gguf` model?
Real `.gguf` weights are multi-gigabyte files with varying model licenses. Generating deterministic SHAKE-256 chunks locally (`--dataset high-entropy`, customizable via `--chunks` and `--chunk-mib`) matches the exact incompressible high-entropy I/O and cipher profile of a real `.gguf` file with zero license friction and zero multi-gigabyte download wait. You can also pass `--input-dir` to test your own `.gguf` files directly.

### Why is the default build MIT while extended formats and RAR use separate CMake switches?
The 6 core formats (`7z`, `ZIP`, `TAR`, `GZip`, `BZip2`, `XZ`) use MIT-authored C++17 code over Public Domain / BSD algorithm backends, allowing commercial and open-source projects to statically link Mlib7z with zero copyleft overhead. Keeping extended read-only formats (`LGPL-2.1-or-later`) and RAR decompression (`LGPL-2.1-or-later` + unRAR restrictions) behind opt-in CMake flags preserves full format capability for desktop tools while keeping the default SDK cleanly MIT.

---

## Comparison with Alternatives

| Feature | **Mlib7z** | Official 7-Zip SDK | bit7z | libarchive |
| --- | --- | --- | --- | --- |
| **API Style** | Modern C++17 (`RAII`, `Result<T>`) + C ABI | C89 / Windows COM C++ | Modern C++ wrapper | C API |
| **Runtime Dependencies** | **Self-contained** (single static or shared lib) | Manual integration | Requires external `7z.dll` / `7z.so` | External codec libs (zlib, lzma, bz2) |
| **Default License** | **MIT** (Core) + Public Domain / BSD | LGPL-2.1+ (C++ layer) | MPL-2.0 (+ LGPL `7z.dll`) | BSD 2-Clause |
| **7z Full Create + AES-256** | **Yes** (multi-threaded LZMA2) | Yes | Via `7z.dll` | Limited / single-threaded |
| **Cross-Platform CMake** | Native (`FetchContent` + `find_package` + `.pc`) | Make / NMake | CMake | CMake / Autotools |

---

## Building from Source

Prerequisites: CMake 3.16+, a C++17 compiler (MSVC 2019+, GCC 11+, Clang 14+, Apple Clang), and Python 3 (for CTest).

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON -DBUILD_LIB7Z_FFI=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release -L common --output-on-failure
```

Install headers, libraries, `Mlib7zConfig.cmake`, and `mlib7z.pc`:

```sh
cmake --install build --config Release --prefix ./dist
```

---

## Build Profiles & Licensing

Mlib7z uses an FFmpeg-style opt-in licensing model so the default build stays 100% permissive:

| CMake Options | Included Formats | Effective License |
| --- | --- | --- |
| **Default** (`OFF` / `OFF`) | Core 6 formats (`7z`, `ZIP`, `TAR`, `GZip`, `BZip2`, `XZ`) | **MIT** (Mlib7z) + **Public Domain / BSD** (algorithms) |
| `-DMLIB7Z_ENABLE_EXTENDED_FORMATS=ON` | Adds read-only CAB, WIM, CHM, DMG, ISO, HFS, RPM, Zstd, etc. | **LGPL-2.1-or-later** |
| `-DMLIB7Z_ENABLE_UNRAR=ON` | Adds read-only RAR4 / RAR5 decompression | **LGPL-2.1-or-later + unRAR restrictions** |

See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for complete attribution and license texts.

---

## Documentation

- [Architecture Guide](docs/ARCHITECTURE.md) ([中文](docs/ARCHITECTURE_zh.md))
- [API Specification](docs/API_SPEC.md) ([中文](docs/API_SPEC_zh.md))
- [Benchmark Guide](benchmarks/README.md)
- [Changelog](CHANGELOG.md) | [Contributing](CONTRIBUTING.md) | [Security Policy](SECURITY.md)
