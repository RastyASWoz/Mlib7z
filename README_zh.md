# Mlib7z

[English](README.md) | [中文说明](README_zh.md)

[![CI](https://github.com/RastyASWoz/Mlib7z/actions/workflows/ci.yml/badge.svg)](https://github.com/RastyASWoz/Mlib7z/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/RastyASWoz/Mlib7z)](https://github.com/RastyASWoz/Mlib7z/releases)
[![License: MIT (Core)](https://img.shields.io/badge/license-MIT%20(Core)-blue.svg)](LICENSE)
[![C++17](https://img.shields.io/badge/standard-C%2B%2B17-blue.svg)](CMakeLists.txt)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](.github/workflows/ci.yml)

**面向现代 C++17 与纯 C-ABI 的高性能跨平台 7-Zip 归档库 —— 默认纯 MIT 许可、零 COM、多线程、单库自包含。**

Mlib7z 基于 RAII、`Result<T>` 错误语义与标准 CMake 工程体系重构了 7-Zip 容器与编解码管线，并提供面向 Rust、Python、Go、C# 的稳定 C-ABI。无需外挂 `7z.dll`，开箱支持 **7z、ZIP、TAR、GZip、BZip2、XZ** 六大核心格式。

---

## 核心特性

- **默认纯 MIT 许可**：六大核心格式由 MIT 自研 C++17 代码驱动，底层算法为 Public Domain 与 BSD 宽松组件；扩展只读格式与 RAR 解压均采用 CMake 可选开关隔离。
- **零 COM、单库自包含**：提供标准 CMake 目标（`Mlib7z::core`、`Mlib7z::ffi`）与 `pkg-config`（`mlib7z.pc`），一行 `FetchContent` 或 `find_package` 即可接入。
- **全链路多线程与硬件加速**：支持 LZMA2 / Deflate / BZip2 / XZ 多核并发，运行时自动启用 AES-NI/VAES、PCLMULQDQ CRC32、SHA-NI、2 MiB 大页/THP 与 x86-64/ARM64 LZMA 汇编解码。
- **内存安全与防护**：内置路径穿越拦截、符号/硬链接安全边界、内存解压上限保护，CI 持续运行 Clang ASan + UBSan + 严格 LSan 门禁。
- **原子事务修改**：通过 `mlib7z::ArchiveTransaction` 暂存增删改操作，提交时原子替换目标归档。

---

## 核心格式支持（默认 MIT 档）

| 格式 | 读取 / 列表 | 解压 | 创建 | 原子修改 | 加密 |
| --- | :---: | :---: | :---: | :---: | :---: |
| **7z** | 支持 | 支持 | LZMA / LZMA2 / Copy | 支持 | AES-256（数据与文件头） |
| **ZIP** | 支持 | 支持 | Deflate / Store | 支持 | ZipCrypto / WinZip AES-256 |
| **TAR** | 支持 | 支持（含链接与权限） | POSIX ustar | 支持 | — |
| **GZip** | 支持 | 支持 | 多线程 | — | — |
| **BZip2** | 支持 | 支持 | 多线程 | — | — |
| **XZ** | 支持 | 支持 | 多线程 | — | — |

---

## 快速接入

### 1. CMake `FetchContent`（30 秒集成）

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

同时支持 `find_package(Mlib7z REQUIRED)`（`Mlib7z::core` / `Mlib7z::ffi`）及 Linux/macOS 下的 `pkg-config --cflags --libs mlib7z`。

### 2. 带进度与取消的解压（C++17）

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
        return true; // 返回 false 立即安全取消并清理半成品
    };

    if (auto res = (*opened)->extractAll("./output", opts); !res) {
        std::cerr << "Extract failed: " << static_cast<int>(res.error()) << "\n";
        return 1;
    }
    return 0;
}
```

### 3. 事务性归档修改（C++17）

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

### 4. 纯 C-ABI 调用（`<lib7z/ffi/lib7z.h>`）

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

## 性能基准（Benchmark）

以下全部数据均在 **AMD Ryzen 7 9700X (8 核 16 线程)** 平台实测，横向对比 **官方 7-Zip 26.01 x64**，同时列出**真实世界大数据集**与**合成基准**，方便客观评估与复现。

### 1. 真实世界大数据集基准（Windows 11 x64，MSVC Release + LTO + MASM）

真实数据集构建方式公开透明：
- **Silesia + Blender（`1,131 MiB`）**：由公开标准压缩语料 [Silesia Corpus](https://sun.aei.polsl.pl/~sdeor/corpus/silesia.zip)（~202 MiB 文本/源码/XML/数据库/可执行文件）与开源 Blender 示例工程素材（~929 MiB）组合构建；
- **Linux Kernel 源码树（`1,411 MiB`）**：完整 Linux 内核源码目录（约 8.5 万个小文件），分别打包为 `.tar.xz`、`.tar.gz`、`.tar.bz2`；
- **真实大模型权重（`5,496 MiB` / `1,374 MiB`）**：真实量化 `.gguf` 模型权重文件，切分为 `8 × 687 MiB` 高熵不可压缩大块；
- **Mozilla 二进制（`49 MiB`）**：Silesia Corpus 中的 `mozilla` 文件，用于单流 GZip / XZ / BZip2 压缩对比。

#### 真实数据集解压对比

| 真实数据集场景 | 原始大小 | Mlib7z | 官方 7-Zip 26.01 | Bandizip | 相对 7-Zip 提速 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ZIP` Deflate（8 × 687 MiB 真实 `.gguf` 权重） | 5,496 MiB | **2.42 s** (2,271 MiB/s) | 11.38 s (483 MiB/s) | 4.67 s (1,176 MiB/s) | **4.70×** |
| `7z` 非固实 LZMA2（8 × 687 MiB 真实 `.gguf` 权重） | 5,496 MiB | 3.52 s (1,564 MiB/s) | **2.99 s** (1,836 MiB/s) | 3.30 s (1,665 MiB/s) | 0.85× |
| `7z` 固实 LZMA2 + AES-256 分卷（Silesia + Blender） | 1,131 MiB | **3.58 s** (316 MiB/s) | 4.21 s (269 MiB/s) | 4.39 s (258 MiB/s) | **1.18×** |
| `ZIP` WinZip AES-256 混合多文件（Silesia + Blender） | 1,131 MiB | **5.03 s** (225 MiB/s) | 6.72 s (168 MiB/s) | 16.96 s (67 MiB/s) | **1.34×** |
| `tar.gz` Linux Kernel 源码 | 1,411 MiB | **1.20 s** (1,181 MiB/s) | 2.87 s (491 MiB/s) | 29.07 s (48 MiB/s) | **2.39×** |
| `tar.bz2` Linux Kernel 源码 | 1,411 MiB | **3.56 s** (396 MiB/s) | 7.60 s (186 MiB/s) | 14.94 s (94 MiB/s) | **2.13×** |
| `tar.xz` Linux Kernel 源码 | 1,411 MiB | 0.65 s (2,157 MiB/s) | **0.58 s** (2,449 MiB/s) | 0.60 s (2,353 MiB/s) | 0.89× |

#### 真实数据集压缩对比（8 线程）

| 真实数据集场景 | 原始大小 | Mlib7z | 官方 7-Zip 26.01 | Bandizip | 相对 7-Zip 提速 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ZIP` `-mx5`（Silesia） | 202 MiB | **0.58 s** (347 MiB/s) | 3.80 s (53 MiB/s) | 0.60 s (336 MiB/s) | **6.55×** |
| `ZIP` AES-256 `-mx5`（Silesia） | 202 MiB | **0.59 s** (340 MiB/s) | 3.81 s (53 MiB/s) | 0.74 s (273 MiB/s) | **6.46×** |
| `ZIP` `-mx1`（Blender） | 929 MiB | **1.84 s** (504 MiB/s) | 2.81 s (331 MiB/s) | 2.62 s (355 MiB/s) | **1.53×** |
| `ZIP` `-mx1`（1.37 GiB 真实 `.gguf` 权重） | 1,374 MiB | **1.68 s** (818 MiB/s) | 16.53 s (83 MiB/s) | 4.20 s (327 MiB/s) | **9.84×** |
| `7z` `-mx1`（Blender） | 929 MiB | **4.49 s** (207 MiB/s) | 4.61 s (201 MiB/s) | 5.05 s (184 MiB/s) | **1.03×** |
| `7z` `-mx5`（Silesia） | 202 MiB | 17.98 s (11 MiB/s) | 16.41 s (12 MiB/s) | **12.98 s** (16 MiB/s) | 0.91× |
| `7z` AES-256 `-mx5`（Silesia） | 202 MiB | 18.70 s (11 MiB/s) | 17.57 s (12 MiB/s) | **13.84 s** (15 MiB/s) | 0.94× |
| `GZip` `-mx5`（Silesia `mozilla`） | 49 MiB | **0.15 s** (322 MiB/s) | 2.53 s (19 MiB/s) | 0.18 s (270 MiB/s) | **16.87×** |
| `XZ` `-mx5`（Silesia `mozilla`） | 49 MiB | **2.20 s** (22 MiB/s) | 5.99 s (8 MiB/s) | 5.46 s (9 MiB/s) | **2.72×** |
| `BZip2` `-mx5`（Silesia `mozilla`） | 49 MiB | 0.47 s (104 MiB/s) | **0.45 s** (109 MiB/s) | — | 0.96× |

### 2. 编解码微基准（`7z b`，Windows MSVC + MASM 与 Linux WSL2 GCC 13.3 + UASM）

| 编解码器与线程 | 指标 | Windows Mlib7z | Windows 官方 7-Zip | 吞吐比 (M/O) | Linux Mlib7z (GCC + UASM) |
| --- | --- | ---: | ---: | ---: | ---: |
| **LZMA `-md16` (1T)** | 压缩 / 解压 (KiB/s) | 18,451 / **148,607** | 17,942 / 145,574 | **1.03× / 1.02×** | 14,474 / 127,338 |
| **LZMA `-md16` (4T)** | 压缩 / 解压 (KiB/s) | 45,696 / **573,882** | 43,936 / 497,475 | **1.04× / 1.15×** | 36,094 / 528,658 |
| **Deflate:x5 `-md22` (1T)** | 压缩 / 解压 (KiB/s) | **79,124 / 570,742** | 42,303 / 311,944 | **1.87× / 1.83×** | 79,201 / 551,924 |
| **Deflate:x5 `-md22` (4T)** | 压缩 / 解压 (KiB/s) | **311,363 / 2,273,935** | 163,175 / 1,043,809 | **1.91× / 2.18×** | 296,667 / 2,183,302 |

### 3. 合成数据快速端到端验证（8 MiB，`-mx5 -mmt4`，Windows x64）

| 格式 | 压缩 (M / O) | 校验 (M / O) | 解压 (M / O) |
| --- | ---: | ---: | ---: |
| **GZip** | **236.7** / 72.4 MiB/s (**3.27×**) | 436.3 / 443.3 MiB/s | 373.8 / 381.2 MiB/s |
| **BZip2** | **53.5** / 30.6 MiB/s (**1.75×**) | **147.6** / 92.5 MiB/s (**1.60×**) | **145.9** / 91.2 MiB/s (**1.60×**) |
| **ZIP WinZip-AES** | **228.9** / 150.8 MiB/s (**1.52×**) | 392.9 / 389.1 MiB/s | 321.9 / 328.5 MiB/s |
| **ZIP Deflate** | **225.0** / 170.7 MiB/s (**1.32×**) | 413.7 / 411.2 MiB/s | **359.3** / 339.1 MiB/s (**1.06×**) |
| **XZ** | 104.5 / 106.1 MiB/s | **447.4** / 348.6 MiB/s (**1.28×**) | **376.2** / 328.8 MiB/s (**1.14×**) |
| **TAR** | **499.9** / 413.8 MiB/s (**1.21×**) | 403.5 / 504.5 MiB/s | 301.6 / 387.9 MiB/s |
| **7z LZMA2 + AES** | 73.0 / 95.2 MiB/s | 180.1 / 246.9 MiB/s | 158.1 / 215.9 MiB/s |

### 一键本地复现

[benchmarks/run_benchmarks.py](benchmarks/run_benchmarks.py) 仅依赖 Python 3 标准库，支持离线合成数据、自动下载并缓存公开真实语料（`silesia`、`linux-kernel`）、本地确定性高熵多块数据（`high-entropy`）、分卷归档（`7z-split`）或任意本地真实目录（`--input-dir`）：

```sh
# 1. 离线合成数据快速对比（编解码 + 6 大格式）
python3 benchmarks/run_benchmarks.py --mlib7z ./build/7z --official /path/to/official/7z

# 2. 真实 Silesia Corpus 对比（自动下载并缓存）
python3 benchmarks/run_benchmarks.py --mlib7z ./build/7z --official /path/to/official/7z \
  --suite e2e --dataset silesia --threads 8

# 3. 大体积高熵分卷压测（8 × 512 MiB = 4 GiB，500 MiB 分卷）
python3 benchmarks/run_benchmarks.py --mlib7z ./build/7z --official /path/to/official/7z \
  --suite e2e --dataset high-entropy --scale large --formats 7z,7z-split,zip --volume-mib 500
```

更多参数与 JSON 导出说明见 [benchmarks/README.md](benchmarks/README.md)。

---

## Q&A

### 为什么要开发 Mlib7z？
官方 7-Zip 拥有出色的底层压缩算法，但将它的 C++ 引擎直接嵌入现代跨平台应用门槛很高：强耦合 Windows COM 接口（`IInArchive`、`PROPVARIANT`、自定义 GUID）、缺乏原生 CMake 目标导出，且 C++ 容器层受 LGPL 约束。开发 Mlib7z 的初衷，就是把 7-Zip 核心格式重塑为一个干净、自包含、符合现代 C++17 与 C-ABI 工程习惯的基础库。

### 为什么选用 Mlib7z，相比直接使用 7-Zip 有什么优点？
- **进程内原生调用，告别子进程拼命令行**：直接通过 `mlib7z::Archive` 或纯 C-ABI 获得结构化 `Result<T>` 错误码、分阶段实时进度、即时安全取消与原子事务修改（`ArchiveTransaction`），无需拉起 `7z.exe` 并解析终端输出。
- **零 COM、无需外挂 `7z.dll` / `7z.so`**：通过 `FetchContent`、`find_package` 或 `pkg-config` 一行集成，单静态库或动态库自包含分发。
- **默认纯 MIT 许可**：默认 6 大核心格式为 MIT + Public Domain / BSD，商业与闭源项目可直接静态链接，省去 LGPL 动态重链接的合规负担。
- **更强的多线程吞吐**：多核并行的 Deflate、ZIP、GZip、BZip2、XZ 管线配合硬件 AES/CRC32/SHA 与异步写盘，在真实大数据集上相比官方 7-Zip 实现 **1.18×–16.87×** 加速。

### 为什么 8 MiB 快速合成测试与 GB 级真实归档的表现不同？
8 MiB 加密 7z 单次仅耗时 30–50 ms，进程启动与 PBKDF2-SHA256（524,288 轮）密钥派生开销占比大。Mlib7z 的流式零拷贝管线与 2 MiB 大页字典在 Folder ≥ 16 MiB 时启用，因此在 GB 级真实归档中多核解码与异步写盘优势才会完全释放（固实加密 7z 达 **1.18×**、5.4 GiB 多文件 ZIP 解压达 **4.70×**）。

### 为什么复现脚本使用本地高熵块，而不是直接下载真实 `.gguf` 模型文件？
真实 `.gguf` 权重动辄数 GB 且各自带有不同的模型授权协议。通过 `--dataset high-entropy`（支持 `--chunks` 和 `--chunk-mib` 自由调整）在本地确定性生成 SHAKE-256 高熵多块，既能复现与真实 `.gguf` 等价的不可压缩高熵 I/O 与加解密特征，又免去了版权风险和漫长下载；如果需要测手头的真实 `.gguf` 文件，直接传入 `--input-dir` 即可。

### 为什么默认构建采用 MIT 许可，而扩展格式与 RAR 通过独立 CMake 开关开启？
核心 6 大格式（`7z`、`ZIP`、`TAR`、`GZip`、`BZip2`、`XZ`）由 MIT 自研 C++17 代码与 Public Domain / BSD 算法层构成，商业和开源项目可直接静态链接。将扩展只读格式（`LGPL-2.1-or-later`）与 RAR 解压（`LGPL-2.1-or-later` + unRAR 限制）拆分为可选开关，既满足桌面端工具的全格式需求，也让默认 SDK 保持纯粹的 MIT 许可。

---

## 方案对比

| 特性 | **Mlib7z** | 官方 7-Zip SDK | bit7z | libarchive |
| --- | --- | --- | --- | --- |
| **接口风格** | 现代 C++17（`RAII` / `Result<T>`）+ 纯 C-ABI | C89 / Windows COM C++ | 现代 C++ 封装 | C API |
| **运行时依赖** | **单库自包含**（静态库或动态库） | 需手动拼装源码 | 依赖外部 `7z.dll` / `7z.so` | 依赖外部 zlib/lzma/bz2 |
| **默认许可** | **MIT**（核心）+ Public Domain / BSD | LGPL-2.1+（C++ 层） | MPL-2.0（+ LGPL `7z.dll`） | BSD 2-Clause |
| **7z 完整写入 + AES-256** | **支持**（多线程 LZMA2） | 支持 | 通过 `7z.dll` | 受限 / 单线程 |
| **跨平台构建集成** | 原生 CMake（`FetchContent` + `find_package` + `.pc`） | Make / NMake | CMake | CMake / Autotools |

---

## 从源码构建

环境要求：CMake 3.16+、C++17 编译器（MSVC 2019+ / GCC 11+ / Clang 14+ / Apple Clang）、Python 3（运行 CTest）。

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON -DBUILD_LIB7Z_FFI=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release -L common --output-on-failure
```

安装头文件、库文件、`Mlib7zConfig.cmake` 与 `mlib7z.pc`：

```sh
cmake --install build --config Release --prefix ./dist
```

---

## 构建档位与开源许可

采用 FFmpeg 式分级授权模型，默认构建保持 100% 宽松协议：

| CMake 选项 | 包含格式 | 产物许可 |
| --- | --- | --- |
| **默认档**（全 `OFF`） | 核心 6 大格式（`7z`、`ZIP`、`TAR`、`GZip`、`BZip2`、`XZ`） | **MIT**（Mlib7z）+ **Public Domain / BSD**（算法层） |
| `-DMLIB7Z_ENABLE_EXTENDED_FORMATS=ON` | 追加只读 CAB、WIM、CHM、DMG、ISO、HFS、RPM、Zstd 等 | **LGPL-2.1-or-later** |
| `-DMLIB7Z_ENABLE_UNRAR=ON` | 追加只读 RAR4 / RAR5 解压 | **LGPL-2.1-or-later + unRAR 限制条款** |

完整版权归属与协议原文见 [LICENSE](LICENSE) 与 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。

---

## 文档导航

- [架构设计指南](docs/ARCHITECTURE_zh.md)（[English](docs/ARCHITECTURE.md)）
- [API 接口规格书](docs/API_SPEC_zh.md)（[English](docs/API_SPEC.md)）
- [基准测试说明](benchmarks/README.md)
- [更新日志](CHANGELOG.md) | [贡献指南](CONTRIBUTING.md) | [安全策略](SECURITY.md)
