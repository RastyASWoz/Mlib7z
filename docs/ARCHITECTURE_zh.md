# 架构设计指南

[English](ARCHITECTURE.md) | [中文说明](ARCHITECTURE_zh.md)

**版本**：1.5.0

---

## 1. 四层单向架构

Mlib7z 采用四层单向依赖架构，让 C++17 应用、跨语言 C-ABI 与 CLI 共用同一套核心引擎，结构清晰且零循环依赖。

```text
+-------------------------------------------------------------------+
|                           外部调用方                               |
|             C++17 应用 / Rust / Python / Go / C# / C              |
+---------------------------------+---------------------------------+
                                  |
             +--------------------+--------------------+
             |                                         |
             v                                         v
+-------------------------------+       +---------------------------+
|      L3-A: 7z CLI 前端        |       |   L3-B: 纯 C-ABI (FFI)    |
|  - 参数解析与终端输出          |       |  - 不透明句柄封装          |
|  - 编解码基准测试 (7z b)       |       |  - C++ 异常隔离边界        |
|  - 轻量调用 L2 门面            |       |  - 跨语言动态库导出        |
+---------------+---------------+       +-------------+-------------+
                |                                     |
                +------------------+------------------+
                                   |
                                   v
+-------------------------------------------------------------------+
|                     L2: 现代 C++17 门面层                          |
|                  (mlib7z::Archive / Transaction)                  |
|  - RAII 资源托管与 Result<T> 错误传递                              |
|  - 基于魔数的流式格式探测与分卷解析                                 |
|  - 原子提交的事务性归档更新                                         |
|  - 细粒度同步进度回调与安全取消                                     |
|  - 有界后台异步写盘队列                                             |
+----------------------------------+--------------------------------+
                                   |
                                   v
+-------------------------------------------------------------------+
|                   L1: 核心引擎层 (lib7z_core)                      |
|  - 六大核心格式读写器 (7z, ZIP, TAR, GZip, BZip2, XZ)              |
|  - 多核并发编解码与过滤管线                                         |
|  - 跨平台 FileIO (Win32 / POSIX) 与 iconv 字符集转换               |
|  - 静态注册锚点机制（普通静态链接即可保留全部 Handler）             |
+----------------------------------+--------------------------------+
                                   |
                                   v
+-------------------------------------------------------------------+
|                L0: 算法后端层 (lib7z_algo)                         |
|  - 轻量 C89/C99 算法、哈希与加密原语                               |
|  - 运行时指令集分发 (AES-NI/VAES, PCLMULQDQ CRC32, SHA)            |
|  - 可选 LZMA 解码汇编 (MASM x64 / UASM ELF64 / ARM64 GAS)          |
+-------------------------------------------------------------------+
```

---

## 2. 各层核心职责

### L0 — 算法后端（`third_party/7z-algo/`）
- 提供底层压缩、哈希与加密原语（`LZMA`、`LZMA2`、`PPMd7`、`BwtSort`、`XZ`、`AES`、`SHA-1/256`、`CRC32/64`、`XXH64`）。
- 运行时根据 CPU 特性自动启用硬件指令加速，并在任意平台提供纯 C 回退路径。
- 在 Windows x64（`ml64`）、Linux x64（`uasm`/`asmc`，自动注入 `.note.GNU-stack` 非可执行栈节）与 Linux/macOS ARM64（`LzmaDecOpt.S`）支持可选 `LzmaDecOpt` 汇编加速。

### L1 — 核心引擎（`src/lib7z_core/`）
- 承载归档容器读写器、流抽象、多 Folder/多块工作线程池与格式探测。
- **跨平台 I/O 优化**：
  - Windows：`\\?\` 长路径支持、`FILE_FLAG_SEQUENTIAL_SCAN` 顺序预读、句柄内 `SetFileTime`、2 MiB `MEM_LARGE_PAGES` 大页字典与自动回退；
  - Linux / macOS：`posix_fadvise(POSIX_FADV_SEQUENTIAL)`、`EINTR` 信号中断重试、`futimens` 与 Linux 2 MiB 透明大页（`MADV_HUGEPAGE`）。
- **静态注册保障**：通过自动生成的编译单元锚点，保证下游在 MSVC、GCC、Clang（含 LTO/ThinLTO）下直接静态链接 `Mlib7z::core` 即可自动注册全部核心格式。

### L2 — 现代 C++17 门面（`include/lib7z/mlib7z.hpp`）
- 提供值语义的 `Result<T>` 接口、`mlib7z::Archive` 与 `mlib7z::ArchiveTransaction`。
- 内置安全边界校验：拦截路径穿越（`../`）、约束符号/硬链接落点、限制内存解压上限、取消时清理半成品。
- 通过有界异步写盘队列（`DiskWriteQueue`）将磁盘 I/O 与解码计算解耦，兼顾吞吐与严格落盘顺序。

### L3 — CLI 与 C-ABI 前端（`src/7z/`、`src/lib7z_ffi/`）
- **CLI（`7z`）**：负责参数解析、终端展示与 `7z b` 基准测试。
- **C-ABI（`lib7z_ffi`）**：以 `extern "C"` 导出不透明句柄（`mlib7z_archive_t`），在 Unix 下提供标准版本化 SONAME（`liblib7z_ffi.so.1.5.0 -> .so.1`）与 `mlib7z.pc`，所有入口均有完整 `try/catch` 异常防火墙。

---

## 3. 构建档位与许可边界

Mlib7z 通过独立的 CMake 选项划分格式与许可边界：

1. **默认核心档（`MLIB7Z_ENABLE_EXTENDED_FORMATS=OFF`、`MLIB7Z_ENABLE_UNRAR=OFF`）**：
   - 仅编入 6 大核心格式（`7z`、`ZIP`、`TAR`、`GZip`、`BZip2`、`XZ`）及核心分卷解析。
   - 产物许可：**MIT**（Mlib7z 代码）+ **Public Domain / BSD**（算法层）。
2. **扩展只读档（`MLIB7Z_ENABLE_EXTENDED_FORMATS=ON`）**：
   - 追加可选只读格式（`CAB`、`WIM`、`CHM`、`DMG`、`ISO`、`HFS`、`RPM`、`AR`、`CPIO`、`Z`、`Zstd` 等）。
   - 产物许可：**LGPL-2.1-or-later**。
3. **可选 RAR 只读档（`MLIB7Z_ENABLE_UNRAR=ON`）**：
   - 追加只读 `RAR4` / `RAR5` 解压。
   - 产物许可：**LGPL-2.1-or-later + unRAR 限制条款**。
