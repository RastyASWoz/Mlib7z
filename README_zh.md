# Mlib7z

[English](README.md) | [中文说明](README_zh.md)

Mlib7z 是针对 7-Zip 归档与压缩引擎的现代化 C++17 核心库与纯 C-ABI 绑定层。该项目剥离了上游 7-Zip 代码中对 Windows COM 接口和 GUID 体系的强耦合，提供符合现代标准的 CMake 构建系统、RAII 资源生命周期管理、细粒度进度反馈与中断控制机制，以及适用于多语言调用的 FFI 接口。

---

## 1. 设计目标与分层架构

上游 7-Zip 算法库性能优异，但在嵌入到现代化跨平台工程中时面临若干结构性挑战：
- 强依赖 Windows COM 抽象（`IInArchive`、`ISequentialInStream`、`PROPVARIANT` 及自定义 GUID）；
- 缺乏标准的 CMake 依赖导出与跨平台工程支持；
- 命令行界面交互逻辑与底层归档解析逻辑高度耦合。

Mlib7z 采用自底向上的四层架构解决上述问题：

```text
+-------------------------------------------------------------+
|                          外部消费端                          |
|         C++ 应用 / Rust / Python / Go / C# / Electron       |
+------------------------------+------------------------------+
                               |
            +------------------+------------------+
            |                                     |
            v                                     v
+-------------------------------+   +-------------------------+
|     L3-A: 7z CLI 命令行前端    |   |   L3-B: 纯 C-ABI 导出   |
| - 参数解析与标准输入输出       |   | - 不透明句柄范式        |
| - 进度与统计信息展示           |   | - 严禁 C++ 异常穿透     |
| - 作为 L2 门面的轻量封装层    |   | - 动态链接库独立导出    |
+---------------+---------------+   +-------------+-----------+
                |                                 |
                +----------------+----------------+
                                 |
                                 v
+-------------------------------------------------------------+
|                     L2: 现代 C++17 门面                      |
|                   (namespace mlib7z::Archive)               |
| - RAII 资源管理与生命周期控制                                |
| - 单轨 Result<T> 值语义错误流转                             |
| - 基于文件头魔数的自动格式嗅探                               |
| - 事务型原子更新机制 (ArchiveTransaction)                   |
| - 同步进度回调机制与毫秒级取消响应                          |
+------------------------------+------------------------------+
                               |
                               v
+-------------------------------------------------------------+
|                 L1: 核心引擎底层 (lib7z_core)                |
| - 归档 Handler 抽象与流式 I/O 适配                          |
| - 编解码器注册表与跨平台 iconv 编码转换支持                 |
| - Windows 超长路径规范化与解压炸弹防御                      |
+------------------------------+------------------------------+
                               |
                               v
+-------------------------------------------------------------+
|              L0: 纯 C 算法底层 (lib7z_algo)                 |
| - 严密优化的 C89 算法实现 (LZMA, LZMA2, Deflate, BZip2)     |
| - 架构专用优化汇编例程 (x86_64, ARM64)                      |
+-------------------------------------------------------------+
```

---

## 2. 格式支持矩阵

Mlib7z 聚焦于常用容器与流式压缩格式。

| 格式 | 类型 | 读取 / 列表 | 解压提取 | 归档创建 | 增量修改 | 加密支持 |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **7z** | 容器 | 支持 | 支持 (含进度/取消) | 支持 (LZMA/LZMA2/Copy) | 支持 (原子替换) | AES-256 (数据与头加密) |
| **ZIP** | 容器 | 支持 | 支持 (含进度/取消) | 支持 (Deflate/Store) | 支持 (原子替换) | ZipCrypto / AES-256 |
| **TAR** | 容器 | 支持 | 支持 (软链接/硬链接)| 支持 (POSIX ustar) | 支持 (重新打包) | 不适用 |
| **GZip** | 单流 | 支持 | 支持 | 支持 | 不适用 | 不适用 |
| **BZip2** | 单流 | 支持 | 支持 | 支持 | 不适用 | 不适用 |
| **XZ** | 单流 | 支持 | 支持 | 支持 | 不适用 | 不适用 |
| **RAR** | 容器 | 支持 | 支持 | 不支持 (格式私有规范限制) | 不支持 | RAR4 / RAR5 (核心只读) |
| *镜像与包* | 只读 | 支持 | 支持 | 不支持 | 不支持 | ISO, CAB, WIM, DMG, DEB, RPM |

> [!TIP]
> **性能与基准**：2026-11-28 的 Release 实测中，LZMA 单线程解压达到 **146,672 KiB/s（+1.6%）**，Deflate 达到 **554,110 KiB/s（+78.4%）**，对比官方 7-Zip 26.01。编解码评分与端到端归档数据见[第 6 节](#6-基准测试与性能分析-benchmark--performance)。

---

## 3. C++17 快速上手

### 3.1 带进度的归档解压

```cpp
#include <lib7z/mlib7z.hpp>
#include <iostream>

int main() {
    auto opened = mlib7z::Archive::open("input.7z", "optional_password");
    if (!opened) {
        std::cerr << "打开失败，错误码: " << static_cast<int>(opened.error()) << "\n";
        return 1;
    }

    auto& archive = *opened.value();

    mlib7z::ExtractOptions options;
    options.onProgress = [](const mlib7z::ProgressInfo& info) -> bool {
        std::cout << "正在解压: " << info.currentItem
                  << " (" << info.completedItems << "/" << info.totalItems << ")\r";
        return true; // 返回 false 将立即安全中断解压并清理临时半成品文件
    };

    auto result = archive.extractAll("./output_dir", options);
    if (!result) {
        std::cerr << "解压失败: " << static_cast<int>(result.error()) << "\n";
        return 1;
    }

    std::cout << "\n解压完成。\n";
    return 0;
}
```

### 3.2 事务型增量修改

```cpp
#include <lib7z/mlib7z.hpp>

int main() {
    mlib7z::ArchiveTransaction tx("data.zip");
    tx.addFile("local_config.json", "config/config.json");
    tx.remove("obsolete/*");
    tx.rename("old_name.txt", "new_name.txt");

    auto commitResult = tx.commit(); // 原子替换目标文件，失败则自动回滚
    return commitResult ? 0 : 1;
}
```

---

## 4. 跨语言 C-ABI 支持

针对 Python、Rust、C#、Go 等语言环境，`lib7z_ffi` 导出标准纯 C 函数，使用不透明指针隐藏底层 C++ 细节，并保证无任何 C++ 异常逃逸。

头文件：`<lib7z/ffi/lib7z.h>`

```c
#include <lib7z/ffi/lib7z.h>
#include <stdio.h>

int on_progress(const mlib7z_progress_info_t* info, void* user_data) {
    printf("已处理字节数: %llu\r", (unsigned long long)info->total_bytes_processed);
    return 0; // 返回非 0 中断操作
}

int main(void) {
    mlib7z_archive_t archive = NULL;
    lib7z_error_t err = mlib7z_open_file("archive.7z", NULL, &archive);
    if (err != LIB7Z_OK) return 1;

    size_t count = 0;
    mlib7z_item_count(archive, &count);
    printf("归档条目数: %zu\n", count);

    mlib7z_extract_all_with_progress(archive, "./dist", on_progress, NULL);
    mlib7z_close(archive);
    return 0;
}
```

---

## 5. 构建与测试

### 5.1 环境要求
- CMake 3.16 及以上版本
- 支持 C++17 的编译器（MSVC 2019+、GCC 9+、Clang 10+）
- Python 3（用于执行自动化测试集）

### 5.2 构建指令

```sh
# 配置工程
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON -DBUILD_LIB7Z_FFI=ON

# 编译所有目标
cmake --build build --config Release --parallel

# 执行自动化测试集
ctest --test-dir build -C Release --output-on-failure
```

### 5.3 测试基准
工程通过 CTest 维护了自动化测试套件：
- 流式 I/O 与内存流的基础单元测试；
- 各格式解析器及元数据查询测试；
- C-ABI 跨语言绑定与 Python ctypes 互操作测试；
- Windows 超长路径（> 260 字符）解压与 `\\?\` 前缀透明处理；
- 极端边界鲁棒性：0 字节输入、截断报头、100GiB ZIP64 解压前尺寸拦截防御；
- 兼容 LLVM libFuzzer 的回归测试入口。

---

## 6. 基准测试与性能分析 (Benchmark & Performance)

以下数据实测于 **2026-11-28**，使用同步后的 v1.2.0 源码与官方 **7-Zip 26.01 x64**。环境：AMD Ryzen 7 9700X（8 核 / 16 线程）、Windows 11 x64（build 26200）、MSVC 14.44 Release，启用 LTO 和 MASM x64 LZMA 解码器。

### 6.1 编解码基准口径

- 双方使用原生 `7z b` 负载，对齐 `GenerateLz` 输入和 26.01 MIPS 计分常数；分别运行 **1、4 线程**，数据为 **3 轮平均值**。
- LZMA 使用 **64 KiB 字典**：`7z b 3 -md16 -mmt1`，四线程改为 `-mmt4`。
- Deflate 使用 `-mm=Deflate:x5`，负载为 **4 MiB + 64 KiB**。Mlib7z 添加 `-md22`；官方不传 `-md`，从其 22–25 缓冲区扫描结果中选取第 22 行对比。
- 差异 = `(Mlib7z / 官方 - 1) × 100%`，正值表示速度或评分更高。编解码微基准测量内存中的算法性能，实际归档与磁盘操作另列于下表。

编解码对比按顺序启动两个可执行文件，读取原生 benchmark 输出。LZMA 取 `Avr` 行的速度与 Rating 列，以及 `Tot` 行的综合 Rating；Deflate 分别取双方三轮标为 `22:` 的结果求平均。将下方路径替换为实际 Release 产物与官方 7-Zip 的位置即可运行：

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

### 6.2 编解码实测结果

#### LZMA（`-md16`）

| 线程 | 指标 | Mlib7z | 官方 7-Zip 26.01 | 差异 |
|---|---|---:|---:|---:|
| `-mmt1` | 压缩速度 | 18,322 KiB/s | 17,809 KiB/s | +2.9% |
|  | 解压速度 | 146,672 KiB/s | 144,429 KiB/s | +1.6% |
|  | 压缩评分 | 16,323 MIPS | 15,866 MIPS | +2.9% |
|  | 解压评分 | 11,634 MIPS | 11,456 MIPS | +1.6% |
|  | 综合评分 | 13,978 MIPS | 13,661 MIPS | +2.3% |
| `-mmt4` | 压缩速度 | 45,803 KiB/s | 44,162 KiB/s | +3.7% |
|  | 解压速度 | 573,535 KiB/s | 561,944 KiB/s | +2.1% |
|  | 压缩评分 | 40,805 MIPS | 39,344 MIPS | +3.7% |
|  | 解压评分 | 45,556 MIPS | 44,636 MIPS | +2.1% |
|  | 综合评分 | 43,180 MIPS | 41,990 MIPS | +2.8% |

#### Deflate（`-mm=Deflate:x5`）

| 线程 | 指标 | Mlib7z | 官方 7-Zip 26.01 | 差异 |
|---|---|---:|---:|---:|
| `-mmt1` | 压缩速度 | 74,373 KiB/s | 43,337 KiB/s | +71.6% |
|  | 解压速度 | 554,110 KiB/s | 310,567 KiB/s | +78.4% |
|  | 压缩评分 | 28,635 MIPS | 16,686 MIPS | +71.6% |
|  | 解压评分 | 21,522 MIPS | 11,731 MIPS | +83.5% |
|  | 综合评分 | 25,079 MIPS | 14,208 MIPS | +76.5% |
| `-mmt4` | 压缩速度 | 285,331 KiB/s | 150,159 KiB/s | +90.0% |
|  | 解压速度 | 2,111,718 KiB/s | 1,105,715 KiB/s | +91.0% |
|  | 压缩评分 | 109,859 MIPS | 57,815 MIPS | +90.0% |
|  | 解压评分 | 81,986 MIPS | 41,733 MIPS | +96.5% |
|  | 综合评分 | 95,923 MIPS | 49,774 MIPS | +92.7% |

### 6.3 端到端归档实测结果

使用合成混合数据和结构化数据运行一次，覆盖归档解析、编解码、标注场景的加密、CRC，以及解压时的磁盘写入。吞吐按未压缩数据量计算；耗时比 = `Mlib7z 耗时 / 官方耗时`，**小于 1.00 表示更快**。GZip 列表/打开的吞吐为载荷大小除以打开耗时，不是解压速度。

端到端负载在计时前生成：

| 负载 | 数据与归档设置 |
|---|---|
| 加密 solid 7z 分卷 | 4 个 32 MiB 文件，每 1 MiB 由 512 KiB 随机字节、256 KiB 低熵变换数据及其逆序副本组成。使用官方 7-Zip，以 `-t7z -m0=lzma2 -mx5 -pBench123 -mhe=on -v60m` 创建归档。 |
| 独立 7z folder | 16 个 8 MiB 结构化文件，参数为 `-t7z -m0=lzma2:d=4m -ms=off -pBench123 -mx5`。 |
| 小文件 | 500 个文件，每个包含 4,096 字节随机数据及重复 200 次的 `archive benchmark` 文本；以 `-mx5` 创建 7z 和 ZIP。 |
| ZIP | 16 个 4 MiB 结构化文件，参数为 `-tzip -mx5`，加密场景另加 `-mem=AES256 -pBench123`。 |
| 单文件流 | 1 个 32 MiB 结构化文件；GZip 使用 Python gzip 级别 5，XZ 与 BZip2 分别使用 `-txz -mx5`、`-tbzip2 -mx5` 创建。 |

结构化数据重复使用一个包含随机片段及低熵变换字节的 1 MiB 块，每 MiB 更新其中 8 KiB。双方使用同一批生成文件，每轮运行重新生成随机字节。

读取/校验对比使用官方 7-Zip 创建的同一个归档，GZip 则由 Python 创建。完整性校验运行 `t`，解压运行 `x -y -o<directory>`，GZip 打开/列表运行 `l`；加密场景传入对应密码。使用 `time.perf_counter()` 测量每个子进程从启动到退出的耗时，先运行官方 7-Zip，再运行 Mlib7z。数据准备与输出校验不计时，解压使用各自独立的输出目录。XZ/BZip2 压缩则分别测量两个工具各自创建归档的耗时。

| 场景 | Mlib7z (MiB/s) | 官方 7-Zip (MiB/s) | 耗时比 |
|---|---:|---:|---:|
| 7z LZMA2 + AES 分卷校验（128 MiB） | 145.3 | 157.6 | 1.09x |
| 7z LZMA2 + AES 分卷解压（128 MiB） | 136.4 | 149.4 | 1.10x |
| 7z 16 个 folder + AES 校验（128 MiB） | 946.2 | 410.6 | 0.43x |
| 7z 16 个 folder + AES 解压（128 MiB） | 784.2 | 365.2 | 0.47x |
| 7z 500 个小文件解压 | 15.3 | 10.6 | 0.69x |
| ZIP 500 个小文件解压 | 12.0 | 12.0 | 1.00x |
| ZIP Deflate 16 个文件校验（64 MiB） | 632.6 | 341.7 | 0.54x |
| ZIP Deflate 16 个文件解压（64 MiB） | 513.7 | 287.1 | 0.56x |
| ZIP WinZip AES 16 个文件校验（64 MiB） | 587.5 | 318.2 | 0.54x |
| GZip 列表/打开（32 MiB） | 763.2 | 1980.2 | 2.59x |
| GZip 校验（32 MiB） | 274.0 | 292.7 | 1.07x |
| XZ 压缩（32 MiB） | 110.8 | 102.8 | 0.93x |
| XZ 校验（32 MiB） | 747.0 | 654.2 | 0.88x |
| BZip2 压缩（32 MiB） | 155.4 | 149.1 | 0.96x |
| BZip2 校验（32 MiB） | 122.2 | 82.7 | 0.68x |

### 6.4 实现说明

- LZMA 解码使用当前架构选择的汇编后端，其他配置保留可移植 C 回退实现。
- Deflate 使用紧凑 Huffman 查找表与连续内存复制；实际归档路径还包含硬件加密/CRC、folder 级并行解码和异步输出。
- 本轮实测中，Deflate 和独立 folder 场景提升明显；加密 solid 7z 分卷与 GZip 打开/校验仍慢于官方参考。

---

## 7. 技术规格文档

工程设计细节与接口参考文档存放于 `docs/` 目录：
- [架构设计规范 (docs/ARCHITECTURE_zh.md)](docs/ARCHITECTURE_zh.md)：层次结构划分与依赖流动原则。
- [接口设计规格书 (docs/API_SPEC_zh.md)](docs/API_SPEC_zh.md)：完整的 C++17 与 C-ABI 接口参考手册。

---

## 8. 许可与版权说明

本项目基于 Igor Pavlov 的 7-Zip 算法实现进行重构与封装：
- 核心算法与底层编解码实现遵循 GNU LGPL v2.1（或更高版本）；RAR 解压逻辑包含 unRAR 特殊限制声明。
- 现代化 C++ 门面、事务层及 C-ABI 包装层代码采用 MIT 许可证授权。
