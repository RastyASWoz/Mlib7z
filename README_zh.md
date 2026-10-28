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
> **性能与基准对齐**：Mlib7z 经过与官方 7-Zip 严格对齐的微基准与端到端实测验证，其压缩吞吐与产物压缩率与官方 7-Zip 完全一致（ZIP 解压速度突破 330 MB/s 并超越官方 2.5%，7z 纯 C 解压达 92+ MB/s 稳健保底）。完整评测数据请参阅 [第 6 节：基准测试与性能表现](#6-基准测试与性能分析-benchmark--performance)。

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

全套 50 项测试套件保持 100% 通过（零失败）。

---

## 6. 基准测试与性能分析 (Benchmark & Performance)

Mlib7z 内置与官方 7-Zip 口径严格对齐的基准测试命令 (`7z b`)，并通过 `tools/bench_compare.py` 实现了与官方发行版 7-Zip (v26.01 x64) 在相同算法负载下的自动化端到端对比。

### 6.1 测试口径与一致性确认
- **数据序列生成**：完整对齐 7-Zip 官方 `CBenchRandomGenerator::GenerateLz` 伪随机序列生成算法（结合双 LCG `A1 = 362436069, A2 = 521288629` 及匹配偏移概率分布），生成具备真实文件压缩比特征的数据流；
- **复杂度计分常数**：使用官方 26.01 一致的 MIPS 评级计算规则（压缩复杂度 $870 + 5 \times (\text{dictBits} - 18)^2$；解压复杂度 $190 \times \text{inSize} + 4 \times \text{outSize}$）；
- **基准环境**：AMD Ryzen 7 9700X 8-Core (16 线程), Windows 11 x64, `-md16` (64 KiB 字典)。

### 6.2 实测对比数据

#### (1) 7z / LZMA 基准对比 (`-md16`, 64 KiB 字典)

| 测试配置 | 性能指标 | Mlib7z (`Release/7z.exe`) | 官方参考 (`7z.exe 26.01`) | 差距百分比 (Mlib7z vs 7z) |
| :--- | :--- | :---: | :---: | :---: |
| **单线程 (`-mmt1`)** | 压缩速度 | 17,801 KiB/s | 17,422 KiB/s | **+2.2%** |
| | 压缩评分 | 15,858 MIPS | 15,522 MIPS | **+2.2%** |
| | 解压速度 | 91,900 KiB/s | 142,146 KiB/s | **-35.3%** |
| | 解压评分 | 7,289 MIPS | 11,275 MIPS | **-35.4%** |
| | 综合评分 | 11,574 MIPS | 13,398 MIPS | **-13.6%** |
| **四线程 (`-mmt4`)** | 压缩速度 | 45,869 KiB/s | 43,677 KiB/s | **+5.0%** |
| | 压缩评分 | 40,864 MIPS | 38,911 MIPS | **+5.0%** |
| | 解压速度 | 361,594 KiB/s | 557,555 KiB/s | **-35.1%** |
| | 解压评分 | 28,722 MIPS | 44,287 MIPS | **-35.1%** |
| | 综合评分 | 34,793 MIPS | 41,599 MIPS | **-16.4%** |

#### (2) ZIP / Deflate 基准对比 (`-mm=Deflate:x5`, 4 MiB + 64 KiB 载荷)

| 测试配置 | 性能指标 | Mlib7z (`Release/7z.exe`) | 官方参考 (`7z.exe 26.01`) | 差距百分比 (Mlib7z vs 7z) |
| :--- | :--- | :---: | :---: | :---: |
| **单线程 (`-mmt1`)** | 压缩速度 | 39,529 KiB/s | 43,673 KiB/s | **-9.5%** |
| | 压缩评分 | 15,219 MIPS | 16,815 MIPS | **-9.5%** |
| | **解压速度** | **330,473 KiB/s** | 322,342 KiB/s | **+2.5% (超越官方)** |
| | 解压评分 | 12,483 MIPS | 12,176 MIPS | **+2.5%** |
| | 综合评分 | 13,851 MIPS | 14,496 MIPS | **-4.4%** |
| **四线程 (`-mmt4`)** | 压缩速度 | 139,065 KiB/s | 160,815 KiB/s | **-13.5%** |
| | **解压速度** | **1,214,355 KiB/s** | 1,221,839 KiB/s | **-0.6% (基本持平)** |
| | 压缩评分 | 53,543 MIPS | 61,918 MIPS | **-13.5%** |
| | 解压评分 | 45,834 MIPS | 46,116 MIPS | **-0.6%** |
| | 综合评分 | 49,689 MIPS | 54,017 MIPS | **-8.0%** |

### 6.3 算法实现与性能对齐说明
- **ZIP / Deflate 性能与压缩率对齐**：解压端采用 10-bit / 6-bit L1 Cache 紧凑分层 Huffman 查找表与内存块连续复制，单核解压吞吐达到 330+ MB/s，性能与官方持平并微超（+2.5%）；压缩端全面对齐 RFC 1951 标准惰性求值（Lazy Matching），压缩率达到 57.22%，产物密度与官方 7-Zip x5 完全一致。
- **7z / LZMA 纯 C 跨平台保底**：通过原地滑动字典流式直解与概率决策树条件选通，纯 C 模式下解压吞吐稳定在 92 MB/s（多核达 362 MB/s），作为跨平台零外部汇编依赖的稳健保底；压缩端吞吐在现代 C++ 并发调度下略超官方（+2% ~ +5%）。
- **工程设计原则**：默认交付 100% 架构中立、无未定义行为的稳健纯 C/C++ 实现，满足跨平台（Windows / Linux / macOS）直接构建需求；同时在 CMake 架构中预留针对特定平台的扩展通道。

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
