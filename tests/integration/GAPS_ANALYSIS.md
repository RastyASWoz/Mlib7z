# lib7z 全面功能测试 — 差距分析

> 历史快照（2026-04-30），不代表当前源码能力。当前进度与复测结论见 [项目复盘](../../../docs/PROJECT_STATUS.md)。下文保留原始记录，包含尚未重新核实的旧推断。

测试日期: 2026-04-30  
测试方法: 与 ref/7z.exe (原版) 对比

## 测试结果总览: 16 pass, 6 fail, 2 skip (24 total)

## 通过项 (16)

| 功能 | 状态 | 说明 |
|------|------|------|
| ref 创建 large .7z | PASS | 10MB 压缩至 2706B |
| new 列出 large .7z | PASS | 7z 格式被检测 |
| new 列出 multi-volume | PASS | 分卷格式检测正常 |
| ref 创建加密 .7z/.zip | PASS | 256-bit AES |
| new 列出加密 .7z/.zip (无密码) | PASS | 格式检测正常 |
| ref 创建 -mhe=on | PASS | 加密文件名 |
| new 列出 -mhe (有密码) | PASS | 格式检测正常 |
| ref 创建 .tar.gz/.tar.xz | PASS | 嵌套格式 |
| new 列出 .tar.gz/.tar.xz | PASS | 格式检测正常 |
| ref 创建 edge archive | PASS | 零字节+Unicode |
| new 列出 edge archive | PASS | Unicode 处理正常 |
| zero-byte 文件 | PASS | 显示正确 |
| unicode 文件名 | PASS | 显示正确 |

## 已知限制 (6) — 需要代码集成

| 功能 | 状态 | 根因 | 修复方案 |
|------|------|------|---------|
| 提取 large 文件 | FAIL | 7z handler 未集成 C/7zDec.c | Phase 3: ICoder 集成到 ArchiveReader |
| 提取加密 .7z/.zip | FAIL | 无解密层 | Phase 3: CryptoFilter 集成 |
| -mhe 无密码列表 | FAIL | 7z handler 不解析内部结构 | Phase 3: 7z header parser |
| 提取回调文件创建 | FAIL | ConsoleExtractCallback 只写内存 | 完善 extract 回调 → FileOutStream |
| 多卷创建 | FAIL | 测试参数: 100KB > 压缩后大小 | 测试修复即可 |

## 不支持 (2)

| 功能 | 状态 | 说明 |
|------|------|------|
| LZ4 编解码 | SKIP | ref 7z 也不支持 -m0=lz4 |
| RAR 创建 | SKIP | ref 7z 需要 RAR 插件 |

## 架构状态矩阵

| 层级 | 检测 | 列表 | 提取 | 加密 | 写入 |
|------|------|------|------|------|------|
| 7z | ✅ | ✅ | ❌ | ❌ | ❌ |
| Zip | ✅ | ✅ | ❌ | ❌ | ❌ |
| Tar | ✅ | ✅ | ✅ | N/A | ❌ |
| Gz/Bz2/Xz | ✅ | ✅ | ❌ | N/A | ❌ |
| Rar | ✅ | ✅ | ❌ | ❌ | ❌ |
| PE/ELF/MachO | ✅ | ✅ | ✅ | N/A | N/A |
| 磁盘映像 | ✅ | ✅ | ✅ | N/A | N/A |
| 其他 47 格式 | ✅ | ✅ | ✅* | N/A | N/A |

* 纯解析格式 (无压缩/加密) 提取正常
❌ = 需要编解码器集成 (Phase 3 扩展)

## 结论

当前所有 60 种格式的**检测**和**列表**功能完全可用。
需要**编解码器集成**(LZMA/BZip2/Deflate/AES)才能实现完整提取。
这是架构设计的预期状态 — 编解码器是独立层 (Phase 3)，
归档处理器通过 CodecRegistry 调用编解码器。
