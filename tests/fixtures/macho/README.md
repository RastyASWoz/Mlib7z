# Mach-O / universal binary 验收样本

12 个文件由 Clang / LLD 20.1.8、LLVM lipo 18.1.3 和独立 Python 构造器生成，expected 由独立字段解析和已知输入切片形成，没有调用现代 Reader。

| 文件 | 来源 / 范围 |
|---|---|
| x86 / x64 / arm64.macho | Clang 跨目标编译的真实目标文件，含代码、1,000,123 字节 const、初始化数据、BSS、relocations / symbols |
| x64-exec / arm64-exec.macho | LLD 链接的真实可执行文件，含多 segment、PAGEZERO、LINKEDIT 和 BSS；测试只解析 / 提取，不运行这些程序 |
| ppc-be / ppc64-be.macho | 独立构造的 32 / 64 位大端薄文件，含已知大 payload 与零填充 section |
| fat-be / legacy-le.mub | 独立构造的标准大端 fat32 与 7-Zip 支持的历史小端变体，切片取自真实目标文件 / 已知大端文件 |
| fat64.mub | 独立构造的标准大端 fat64，LLVM lipo 核对 CPU 和全部切片内容；参考 7-Zip 不支持此变体 |
| fat-le.mub | 独立构造的小端 fat32，只有构造器 / 已知原文与现代 Reader 回归；LLVM lipo 和参考 7-Zip 均不支持，不计完整独立兼容验收 |
| llvm-lipo.mub | LLVM lipo 实际创建的 x64 / ARM64 universal 文件 |

7 个薄文件与 3 个 universal 文件经过参考 7-Zip 逐路径 / 大小 / SHA-256 核对。标准 fat64 另由 LLVM 独立验证；小端 fat32 的工具限制明确单列。BSS 在归档视图中大小为 0，符合参考的物理 section 视图，不把虚拟大小当成文件字节提取。

```powershell
python -B 7z2601-src/test/fixtures/macho/generate.py
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/macho/generate_lipo_linux.py
python -B 7z2601-src/test/integration/test_macho.py
ctest --test-dir 7z2601-src/build-core -C Release -R MachoReaderState --output-on-failure
python -B 7z2601-src/test/fixtures/macho/validate_writers.py
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/macho/validate_lipo_linux.py
```

生成器使用本机 VS 的 LLVM 工具，以及阶段归档中解包的 Ubuntu LLVM 18 / libLLVM / libpfm，没有安装系统包。普通 CTest 只读取已存样本与参考工具；`generate.py` 后需要运行 lipo 生成器补齐第 12 个样本。重新生成后应复核工具版本、manifest 和交叉结果。

MachO Reader 返回物理 section / 无 section 的完整 segment；名称与参考一样拼接 segment 与 section 名，不附加多余点号。检查 load-command 区、section / segment / relocation / 部分 linkedit 范围和溢出。Mub 返回完整切片，以 `原名.CPU` 命名；支持 32 / 64 位表、字节序、对齐、无重叠范围和重复架构检查。切片可以单独再按 MachO 读取；Mub 本身不执行切片，也不将所有切片混在一个 section 列表中。

MachO Writer 创建 `MH_OBJECT` 薄目标文件，将每个平面输入文件作为一个 `__DATA` regular section；默认 x64，可用 C++ `arch` 选择 x86 / ARM64 / PowerPC / PowerPC64，`align` 为 0–20 的对齐指数。名称最长 16 字节，拒绝静默截断；这不是编译 / 链接器，不宣称能生成完整可执行程序。零输入创建含空 segment 的对象。

Mub Writer 读取每个合法薄 Mach-O 输入的 CPU / subtype，创建标准大端 fat32，C++ `fat64=true` 创建 fat64；拒绝无效切片、重复架构、多余目录、零切片和超过资源上限的输入。现有 MachO / Mub 的添加 / 删除 / 改名均明确拒绝并保留原文件，避免改变原架构、符号 / 链接信息或错误重打包。

原生测试产生 8 个 Writer 输出：5 种架构的薄对象、空对象和 fat32 / fat64，位于 `build-core/macho-writer-check/`，阶段归档另有副本。独立 LLVM readobj / objcopy 核对薄对象结构和完整 section 原文；参考 7-Zip 验证薄文件与 fat32；LLVM lipo 验证两种 fat 输出的架构和全部切片。

本阶段不覆盖全部 CPU / load command / TLS / 加密 / code-signature 语义、符号和重定位应用、archive-library 切片创建、已有二进制修改或超大稀疏 fat64。Writer 聚合输入 / 输出限制为 256 MiB，Reader 按范围读取内容；统一流式 / 取消 / 资源策略还需完善。Mach-O / fat 本身没有通用内容 CRC，`t` 的结构和真实读取检查不能保证检测任意内容变化；小端 fat32 的独立工具缺口保留。
