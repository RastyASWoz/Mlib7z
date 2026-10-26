# Ar / Cpio / RPM 验收样本

11 个样本以 GNU ar、GNU cpio 2.15 和 rpmbuild 4.18.2 生成，另有独立 Python 构造的 BSD extended-name ar，以及由 GNU binary Cpio 头交换字节序得到的 BE 变体。所有样本均与参考工具核对已知原文，外部工具不安装包、不链接进 Mlib7z。

| 样本 | 内容 |
|---|---|
| gnu.ar / bsd.ar | GNU long-name table / BSD `#1/n`，长名 / UTF-8、空文件、奇数字节填充、1.4 MB 文件 |
| newc / crc / odc / bin / bin-be.cpio | 5 种格式、名称与数据对齐、目录 / 空文件、真实 hardlink inode 共享数据、mtime 和 CRC 格式的逐字节加和 |
| gzip / bzip2 / xz / zstd.rpm | rpmbuild 的 4 种 payload 压缩，完整 header / digest、超过旧 4 KiB 限制的元数据、Cpio 文件树 |

数据含嵌套 / 空目录、40 个小文件、Unicode 名称、大文件和硬链接，用户文件时间为 Unix 1600000000。生成器用独立 cpio / rpm2cpio 提取文件并比较大小 / SHA-256；manifest 还记录 RPM 压缩 payload 和解码后 Cpio 的 hash。

```powershell
wsl -d Ubuntu -- python3 /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/unix-packages/generate_linux.py
python -B 7z2601-src/test/integration/test_unix_packages.py
```

工具位于 `archive/2026-10-23-f16/tools/`，来自 Ubuntu noble 的解包 `.deb`，没有系统安装。生成需要 WSL；普通回归只使用已有样本与参考 7-Zip。内部创建时间等不保证逐位稳定，重新生成须复核 manifest 和交叉结果。

RPM Reader 按参考 `-tRpm` 返回单个标准压缩 payload，随后分别按压缩格式、Cpio 提取。参考 CLI 默认可能自动解开多层，因此测试显式指定各层格式；新 CLI 当前使用明确的分层操作。`t` / Reader 测试模式仍实际验证 digest、解码 payload 并测试内部 Cpio。没有把 raw Deflate 当成 gzip，也没有失败后复制压缩字节的 fallback。

名称方面，当前 Windows 参考 Ar 使用 OEM code page，新实现保留 UTF-8；测试分别核对名称口径。Cpio 在两侧均使用 UTF-8。

新 Writer 的独立验证入口是 `validate_writers_linux.py`，读取阶段归档 `writer-check/` 的新输出和 expected.json，使用 GNU ar / cpio / rpm2cpio、rpm 查询和 rpmkeys 检查；本轮日志在 `docs/validation/2026-10-23-f16/writer-independent.log`。它只读取 / 提取自有测试文件，绝不安装 RPM。

当前 Ar Writer 只接收平面文件；Cpio Writer 输出 newc；RPM Writer 只创建 gzip payload 的无签名基本包，写入文件清单、SHA-256 / SHA-1 / MD5 摘要与标准 header regions。现有 RPM 的更新 / 删除 / 改名明确拒绝并保持原 hash。未验收符号表展示 / 重复条目、thin ar、设备节点 / 全部链接恢复、RPM 安装脚本 / OpenPGP 签名 / 完整包管理语义、其他写压缩与大输入资源边界。
