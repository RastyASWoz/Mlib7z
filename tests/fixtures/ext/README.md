# Ext2 / Ext3 / Ext4 独立样本

8 个 32 MiB 文件系统由现有 WSL Ubuntu 的 **e2fsprogs 1.47.0** `mke2fs -d` / `debugfs` 生成，全程没有挂载、格式化真实磁盘或安装工具。固定已知原文包括 1.4 MB 文件、UTF-8 / 代理对名称、空文件 / 目录、16 个离散岛和 2 MiB 稀疏文件。时间固定为 Unix 1600000000。

| 样本 | 覆盖 |
|---|---|
| ext2-1k / ext2-4k | 1 / 4 KiB 块；直接、一级和二级间接块；缺失整段间接树 |
| ext2-rev0-1k | revision 0、128 字节 inode、旧目录项无 file_type |
| ext3-1k | 上述数据 + 内部 Journal |
| ext4-1k / ext4-4k | 64 位 descriptor 格式、256 字节 inode、metadata_csum；extent 深度 0 / 1、稀疏、unwritten |
| ext4-gdt-1k | 32 字节 descriptor、旧 GDT CRC16、无 metadata_csum |
| ext4-seed-4k | metadata_csum_seed 显式种子 |

`.img.xz` 仅为仓库体积压缩，测试用 Python lzma 还原再交给 Reader。`manifest.json` 保存压缩文件 / 镜像 / 原文 SHA-256、debugfs stat、目录和时间依据。Ext3/4 的 `[SYS]/Journal` 原文由独立 debugfs 导出，与参考工具同名输出核对。

**参考工具限制**：7-Zip 26.01 对 3 个 1 KiB Ext2/3 样本的 `sparse.bin` 返回 `Unsupported Method`，因为该文件含整个缺失的二级间接树。生成器把 debugfs 导出字节与生成前原文比较，测试对新 Reader 逐字节 / SHA-256 核对；同时断言参考工具的确切失败。其余文件，以及另 5 个镜像的全部文件，均由参考和新 CLI 交叉提取。没有把这 3 个文件计作参考提取成功。

生成（从 Windows 工作区根目录）：

```powershell
wsl -d Ubuntu -- python3 /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/ext/generate_linux.py
python -B 7z2601-src/test/integration/test_ext.py
```

生成器不承诺镜像逐位可重复：mke2fs 写入创建时间等内部状态。每次重新生成都需复核 manifest 和参考输出，不要随意替换验收样本。

功能测试还重算 inode / 目录 / extent checksum 后再破坏结构，验证错误不只被 checksum 拦截；把 unwritten extent 的物理区域填入非零字节，验证输出仍为零。目录 HTree、links / ACL / xattr 语义、journal replay、meta_bg、bigalloc、加密 / inline data 和超大镜像没有完成验收。
