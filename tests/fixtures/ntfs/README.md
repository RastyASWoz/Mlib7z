# NTFS 独立样本

4 个 64 MiB 镜像由隔离解包的 **ntfs-3g 2022.10.3**（Ubuntu 包 `1:2022.10.3-1.2ubuntu3`）生成。工具来自 Ubuntu noble main，保存在工作区 `archive/2026-10-23-f14/tools/`，未安装系统包。`populate_linux.c` 只调用外部 libntfs-3g 操作普通镜像文件；`ntfs_mount()` 在此是库内打开卷，没有 OS 文件系统挂载，也没有格式化真实设备。该工具和外部库均不链接进 Mlib7z。

| 镜像 | 覆盖 |
|---|---|
| ntfs-4k | 512 字节扇区、4096 字节簇、1024 字节 MFT 记录；驻留 / 非驻留、稀疏及未初始化尾部 |
| ntfs-512 | 512 字节扇区 / 簇、正数形式的 MFT record size 编码 |
| ntfs-compressed | 4096 字节簇、真实 LZNT1 压缩数据与稀疏 compression units |
| ntfs-4kn | 工具生成的 4096 字节扇区 / 簇 / MFT record，仍采用 512 字节 MST transfer units |

每个镜像含 180 个长名称条目、嵌套 / 空目录、空文件、驻留文本、1.4 MB 非驻留数据、硬链接、包含真实 UTF-16 代理对的 `Unicode-文件-🚀.txt`，以及 `notes` / 20 个 `extra-*` 命名流。1024 字节记录的样本确实产生非驻留 `$ATTRIBUTE_LIST` 和扩展 MFT 记录；4096 字节记录可容纳这些属性，因此没有把它计作扩展记录样本。用户文件时间固定为 Unix 1600000000。

生成器用独立 `ntfscat` 校验源文件和命名流。`$MFT` / `$MFTMirr` 使用独立 libntfs-3g `ntfs_attr_pread` 读取原始流，以避免 ntfscat 对 MST 自动修复后与物理字节的口径差异。manifest 包含全部可见系统文件、用户文件、目录、命名流和镜像 SHA-256；普通测试只解开 `.xz`，不需要外部工具。

参考限制明确单列：7-Zip 26.01 可完整提取压缩镜像；它在另两个 512 扇区镜像的 `sparse.bin` 报 Data Error，其他文件仍全部交叉提取。参考工具拒绝此处的 4Kn 镜像。相关文件均由独立 ntfs-3g 和已知原文核对，新 Reader 通过完整内容测试；没有把这些例外算作参考提取成功。

```powershell
wsl -d Ubuntu -- python3 /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/ntfs/generate_linux.py
python -B 7z2601-src/test/integration/test_ntfs.py
```

重新生成需要归档工具、WSL C 编译器及外部 libntfs-3g；原始包的来源 / 版本在归档 `tools/provenance.json`，文件指纹在阶段归档 manifest。生成器不承诺所有 NTFS 内部字段逐位稳定，重新生成必须复核交叉结果和 manifest。

CLI 默认提取普通文件；`-sns` 包含命名流，在 Windows 提取为宿主文件的 NTFS ADS。原生 C++ `ArchiveItem.isAltStream` 区分宿主与命名流，C ABI 未改变。当前不恢复 OS hardlink / reparse / ACL 语义，也不包含删除文件恢复、MFT 初始 runlist 本身跨外部属性记录的复杂引导、日志重放或 EFS 解密；超大输入和其他 4Kn 布局仍待验收。
