# SquashFS 4.0 独立镜像

现有 WSL Ubuntu 的 **mksquashfs / unsquashfs 4.6.1** 生成和交叉提取 11 个镜像；没有挂载、安装工具或执行镜像中的代码。固定已知源文件包含 Unicode、空目录 / 文件、共享 inode 的 hardlink、1.4 MB 连续内容、不可压缩数据、稀疏文件，以及 350 个长文件名条目，确保 inode / directory metadata 跨 8192 字节边界，并产生 extended directory / file inodes。

| 镜像 | 覆盖 |
|---|---|
| gzip / xz / zstd / lzma / lzo / lz4 | 6 种真实压缩方法、压缩 metadata、普通数据与 fragment tails |
| stored | inode / directory / ID / fragment metadata 和数据不压缩；用于可定位的结构变异 |
| no-fragments | 末块内联、不使用 fragments；无 export table |
| gzip-4k | 4096 字节块、跨多个数据块、稀疏区 |
| xz-bcj | 真正含 x86 BCJ（XZ filter ID 4）的数据块，不仅传入编码开关；测试解析实际 XZ block header 断言 |
| empty | 有效但没有子条目的空文件系统 |

时间固定为 Unix 1600000000，UID / GID 为 1234 / 5678（空镜像除外）。`manifest.json` 保存镜像 SHA-256、方法、块大小、全部文件大小 / SHA-256、目录和生成工具输出。生成器先用独立 unsquashfs 提取，再与生成前原文比较。

参考 7-Zip 26.01 完整交叉核对 9 个镜像。该参考实现未实现 SquashFS 的 LZ4，且拒绝此处的有效空镜像；测试断言这两个参考失败，不将它们算作参考成功。两者的新 Reader 输出由 unsquashfs 和已知原文独立校验。

```powershell
wsl -d Ubuntu -- python3 /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/squashfs/generate_linux.py
python -B 7z2601-src/test/integration/test_squashfs.py
```

常规回归无需 WSL；只有重新生成样本需要上述工具。固定种子生成不可压缩数据，镜像构造使用单进程和固定时间，但工具版本 / 目录遍历顺序仍可能改变输出；重新生成必须复核 manifest 和交叉提取。

当前验收基本文件内容、目录、时间、UID / GID、POSIX 类型和共享 inode；未验收恢复 OS hardlink / symlink、特殊节点、xattr / ACL、旧版 / 大端布局和超大镜像。格式本身没有统一的文件 checksum，stored 合法字节修改不能当作必然可检出的损坏。
