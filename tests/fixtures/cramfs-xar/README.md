# CramFS / XAR 验收样本

14 个有效样本：6 个 CramFS 镜像、8 个 XAR。主要生成器为 util-linux 的 mkfs.cramfs 和 libarchive bsdtar，另有独立构造的 v1 / SHA256 / 无 TOC 摘要 / 空归档边界。manifest 记录归档、原文和原始 XML TOC 的 SHA-256，没有使用现代 Reader 来生成 expected。

| 样本 | 内容与来源 |
|---|---|
| little / big.cramfs | mkfs.cramfs 实际生成的大小端 v2；重复数据共享、1.4 MB 文件、空文件 / 目录、嵌套路径 |
| holes / padded.cramfs | 工具生成 holes 和 512 字节 boot 前缀；与独立 Python / zlib 和原文核对，工具支持范围另列 |
| empty / version1.cramfs | 工具生成空文件系统，以及从标准布局构造的不带 v2 CRC 的 v1 |
| none / gzip / bzip2 / lzma / xz.xar | bsdtar 实际生成的 5 种 payload 编码，zlib TOC、归档前 / 提取后摘要、目录 / 空文件、XML 实体与 base64 UTF-8 名称 |
| sha256 / no-toc-hash / empty.xar | 独立构造的 SHA256 TOC / 文件摘要、合法无 TOC 摘要和空 XAR；空归档仍有 `[TOC].xml` 视图 |

```powershell
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/cramfs-xar/generate_linux.py
python -B 7z2601-src/test/integration/test_cramfs_xar.py
ctest --test-dir 7z2601-src/build-core -C Release -R CramfsXarReaderState --output-on-failure
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/cramfs-xar/validate_linux.py
```

普通 CTest 不要求 WSL 或重新生成。libarchive-tools / libarchive 3.7.2-2 解包在阶段归档，使用现有 mkfs / fsck 工具，均未安装系统包，未挂载文件系统；所有提取在临时目录。

工具范围不能混淆：

- 参考 7-Zip 完整核对普通大小端、空 CramFS 和 v1；holes 的零块提取失败，512 前缀无法打开。独立 Python 实现检查所有 CramFS 的 CRC、zlib / holes 和原文字节；fsck.cramfs 验证其余镜像（包含前缀），但它也拒绝 holes feature，该限制单列。
- 参考 XAR 只支持 copy / zlib / bzip2，所以 LZMA / XZ 用独立 bsdtar 和 Python 验证。参考未解码 `<name enctype="base64">`，相同原文在参考侧按 base64 名称核对，新 Reader / bsdtar 则恢复真实 UTF-8 名称。
- SHA256 XAR 由参考 7-Zip、独立 Python hashlib / codecs 核对；本版 libarchive 拒绝该 TOC 算法，未冒称其提取通过。无 TOC 摘要与独立空 XAR均通过参考和 bsdtar。bsdtar 零输入命令未生成可用 TOC，其原产物保存在阶段归档 `tool-output/`，不列为有效样本。

CramFS 的根 inode 位于 superblock + 64，整体最小结构为 76 字节；目录 inode / 名称为未压缩记录，文件 inode 的 offset 指向块端点表，首块从表尾开始。现代 Reader 验证 v2 CRC、目录 / 名称 / 循环 / 指针范围，按标准 4 KiB zlib 解码并检查 Adler32；holes 输出精确零字节。保留 mode 与数字 UID / GID，不制造格式不存在的时间。

XAR 的 TOC 是 zlib 流，heap 位于 header + 压缩 TOC 之后；`size` 为解压大小、`length` 为存档大小。Reader 用有界 XML 树建立真实目录关系，处理基本实体、数值实体、CDATA、引号属性和 base64 名称，拒绝 DTD / 未定义实体等未支持结构；验证 TOC 摘要与每个声明的 archived / extracted 摘要、长度和 referenced heap 范围，保留 `[TOC].xml`、时间和 mode。未知编码不再当 raw copy；声明摘要为空 / 类型不符、坏数字和重复节点 / ID 不得成功。

原生测试对 14 个样本检查原文、元数据、短读写 / 故障 / 重试 / 重开、关闭 / 选择 / 取消和只读能力，CLI 新增 8 组。两种格式保持只读，没有新增 Writer。当前 CramFS 只验收标准 4 KiB zlib、v1 / v2、holes 和所列起始位置；扩展 direct / uncompressed 指针、历史 LZMA / raw 变体、设备 / 全部链接恢复尚未完成。XAR 签名 / XIP、hardlink / symlink / ACL / xattr、其他时间 / XML / checksum 扩展、自动多层解包、超大输入与统一流式资源控制仍待验收。TOC 限 16 MiB，单文件缓冲限 256 MiB，CramFS 镜像限 272 MiB；无摘要 / v1 不能保证发现任意内容变化。
