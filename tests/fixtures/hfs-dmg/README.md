# HFS+ / UDIF 验收镜像

11 个有效镜像：5 个 HFS、6 个 DMG。hfsprogs 格式化真实卷，独立 Python 构造器写入 catalog / overflow B-tree、分配 bitmap 与已知文件内容；UDIF 由独立 plist / BLKX 构造器配合 zlib / bzip2 / ADC 编码形成。没有使用现代 Reader 生成 expected。

| 样本 | 范围 |
|---|---|
| plus.hfs / hfsx.hfs | HFS+ / 大小写敏感 HFSX，4 KiB 分配块；多叶 catalog / index、35 个小文件、空文件 / 目录、1.4 MB 文件、10 个 extent 的 overflow 文件、资源叉、UTF-16 代理对和 1904 年时间 |
| small-block.hfs | 512 字节分配块、同样的目录 / 文件 / overflow / resource 内容 |
| empty.hfs | 工具格式化的有效空卷，仍含卷根目录 |
| wrapped.hfs | 独立 HFS MDB wrapper 包装真实 HFS+，核对嵌入卷偏移和内容 |
| copy / zlib / bzip2.dmg | 标准 UDIF v4，plist / base64 mish、三种块方法、CRC32；zlib 镜像有非零 data-fork offset |
| front.dmg / multi.dmg | `koly` 在文件头，以及多个 BLKX / Copy / Zero / Zero2 混合逻辑区间 |
| adc.dmg | ADC 字面量、短距离与长距离 token，独立已知原文 |

所有 11 个镜像由参考 7-Zip 核对完整路径和数据。4 个实际格式化的 HFS+ / HFSX 卷通过 `fsck.hfsplus -fn` 的 catalog、overflow、层次、bitmap 和卷信息检查，校验前后文件 SHA-256 不变；wrapper 用参考与已知内层镜像核对。全部 6 个 DMG 经 dmg2img 转换为完整原图并逐字节比较，包含 front / 多分区 / 稀疏尾部。

```powershell
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/hfs-dmg/generate_linux.py
python -B 7z2601-src/test/integration/test_hfs_dmg.py
ctest --test-dir 7z2601-src/build-core -C Release -R HfsDmgReaderState --output-on-failure
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/hfs-dmg/validate_linux.py
```

普通 CTest 只使用已存镜像和参考工具。hfsprogs / hfsplus / libhfsp / dmg2img 解包在阶段归档，没有安装系统包、修改用户 HOME、挂载设备或运行镜像中的内容。写入目录与文件的是独立构造器，不冒称 hpcopy 已完成写入；格式化和只读 fsck 仍来自独立工具。

HFS Reader 从卷头 +272 读取 catalog fork、+192 读取 extent overflow fork，正确处理叶节点 `0xFF`、反向 record offset 表和不含自身长度字段的 key。验证 root / index / leaf chain、计数 / 边界 / 循环、CNID 父子关系与 fork 完整性，保留卷名根目录；资源叉以 `:rsrc` 和 `isAltStream` 表达，CLI 使用已有 `-sns`。窗口下资源叉会写入 NTFS ADS，因此测试直接读取冒号路径，未用普通目录遍历假装已核对所有 fork。1904 epoch 不再被钳制成 1970，代理对不再丢失。

DMG Reader 返回每个 BLKX 对应的完整分区文件，名称与参考一致，例如 `0.hfs`、`1.free`；随后可显式按 HFS 再解包。物理位置为 data fork + mish start-pack + block pack-offset，不再猜绝对 / 相对值；验证逻辑块连续性、区间和精确解压长度，支持 Copy / Zero / Zero2 / ADC / zlib / bzip2。校验 data-fork、master 与声明的分区 CRC32，按 Zero2 规则跳过该段的分区 CRC；未知方法明确不支持。

原生测试覆盖 11 个镜像的原文、overflow / resource fork、1904 时间、短读 / 短写、读写故障 / 重试 / 重开、关闭 / 选择 / 取消和只读能力。CLI 增加 8 组；内容检测对 `koly` 容器优先，坏 DMG 不得回退到内部 HFS 误报成功。两种格式没有新增 Writer。

本阶段不完成经典 HFS、日志重放、属性 B-tree / decmpfs 压缩、硬链接 / 全部 Unicode 与 Finder 语义；overflow 文件自身需要 overflow extents 的 bootstrap 路径也未完成。DMG resource-fork-only / 加密 / 分卷 / 签名、其他 plist / checksum 扩展和 LZFSE 仍是缺口。metadata / XML 缓冲限 16 MiB，压缩块缓冲限 256 MiB，数据 fork 按物理范围读取；统一流式 / 取消 / 超大资源策略和跨平台未完成。HFS 没有通用内容 CRC，`t` 不保证发现任意文件数据变化，也不等同于完整 fsck。
