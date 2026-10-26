# AVB footer / vbmeta 样本

F33，2026-10-25。15 个 `.xz` 仅为存储包装，manifest 记录包装 SHA-256 及
每个完整提取文件的路径 / 长度 / SHA-256。`*.items.tsv` 和 `expected/` 为
原生测试提供逐字节 oracle，普通回归不需要 WSL / avbtool / 网络。

来源与独立校验：

- 固定 AOSP `platform/external/avb` 的 `android-14.0.0_r29`，avbtool 1.3.0。
  原始 Python 工具、格式头、许可证声明、公开测试用 RSA2048 key、来源 URL
  与命令都保存在 `archive/2026-10-25-f33/tools/`；不使用生产密钥。
- 11 个 footer 镜像由该工具生成并 `verify_image` 成功，再用 `erase_footer`
  还原，与原始字节全部一致。含 sha256 / sha512 hash、sha1 / sha256 / sha512
  hashtree、两级 / 多级树、单块零树、1024 / 4096 block、非对齐原文、RSA2048
  的 SHA256 / SHA512 元数据，以及既有 FAT12 / Ext2 文件系统。
- 原工具不能从零字节输入启动，另用其正式结构序列化构造一个带 hash 的空
  原文容器；此例以已知空字节和 Python hashlib 独立核对，不计工具 erase 通过。
- 3 个 standalone vbmeta 由工具生成，含五类 descriptor、Unicode property、
  chain flag、两种外部 image descriptor、签名和空元数据。官方 descriptor
  parser 与独立 offset / length 切片构造完整 descriptor oracle。
- 两个 signed footer 与一个 signed standalone 的元数据，再用 AOSP
  `verify_vbmeta_signature` / 本机现有 OpenSSL 3.0.13 独立验证成功。

**本地参考 7-Zip 26.01 的 DLL 未编入 AVB handler**，`-tAVB` 返回 Unsupported
archive type。15 个样本均不计为该二进制交叉通过；源码中的旧 AVB handler
仅用于行为对照。参考格式清单和失败日志保留于 F33，未替换旧参考工具。

当前只读约定：

- footer 格式检查 `AVBf` 1.0、reserved、original / vbmeta 范围，返回一个完整
  原始镜像，去除对齐区、hashtree / FEC、vbmeta 和 footer。hash footer 使用
  defaultName，hashtree 使用分区名；完整 Ext 大小匹配时后缀 `.ext`，否则 `.img`。
- standalone `AVB0` 输出 descriptor 的**完整 header + body + padding**，按
  `0000.property.bin` / `hashtree` / `hash` / `cmdline` / `chain` / `unknown`
  命名。未知 tag 有界保留；固定类型严格检查结构、保留字段、UTF-8 名称与长度。
- 支持 required libavb 1.0–1.3；校验 64 字节 block 对齐、auth / aux 各字段范围
  与重叠、正确的 descriptors_offset 96 / size 104、描述符 8 字节对齐。声明的
  vbmeta 最大 64 KiB，裸 vbmeta 的含零 padding 文件最大 64 MiB，超限失败。
- 签名算法元数据检查 header + aux 的 SHA256 / SHA512，原始 payload 的 hash
  与每一级 dm-verity v1 hashtree 在 test / extract 实际验证，含 salt、digest
  padding、空区和根摘要。损坏时在写出原文前失败。普通提取使用物理 extent，
  没有整镜像缓存；虚拟源验证了超过 4 GiB 的 offset / size 和取消，未宣称
  完成真实超大镜像的完整验收。
- **提取与摘要一致不等于签名可信**：本轮核心不验证 RSA 签名、不选择可信
  key、不跟随 chain / 外部分区、不实施 rollback / A/B / boot flags 策略。
  FEC 有界检查但不验证或修复 parity。上述外部签名检查是测试证据，不是库的
  信任验证功能。仅一个文件时，device-persistent digest 无法验证，提取明确
  Unsupported；多个 payload descriptor 的 footer 尚未支持。Standalone 可以
  保存这些 descriptor，但不验证其外部目标。
- 所选输入的 I/O 故障、短读写、取消、重开 / 关闭 / 清理与非法选择均回归。
  自动打开优先识别外层 footer，Sparse 仍先展开；坏 AVB 不得自动回退尾部 ZIP
  或内部文件系统。显式强制其他格式仍由调用方选择。

复现：`python -B 7z2601-src/test/fixtures/avb/build_fixtures.py`。
[验证脚本](../../tools/verify_avb.py) / [F33 证据](../../../../docs/validation/2026-10-25-f33/README.md)。
来源：[AOSP AVB 固定版本](https://android.googlesource.com/platform/external/avb/+/refs/tags/android-14.0.0_r29/)，
[avbtool](https://android.googlesource.com/platform/external/avb/+/refs/tags/android-14.0.0_r29/avbtool.py)，
[footer](https://android.googlesource.com/platform/external/avb/+/refs/tags/android-14.0.0_r29/libavb/avb_footer.h)。
