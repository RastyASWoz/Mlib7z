# ARJ / MsLZ（SZDD）验收样本

16 个有效样本：9 个 ARJ、7 个 SZDD。ARJ 3.10.22 和 mscompress / msexpand 0.4 来自 Ubuntu noble 解包工具，另有独立构造的扩展头、目录、空归档及 SZDD 边界。所有有效样本均由参考 7-Zip 核对路径 / 原文字节；外部 ARJ / msexpand 另核对内容，空 ARJ 的原工具限制单列。

| 样本 | 范围 |
|---|---|
| method-0 至 method-4.arj | 独立 ARJ 实际编码 methods 0–4、1.32 MB 可压缩文件、933,023 字节随机 / 重复混合、空文件、短文件和嵌套路径；manifest 记录真实成员 method，未把工具自动 fallback 的 stored 条目算作压缩方法覆盖 |
| main-extended / file-extended.arj | 在真实 method 1 归档上插入独立 `[length][payload][CRC32]` 扩展块，分别位于主头与文件头之后 |
| directory.arj / empty.arj | 独立构造的显式目录条目、仅主头和结束标记的有效空归档 |
| empty / one / spaces / large / bytes.szdd | 合法空流 / 单字节、初始空格字典、4 KiB 窗口回绕、重叠匹配与 256 字节序列 |
| restored.ex_ / guessed.dl_ | 保存的替换字节与零替换字节的常用扩展名恢复 |

```powershell
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/arj-mslz/generate_linux.py
python -B 7z2601-src/test/integration/test_arj_mslz.py
ctest --test-dir 7z2601-src/build-core -C Release -R ArjMslzReaderState --output-on-failure
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/arj-mslz/validate_linux.py
```

普通 CTest 无需 WSL 或重新生成。工具仅在阶段归档中解包，没有系统安装；ARJ 原始源码也保留作字段语义对照，来源见 [Debian 源包信息](https://packages.debian.org/source/bookworm/arj)。现代核心不编译该外部工具，也不重新引入旧 COM。

工具边界明确隔离：mscompress 0.4 给空文件附加多余数据，给单字节 `x` 输出的原文却是零字节。原输出保存在阶段归档 `tool-output/`，不列为有效样本；有效空 / 单字节流由独立字面量构造器生成，并用 msexpand 和参考 7-Zip 核对。ARJ 的帮助模式在本环境报错，但常规创建 / 提取可用；空归档的 ARJ CLI 返回 1 / “0 files”，参考 7-Zip 与现代 Reader 均正常接受，验证记录单列，没有把原工具退出失败冒充通过。

ARJ 的 Unix / NeXT host 时间是 Unix 秒值，其他 host 使用 DOS 时间；此行为可在归档的 `arjtypes.c::ts_store/ts_native` 对照。现代 Reader 对已知 Unix 1600000000 恢复 2020-09-13，独立 ARJ 提取结果一致；当前参考 7-Zip 将该字段按 DOS 时间解释为 2027 年，时间口径差异不用于替代已知原文。Unix mode 的内部文件类型位映射为 POSIX 类型，低 12 位权限保留；revision 9 扩展的 atime / ctime 也按 host 解释。

现代 Reader 验证主 / 文件头与全部扩展块 CRC32，校验真实解码长度和每个文件 CRC32；methods 1–3 使用 26,624 字节逻辑字典的 LZH，method 4 使用独立的前缀长度 / 距离解码。`t`、跳过输出和选择提取都走实际解码 / 校验，任何失败不再被丢弃。空归档和目录不是占位条目；加密、跨卷 / split、未知方法与安全记录等未完成能力明确失败。

SZDD 使用完整 9 字节签名、初始化为空格的 4 KiB 字典、最大 16 字节匹配和原始长度；拒绝截断、17 / 18 字节非法匹配及尾随 / 拼接。SZDD 无内容 CRC，不能保证检测任意可解码的内容变化。

原生测试覆盖 16 个样本的真实内容、短读 / 短写、读写故障、重试 / 重开、关闭 / 选择 / 取消和只读能力；CLI 增加 8 组内容 / CRC / 扩展链 / 坏字段 / 不支持 flags / 文件名回归。两种格式保持只读，未创建新 Writer。ARJ SFX / 多卷 / 加密 / chapter / recovery、历史名称编码、全部元数据 / 文本转换、旧 SZDD 变体和统一流式资源策略未完成；单文件压缩 / 解码缓冲上限 256 MiB，扩展头聚合上限 16 MiB。
