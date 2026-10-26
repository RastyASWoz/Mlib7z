# Z / PPMdI 验收样本

24 个样本：12 个 Unix compress `.Z`，12 个 standalone PPMdI `.pmd`。压缩器来自 Ubuntu noble 解包的 ncompress 5.0、python3-ppmd 0.3.3，工具放在阶段归档，不安装系统包，也不链接进 Mlib7z。PPMdI 的工具与项目后端同属 PPMd 算法家族，属于独立工具交叉验证，并非独立设计的压缩算法。

- `.Z`：9 / 10 / 12 / 14 / 16 位上限、空流、短数据、KwKwK、字典饱和与多次 CLEAR；另有两个独立构造的非 block 9 位字面量流。`inspect_z.py` 记录分组与位宽，16 位大样本实际经历 9–16 位和 3 次 CLEAR。
- `.pmd`：版本 8 / PPMdI，order 2 / 6 / 16、1 / 4 MiB 模型、restart / cut-off，空流与短 / 重复 / 随机混合原文。工具生成 raw 压缩数据，标准 16 字节容器头由生成器独立构造，避免外部包装器的 DOS 时间字段顺序偏差。
- 原文为 0、6、50,000、1,790,000 字节；manifest 保存归档及原文 SHA-256。所有有效样本都经参考 7-Zip 和独立工具提取后逐字节核对。

```powershell
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/legacy-streams/generate_linux.py
python -B 7z2601-src/test/integration/test_legacy_streams.py
ctest --test-dir 7z2601-src/build-core -C Release -R LegacyStreamReaderState --output-on-failure
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/legacy-streams/validate_linux.py
python -B 7z2601-src/test/fixtures/legacy-streams/validate_reference.py
```

普通 CTest 不需要 WSL 或生成器，仅使用已存样本与参考工具。原生测试会在 `build-core/legacy-writer-check/` 生成 6 个输出：Z 的 9 / 10 / 12 / 16 位，以及 PPMdI 的两种恢复模式；独立工具与参考工具随后验证全部原文，阶段归档另留副本。

9 位边界需要区分工具问题与核心问题。ncompress 5.0 对长重复数据的 `-b9` 输出与参考解码原文不一致，该输出单列保存在阶段归档 `tool-output/z-kwkwk-9.z`，不纳入有效样本。新 Writer 在 9 位满表前提前一个条目 CLEAR，避免历史 ncompress / GNU gzip 解码器切换到 10 位的边界；新输出已同时通过 ncompress、GNU gzip、参考 7-Zip 与现代 Reader。

当前 `.Z` Writer 为 block mode；C++ `bits` 属性接受 9–16，CLI `mx` 使用固定 16 位策略。PPMd Writer 输出版本 8，支持 C++ `order` / `mem`（整 MiB 的字节数）/ `restore`（0 / 1），CLI `mx` 对应 order 2–16、模型 1–16 MiB。名称上限 512 字节，保留 DOS 时间；两种格式均只接受一个普通文件，允许空文件，拒绝多输入 / 目录、错误属性和 I/O 故障。

PPMdH 版本 7 的原始 carryless 解码分支已接线，但缺独立真实样本，不计验收完成；其他版本 / freeze、历史名称编码和完整元数据仍待补齐。`.Z` 和 `.pmd` 本身均无内容 CRC / 声明解压长度，结构检查不能保证发现任意篡改；`.Z` 可解码的截断前缀也未必能判坏。PPMd 必须读到 EOS、检查 range 结束状态并完整消耗输入，当前拒绝尾随 / 拼接。当前输入、解码输出及 PPMd 模型分别有 256 MiB 上限，统一流式和超大输入策略尚未完成。
