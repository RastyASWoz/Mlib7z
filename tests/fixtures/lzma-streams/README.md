# LZMA / LZMA86 样本

18 个流由独立 Python liblzma 生成，覆盖普通 LZMA-alone 与带 x86 BCJ 的 LZMA86、已知 / 未知大小、空流、短数据、2 MiB 重复 / 随机混合数据、x86 跳转序列，以及合法的普通 LZMA 属性字节 `0/1`。manifest 记录压缩流和原文 SHA-256，原文位于 `expected/`。

```powershell
python -B 7z2601-src/test/fixtures/lzma-streams/generate.py
python -B 7z2601-src/test/integration/test_lzma_streams.py
ctest --test-dir 7z2601-src/build-core -C Release -R LzmaStreamReaderState --output-on-failure
python -B 7z2601-src/test/fixtures/lzma-streams/validate_writers.py
```

普通回归无需重新生成样本。原生测试另创建 5 个 Writer / codec 输出：普通 LZMA、过滤关闭 / 开启的 LZMA86，以及两种已知大小、无 EOS 的合法流。无 EOS 样本的编码器是项目已有 SDK C 算法，不能称为独立编码器；`validate_writers.py` 再用独立 liblzma raw 解码和参考 7-Zip 提取，逐字节比较原文。输出在 `build-core/lzma-writer-check/`，阶段归档另保存副本。

Writer 的普通 LZMA 使用未知大小 + EOS，以兼容 Python liblzma 的 alone 解码器；LZMA86 使用已知大小 + EOS。原生 C++ Writer 属性 `bcj: bool` 控制 LZMA86 过滤，默认关闭；CLI 尚未接出该开关。普通 LZMA 不允许启用 BCJ。两种 Writer 都只接收一个普通文件，支持空文件；多输入 / 目录、无效属性与 I/O 错误明确失败。

Reader 的格式由注册项确定，不用首字节猜测。`t` 必须解码，验证长度、终止状态和完整输入消耗；本阶段采用单流严格尾随策略，拼接 / 尾随字节拒绝。LZMA 本身没有内容 CRC，不能保证检测任意可解码的内容篡改。当前压缩输入、解码输出和字典上限各为 256 MiB，Writer 字典上限配置为 8 MiB；超大输入、拼接策略和统一流式资源控制另列 TODO。
