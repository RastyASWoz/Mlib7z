# FLV 内容与音视频轨道验收

F32，2026-10-25。14 个 `.flv.xz` 仅为存储包装；测试解开后交给 FLV Reader。
`manifest.json` 记录包装 SHA-256，以及完整逻辑文件的路径 / 长度 / SHA-256。
`*.items.tsv` / `*.wrapped.tsv` 和 `expected/` 为原生测试提供已知字节与 tag 数。

来源：

- 6 个真实媒体由 FFmpeg **7.0.2** 生成：MP3、PCM s16le、Sorenson H.263、
  H.263 + MP3、AVC + AAC（含 B 帧）、单独 AAC。输入是本地 lavfi testsrc2 /
  sine，没有网络媒体输入；固定参数 / 单线程 / bitexact，命令保存在 archive。
- 8 个独立结构样本覆盖 32 位时间戳、视频先出现、script tag、扩展头、编解码
  类型切换、空容器、仅 metadata、大于 64 KiB 的 tag 和空原始输出。此类已知
  字节不冒充可解码媒体。Python 独立解析完整 tag 链，构造各轨道预期输出。
- 参考 7-Zip 26.01 对 **10/14** 的全路径 / 长度 / SHA-256 和 test 成功；
  扩展头、单流 codec 切换、空 / 仅 metadata 容器被该工具拒绝，4 个不计参考
  通过，新实现仍逐字节验证其有效容器视图。

独立媒体验证：

- 默认双流输出与原始 FLV 的 FFprobe packet 数据 hash / PTS / DTS 一致，
  FFmpeg 解码帧 hash 一致；默认 MP3 / PCM / H.263 的原始输出与 FFmpeg
  stream-copy 完整字节一致。
- 另从实际 C++ `raw=false` 操作提取全部轨道文件；6 个真实源的 **8 条轨道**
  均与原始媒体的完整 packet / 时间戳及解码帧相同，含单流 AAC 的可解码封装。
  普通 CTest 使用已存 oracles，不依赖 WSL / FFmpeg / 网络。

当前低层行为：

- 默认单流 / 同 codec 时，按旧版方式去除每个音视频 tag 的首字节并连接，
  文件名为 `defaultName.codec`。单流 AAC 的该视图含 AAC packet type / config，
  **并非 ADTS**；AVC 原始视图也不等于标准 Annex B 转换，未作此承诺。
- 多流时按音频 / 视频分组，保留 tag、时间戳、AVC composition time 和 codec
  配置，合成标准 13 字节 FLV 前缀；路径为 `defaultName.audio.flv` /
  `defaultName.video.flv`。条目顺序按首次出现，而非音频固定在前。不同 codec
  的单流保留封装，避免用一个原始扩展名表示混合数据。
- C++ 低层 `setProperties` 的 bool `raw=false` 始终保留每条轨道的 FLV 封装，
  供 AAC / AVC 等消费端使用。此为格式选项，未宣称易用 C++ 门面完成。
- Size / PackSize、NumBlocks（ID 38）、Comment（ID 28）和物理大小（ID 44）
  可查询。`getRawStream` 返回拥有字节快照的逻辑文件流，关闭 / 重开原 Reader
  后仍可读取；该快照限制 64 MiB，超限 Unsupported。普通 extract 使用文件
  extent 流式读取，无此前缀截取或整文件缓存；虚拟大源验证开档和取消路径，
  不等于完成真实超大媒体验收。
- 严格检查版本 / flags / DataOffset / 初始 0 back-pointer、各 tag 完整长度 /
  reserved bits / StreamID / PreviousTagSize 和 AAC / AVC 最小 packet 头。
  截断或非法后段不会返回成功前缀；过滤 / 加密、未知 tag 与 enhanced FLV
  明确 Unsupported。编码输入最多 1,048,576 个 tag，extent 也有既有资源上限。
- script body 作为不解释的结构数据跳过，不输出 metadata 项，也未实现完整
  AMF。容器 test 读取提取轨道的实际字节，不在核心库内执行媒体 codec 解码。
  FLV 无整体 checksum / EOF 计数，完整 tag 边界处的合法前缀无法被认作截断；
  任意 payload 翻转也不一定违反容器结构。

生成：`python -B 7z2601-src/test/fixtures/flv/build_fixtures.py`。工具仅解包在
`archive/2026-10-25-f32/tools/`，未安装全局软件或增加运行库依赖。
[独立验证脚本](../../tools/verify_flv.py) / [F32 日志](../../../../docs/validation/2026-10-25-f32/README.md)。

结构依据为本地旧 FLV 参考代码及
[Adobe FLV 10.1 规范（Veovera 保存副本，Annex E）](https://veovera.org/docs/legacy/video-file-format-v10-1-spec.pdf)。
工具来源：[FFmpeg 官方下载入口](https://ffmpeg.org/download.html) 指向的
[John Van Sickle 静态构建](https://johnvansickle.com/ffmpeg/)。未声称该构建由
FFmpeg 项目直接发布；版本、包 / 文件指纹与参数都保存在本轮 archive。
