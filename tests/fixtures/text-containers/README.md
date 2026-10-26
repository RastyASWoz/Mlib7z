# Base64 / Intel HEX 内容样本

F31，2026-10-25。24 个 `.xz` 仅是存储包装，测试先还原再交给对应 Reader；
`manifest.json` 记录包装文件 SHA-256、输出路径 / 长度 / SHA-256 和 IHex 地址。
`*.items.tsv` 与 `expected/*.raw.xz` 供不依赖 JSON 的 C++ 消费端逐字节核对。

来源与独立校验：

- Base64 共 12 个：Python 标准库生成 RFC 4648 的空串 / f / fo / foo / foob /
  fooba / foobar 向量、全字节值、嵌套 ZIP；GNU coreutils 9.4 `base64` 生成
  200,037 字节固定种子二进制；ASCII 空白与旧实现支持的 0xA0 独立构造。
- IHex 共 12 个：GNU binutils 2.42 `objcopy -I binary -O ihex --change-addresses
  0x0800fff0` 生成跨 64 KiB 区间的大样本；独立构造 segment / start、分散 / 乱序 /
  重叠区段、255 字节记录、大小写 / CRLF、空容器、末字节为 0xffffffff 的区段。
  4 个文件另加三条普通数据记录前缀，用来绕过参考工具检测限制。
- SRecord 1.64 Ubuntu `1.64-4.1build1` 对 8 个文件的 15 个地址区段按 crop /
  offset 还原，与原始字节一致。乱序保留工具警告，但成功状态和完整内容都必须
  满足。重叠记录按 7-Zip 语义保留独立条目，不宣称为无歧义 firmware 链接器。
- SRecord 对恰好结束于 2^32 的范围触发断言，首次失败保留日志；该 16 字节
  原始样本改用 GNU objcopy 还原成功，带前缀版本再与 7-Zip 全条目核对。

参考 7-Zip 26.01 对 **18/24** 的全部条目内容、路径与 test 成功。其余 6 个
为工具限制，非错误码 0 的部分输出不计通过：

- 空 Base64 和首次普通空格很早出现的 Base64 被旧启发式拒绝。
- 4 个原始 IHex 的扩展地址记录位于前三行。旧 `IsArc_Ihex` 将 address 字段的
  ASCII `'0'` 与数值 0 比较，拒绝合法记录；本地原源码可复核。带三条普通
  记录前缀的变体通过同一工具的完整解析与提取。

当前功能约定：

- Base64 使用标准 `+/` 字母表，支持完整四字符组、尾部 `=` / `==`、空内容，
  忽略 TAB / CR / LF / 普通空格 / 0xA0。缺失必需 padding、无效字符、尾随数据
  或非零 pad bits 都失败。URL-safe、无 padding 的残缺组、PEM/MIME 外层未支持。
  Base64 本身无校验和，删除完整编码组后的合法前缀无法被此格式检测为损坏。
- IHex 校验 00–05 六类记录、长度、非数据记录 address=0、checksum 与 EOF。
  类型 03 / 05 的入口值不作为数据或新基址；读取不执行它们。相邻地址的连续
  记录合并，其余按源顺序保留为独立条目，extra / property ID 48 `Va` 是 UInt64
  载入地址。单条目名为 defaultName，多条目名为十进制索引，与参考一致。
- IHex 接受 LF / CR / CRLF、行间空行、大小写 hex；不接受注释、BOM、同一行
  拼接记录、EOF 后其他记录。跨 32 位地址空间回绕显式 Unsupported，未伪造数据。
- 两种格式只读，完整加载为拥有所有权的快照，编码输入限制 64 MiB；超限明确
  Unsupported，不能静默只读前缀。IHex 限 1,048,576 个不连续区段。超大流式 /
  跨平台仍未验收。Base64 无 magic，自动打开使用 `.b64` 或强制 `-tBase64`。

生成：`python -B 7z2601-src/test/fixtures/text-containers/build_fixtures.py`，需 WSL
GNU 工具；普通回归不依赖 WSL / 下载 / SRecord。工具仅在项目 archive 下解包。
独立验证脚本为 [verify_text_containers.py](../../tools/verify_text_containers.py)。
版本 / 日志及边界见 [F31 证据](../../../../docs/validation/2026-10-25-f31/README.md)。

规范参考：[RFC 4648](https://www.rfc-editor.org/rfc/rfc4648.html)、
[Arm / Keil Intel HEX](https://www.keil.com/support/docs/1584/default.htm)、
[Microchip HEX 记录说明](https://onlinedocs.microchip.com/oxy/GUID-BB433107-FD4E-4D28-BB58-9D4A58955B1A-en-US-9/GUID-DF9E479D-6BA8-49E3-A2A5-997BBA49D34D.html)。
