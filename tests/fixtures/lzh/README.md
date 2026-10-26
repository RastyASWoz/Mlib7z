# LHA / Lzh 样本

12 个归档由独立 jLHA 20050504 / frontend 0.1.6 生成：stored LH0 与 LH5 / LH6 / LH7，分别使用 0 / 1 / 2 级头。每个样本含奇数长度文件、空文件、嵌套 / 空目录和约 1 MiB 的重复 / 随机混合数据；时间固定为 Unix 1600000000。manifest 记录压缩流、原文大小与 SHA-256。

生成器使用阶段归档中解包的 Ubuntu `jlha-utils` / `libjlha-java` jar 和本机 Java，不安装系统包。命令选项顺序为 `c0o5` 等；头级别必须放在 `o5` 之前，避免工具吞掉参数后回落为默认设置。已核对实际成员头和压缩方法，不以文件名代替验证。

```powershell
python -B 7z2601-src/test/fixtures/lzh/generate.py
python -B 7z2601-src/test/integration/test_lzh.py
ctest --test-dir 7z2601-src/build-core -C Release -R LzhReaderState --output-on-failure
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/lzh/validate_linux.py
```

普通 CTest 只读取已存样本与参考 7-Zip；Lhasa 0.4.0 另在 WSL 独立提取全部 12 个归档并核对原文。新 Writer 创建标准 level 2 的 LH0 / LHD 条目，保留完整路径 / 名称、Unix 时间、CRC16 和 common header CRC；不再错误添加数据填充。参考工具和 Lhasa 检查输出；原生测试用内存流验证 304 字节的成员名称，Lhasa 核对该名称与 CRC，不要求操作系统创建超过自身文件名限制的文件。

新 Writer 输出在 `build-core/lzh-writer-check/`。CLI 测试包括奇数长度、多文件 / 空目录、长路径、选择、添加 / 删除 / 改名和改扩展名检测；坏头 checksum / header CRC / data CRC、扩展链、范围和静态 Huffman 块必须正常失败。Writer 当前仅 stored；显式请求非零压缩级别会失败并保留原归档。

本阶段独立验收 LH0、LHD、LH5 / LH6 / LH7 和 0/1/2 级头。LH4 / LZ4 读取分支仍需真实样本；LH1 动态 Huffman、LH2 / LH3、LZS / LZ5 等方法明确不支持，不能套用 LH5 解码。64 位大小扩展、其他头级别、SFX、日文 / OEM 编码、全部 Unix 链接 / 属性恢复和压缩 Writer 尚未完成。CLI 的 Windows 超长源路径仍有边界；核心长名称能力和 OS 文件路径能力分别记录。
