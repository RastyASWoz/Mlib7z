# SWF / APM 验收样本

12 个样本：6 个 Flash 文件和 6 个 Apple Partition Map 镜像。独立 Python 构造器配合系统 zlib / liblzma 生成 FWS / CWS / ZWS 与四种 APM 块大小；GNU parted 3.6 另创建真实 Mac 分区表。所有有效样本均与参考 7-Zip 逐路径 / 大小 / SHA-256 核对，未使用现代 Reader 来生成 expected。

| 样本 | 验收范围 |
|---|---|
| empty / tags 的 fws / cws / zws | 最小 ShowFrame、零长度标签、短 / 长标签、未知 tag 999、1.3 MB 原文；FWS 返回 tag payload，SWFc 返回完整 FWS |
| apm-512 / 1024 / 2048 / 4096.apm | 大端 DDM / 分区表、分区表自身、两个不相邻的数据分区、类型扩展名与整块内容 |
| apm-hybrid.apm | DDM 声明 2048 字节块，实际表步长 / 分区单位为 512 字节 |
| parted.apm | GNU parted 创建的 512 字节 APM、分区表 / HFS 类型标签 / 空闲区；数据填入已知模式，重复的 Extra 空闲区名称改为唯一标签以便完整比较 |

容器结构依据保留的 7-Zip 26.01 源码，以及 [Adobe SWF 19 规范镜像](https://open-flash.github.io/mirrors/swf-spec-19.pdf) 的头、RECT、标签结构；压缩构造器使用标准 zlib / liblzma。测试只把标签内容作为字节数据，不验证 Flash 播放行为或标签内部语义。

```powershell
python -B 7z2601-src/test/fixtures/swf-apm/generate.py
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/swf-apm/generate_parted_linux.py
python -B 7z2601-src/test/integration/test_swf_apm.py
ctest --test-dir 7z2601-src/build-core -C Release -R SwfApmReaderState --output-on-failure
python -B 7z2601-src/test/fixtures/swf-apm/validate_writers.py
wsl -d Ubuntu -- python3 -B /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/swf-apm/validate_parted_linux.py
```

普通 CTest 不要求 WSL 或重新生成。parted / libparted 来自阶段归档内解包的 Ubuntu noble 包，没有系统安装，所有操作仅针对自有镜像文件。

Flash 的 Reader 视图对齐参考：`Swf` 读取 FWS 标签，名称为 `序号.tag类型`，不返回 End tag；`Swfc` 读取 CWS / ZWS，返回 `原名~.swf`。创建入口为 `Swf` Writer，只接受一个完整且长度 / 标签结构合法的 FWS 源文件；默认生成 CWS，`mx=0` 保留 FWS，C++ `method=LZMA` 生成 ZWS。直接把 CWS 再压缩会明确失败；CLI 尚未接出 LZMA 创建参数。已有 SWF 的添加 / 删除 / 改名均拒绝，原文件不变。

APM Writer 接收最多 255 个平面文件，每个作为一个 `Apple_File` 分区。`bs` / `blocksize` 接受 512 / 1024 / 2048 / 4096，C++ `type` 可统一设置类型；名称最长 32 字节，不静默截断。分区大小向整块取整，尾部补零；空源文件占一块。零输入可创建只含 map 的镜像。已有镜像修改拒绝，避免把分区表 / 空闲区当成新的用户分区重打包。

原生测试产生 7 个 Writer 输出：FWS / CWS / ZWS 与四种 APM 块大小，放在 `build-core/swf-apm-writer-check/`，阶段归档另存副本。独立 Python zlib / liblzma 验证 Flash 原文，参考 7-Zip 提取所有输出；GNU parted 另核对 512 字节 Writer 的标签、偏移和长度。其余块大小用独立字段 / 切片检查及参考工具核对，不冒称 GNU parted 均已验收。

本阶段不完成 SWF 全部标签语义 / 元数据、任意 LZMA 尾部变体、流式 / 超大输入与播放兼容性；FWS 没有内容 CRC，标签内可解码的任意变化不能保证检出。APM 的旧版不同 entry count / Apple_Void / 驱动特殊重叠布局、完整 boot / driver 元数据、历史名称编码与已有镜像更新尚未完成。Flash 输入 / 输出当前各有 256 MiB 上限，APM 通过分区范围流式读取；Writer 源数据总量仍有 256 MiB 上限，统一资源策略另列 TODO。
