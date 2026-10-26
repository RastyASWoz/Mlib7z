# ISO / UDF 独立镜像

10 个镜像由隔离解包的 **genisoimage 1.1.11、mkudffs 2.3 和 udfclient 0.8.11** 生成，工具保存在工作区 `archive/2026-10-23-f15/tools/`。没有安装系统包或挂载 OS 文件系统；udfclient 只访问临时普通镜像文件。

| 镜像 | 验收内容 |
|---|---|
| iso-plain | ISO 9660，110 个目录条目、跨扇区目录、嵌套 / 空目录 / 文件、1.4 MB 文件 |
| iso-multi | 在独立 ISO 上按标准拆成两个 directory records；相同原文和真实两段 extent |
| iso-joliet / iso-both | Joliet / Joliet + Rock Ridge、Unicode / Latin1 名称、长名称与日期 |
| iso-rockridge | Rock Ridge UTF-8 NM、PX / TF，以及 181 字符名称的真实 CE continuation |
| udf-bridge | genisoimage 的 ISO / Joliet / UDF 混合镜像；UDF 短 AD、Unicode、110 条目目录 |
| udf-102 / udf-201 | mkudffs + udfclient；1.02 FE / 2.01 EFE，长 AD / 内嵌数据、嵌套目录 |
| udf-512 | 1.50、512 字节逻辑块，长 AD 和内嵌数据 |
| udf-empty | 有效空文件系统，EFE / 内嵌根目录 |

manifest 保存压缩镜像 / 原始镜像与全部已知文件 SHA-256。`.xz` 只用于缩小仓库体积，测试还原后强制分别调用 ISO / UDF Reader。UDF 的独立导入 / 导出字节还由 udfclient 核对；genisoimage 镜像和全部 UDF 镜像均与参考 7-Zip 交叉提取。mkudffs / udfclient 使用较小的 ASCII 子集，避免该工具的名称转换和小镜像 metadata 空间限制；大目录 / Unicode 由 bridge 样本覆盖。

**名称口径**：参考 7-Zip 26.01 对纯 Rock Ridge 的 NM 按 Windows OEM code page 解码，新实现按 UTF-8。测试分别核对这两种路径口径，文件字节一致；Joliet 和 UDF Unicode 名称直接一致。没有把 OEM 转换产生的名称变化误算成内容损坏。

参考工具对 CE 长名称只保留首个 NM 片段，新实现拼接完整 continuation。该条目在参考侧按独立解析出的首段名称核对，在新 Reader 侧按生成前完整原名核对；两侧文件字节均须与原文相同，不计为参考完整名称通过。

```powershell
wsl -d Ubuntu -- python3 /mnt/e/26UP/ReCA/7z2601-src/test/fixtures/optical/generate_linux.py
python -B 7z2601-src/test/integration/test_optical.py
```

普通回归不需要 WSL 工具。生成器保留已知文件内容和源 mtime，但不承诺镜像内部创建时间等逐位稳定；重新生成须复核 manifest、参考和独立导出结果。

当前未覆盖 El Torito 引导项、Rock Ridge relocation / symlink、跨 session / 多卷、UDF VAT / sparing / metadata partition / extended AD、所有恢复布局或超大输入。ISO Writer 输出标准 primary 别名 + Joliet 原名，有合法路径表和目录扇区填充；当前限 103 个 UCS-2 字符 / component，不支持补充平面名称和超大文件。
