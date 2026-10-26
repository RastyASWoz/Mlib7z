# LVM2 逻辑卷 / 物理卷样本

F34，2026-10-25。13 个 LVM2 文件为独立 Python 构造的标准磁盘布局，**不是
pvcreate / lvcreate 生成**。`.xz` 仅为存储包装；manifest / TSV / expected 保存
每个完整 LV、当前 PV 数据区域和 metadata 文本的已知字节与 SHA-256。

覆盖：单 PV 线性、多段非连续映射、同 PV 多条带交织、zero 段、空 VG、任意
VG 名称与 CRLF、label sector 0 / 1 / 3、双 metadata 副本 / 较新 seqno、忽略
副本、坏主 header 后的恢复、环形回绕文本，以及嵌套 FAT12 / Ext2。
物理扇区使用不同的固定内容，PE 单位或条带顺序错误会改变完整输出字节。

独立工具证据：

- 项目 archive 私有解包 Ubuntu LVM2 **2.03.16**，仅 `pvck --dump headers`
  读取普通文件，指定私有 LVM_SYSTEM_DIR、driverloaded=n 和 nolocking。
  **12 个结构正常样本**全部通过；坏主 header 的恢复例返回 5，错误单列。
  不激活卷、不挂载、不修复，不操作宿主真实设备。检查前后源文件 hash 不变。
- 原 Ubuntu libvslvm **20181227** 对 3 个非空镜像的 **4 个 LV**完整读取，
  大小 / SHA-256 与原文相同，含 32 MiB Ext；另一个空 VG 正常读取为零 LV。
  多段 / 多条带 / 回绕等超出其能力的情况使用已知物理字节独立映射，不计
  libvslvm 提取通过。
- 该旧库的缩进名称解析会把 `{` 包入 PV 名，且 stripes 数组要求分行。
  用于这 4 个输入的 metadata 采用合法的无缩进 / 分行布局；其他样本保留普通
  缩进与 CRLF，核心同时验证。没有修改第三方二进制或用其输出生成 expected。
- 该库在最后一个不足 64 KiB 的 chunk 会越过 LV 读源文件。QA 对数据文件的
  私有副本在**声明的 PV 之外**补 64 KiB 零；原 PV 与 fixture 未变，比较仍限于
  完整声明的 LV。初次失败与最终适配日志均保留，不把失败的部分输出计通过。
- 本地参考 7-Zip DLL 不含 LVM handler，未计其为交叉通过。

当前只读语义：

- 验证 label、MDA header 和 raw metadata 三层原始 CRC32（初值 0xf597a6cf，
  无末尾取反），解析数据 / metadata / bootloader 区域，约束边界及交叠。
- raw location 相对 MDA，回绕后从 MDA+512 继续；仅取已提交、未 ignored 的
  raw_locn[0]，不把 precommit 当作已提交。多个有效副本取较大 seqno；相同
  seqno 的不同内容或不同 VG 标识冲突拒绝。有有效备份的损坏副本可恢复，
  archive warning 可查询。
- 有界语法解析数字、字符串 / 转义、数组、注释和嵌套，拒绝重复字段、坏数字 /
  括号、错误的 segment_count、逻辑空洞 / 重叠、物理分配重叠和非法 PV 引用。
  通过 UUID 匹配当前 PV，采用 `pe_start*512 + physical_PE*extent_size*512`，
  不把逻辑 start_extent 当作物理地址。
- 返回 `LV.img`、当前 `pv_pv0.img` 及 `meta.txt`；meta 保留原 CRLF / 内容，
  去掉存储用 NUL，为拥有所有权的开档快照。LV / PV 数据流式读取，zero 段补零。
  metadata 的 CRC 不认证 payload，普通数据位翻转未必能被此格式检测。
- 多段 / stripe_count>1 可在**同一个当前 PV**中映射；对外部 PV、thin / raid /
  snapshot 等未支持目标，列出大小并标记 unavailable，提取所选目标明确失败，
  不输出伪造零数据；其他可用 LV 和 metadata 仍可选择读取。未提供多 PV provider。
- metadata 文本限 16 MiB、深度 32、100,000 个语法项；每个逻辑文件至多
  1,048,576 个 extent，单 segment 至多 128 stripes。超大 / 跨平台、LVM1、
  metadata-less PV、thin / RAID / snapshot 等完整语义和 Writer 尚未验收。

生成：`python -B 7z2601-src/test/fixtures/lvm/build_fixtures.py`，不依赖安装的
LVM 工具。普通 CTest 不使用 WSL / 下载 / 宿主磁盘。
[内容验证脚本](../../tools/verify_lvm.py) / [F34 证据](../../../../docs/validation/2026-10-25-f34/README.md)。

依据：[LVM2 v2_03_16 源码](https://github.com/lvmteam/lvm2/tree/v2_03_16)，
[layout.h](https://github.com/lvmteam/lvm2/blob/v2_03_16/lib/format_text/layout.h)，
[libvslvm](https://github.com/libyal/libvslvm)。原工具 / 结构来源与日志都保存在
`archive/2026-10-25-f34/tools/`，未增加核心的外部运行时依赖。
