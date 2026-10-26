# APFS 扩展样本（已停止主动扩展）

F35 范围收敛前已建立的证据保留，不参与当前 common 验收门槛。
11 个镜像含上游 dfvfs 的真实镜像、apfsprogs 的空卷，以及 9 个独立 read-tree
构造。构造例未制作完整 spaceman / allocator，不能宣称为可挂载的完整文件系统。

真实来源：固定 dfvfs commit `d365f334da42169276e2083a27f75bc2afa48ea8` 的
`test_data/apfs.raw`，原许可证与来源 JSON 保存在 archive。libfsapfs 20201107
独立读取其主文件、链接字节及属性流，保存完整字节 oracle。另一个空卷由
Ubuntu apfsprogs 生成，原工具要求至少 128 MiB；64 MiB 失败日志也保留。

构造例覆盖基础 TOC / 树、64 位对象 ID、分散 / 稀疏数据、多个卷和 checkpoint
选择等已完成的读取工作，不将其推广为完整 snapshot / clone / Unicode /
压缩 / sealed / encrypted 支持。11 个镜像共 68 项（54 个逻辑文件流与 14 个
目录）通过原生短 I/O / 生命周期 / 取消检查；6 个样本的内容与参考交叉。
其余 5 个构造未通过参考，使用已知字节检查，不归咎于参考工具，也不计通过。

参考 CLI 会将主文件连同附带流选中输出，验证脚本据独立 oracle 核对完整
拼接结果，同时逐一核对属性流，未忽略尾随字节。主库的 logical item 保持独立。
`-so` 的常用归档修复已单独进入 common 测试。

此目录采用 `.xz` 存储包装、manifest / TSV / expected 字节原文；普通扩展
测试不依赖外部工具。来源工具和镜像仅在项目 archive 中，未挂载或修改真实设备。
后续只在有实际 bug 时继续本格式工作，见
[当前范围](../../../../docs/FUNCTIONAL_GAPS.md)。

参考：[dfvfs 固定版本](https://github.com/log2timeline/dfvfs/tree/d365f334da42169276e2083a27f75bc2afa48ea8)，
[libfsapfs](https://github.com/libyal/libfsapfs)，
[apfsprogs](https://github.com/linux-apfs/apfsprogs)，
[Apple APFS reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)。
