# 致谢（ACKNOWLEDGEMENTS）

这条链能跑起来，绝大部分功劳属于上游。下面按「用了什么」列清楚。

## 一、漏洞与利用链

| 项目 | 作者 | 许可 | 本项目用它做什么 |
| --- | --- | --- | --- |
| [CVE-2026-53361](https://github.com/woshigenm/CVE-2026-53361) | [woshigenm](https://github.com/woshigenm) | MPL-2.0 | **本仓库的引擎直接派生自此**：uhid / evdev 侧泄 `cred`、`__skb_unlink` 写原语、`chain.rs` 的三步提权、`mod/patch_ko.py` 的绑定语义、`profiles/` 的结构偏移 |
| [CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) | woshigenm | MIT | 同系列的另一条链路（posix timer UAF），本仓库只在文档里引用其结论 |
| [CVE-2026-99491-FANXIAOCHAO](https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO) | woshigenm | GPL-2.0 | 同系列链路；本项目早前版本的 `exp.c` 与 `ksu_boot.c` 参考过它，本仓库不含其代码 |

## 二、运行环境

| 项目 | 作者 | 许可 | 用途 |
| --- | --- | --- | --- |
| [KernelSU](https://github.com/tiann/KernelSU) | tiann 与贡献者 | GPL-3.0 | 提供 `ksud`、`kernelsu.ko`，以及 `kernel/core/init.c` 里 late-load 后的 `track_throne(false)` 注册路径 |
| [SukiSU / SukiSU Nova](https://github.com/SukiSU-Ultra) | SukiSU 团队 | GPL-3.0 | 同上（本机实测用的就是 SukiSU Nova 35102-6） |
| [Shizuku](https://github.com/RikkaApps/Shizuku) | RikkaW | Apache-2.0 | App 侧拿 ADB 权限通道（无 root 时的入口） |
| [Backdrop](https://github.com/Kyant0/Backdrop) | Kyant0 | 见上游 | 界面的玻璃折射层（`glass/` 模块） |

## 三、特别说明

- **上游 profile 的一个错值**：`worker_cfi_link` 曾按 `符号 + 0x288` 写。我们用 boot 内核实测字节核对后改回函数入口（入口处 `paciasp; stp x29,x30,[sp,#-0x20]!`），并在 9.503 把 6.1 / 6.12 两条一起修正。这条修正回馈给上游更合适，欢迎 upstream 直接取用。
- **绑定符号这件事**：上游 `mod/patch_ko.py` 提供了「把 UND 改成绝对地址」的思路；本项目把它做成引擎内的 `bindko` 子命令，并按每个 KMI 的 `ko` 的 UND 表精简符号表，才有 `bound=259 missing=0` 的结果。
- 感谢所有把 `kallsyms`、`boot.img` 解析、SELinux 标签踩坑记录写成文档的人——没有那些记录，标定这一步不可能做成「导入官方 boot 就能算」。
