# EK-56661 HyperBreak chain

Clean-room Rust research harness for the AF_UNIX GC/OOB UAF tracked as
EK-56661, tested on the author's own HONOR MLY-AN00
(6.12.58-android16-6-g142). It is a device- and kernel-specific
local-privilege-escalation study, not a universal exploit.

> **Authorized research only.** Use this code only on devices you own or have
> explicit written permission to test. The chain rewrites kernel credential
> fields, can open a permissive SELinux window, loads a KernelSU-compatible
> module, and may panic or reboot the device. See `SECURITY.md`.

本仓库是 HyperBreak 内置的 EK-56661 独立净室链，不调用 99491 或其它
CVE 链。核心路径：

- `src/`：56661 引擎（native safegate、cred 写、`loadko`、`patchko`、
  profile 读取）。
- `profiles/`：6 个 6.12、4 个 6.6.118、5 个 6.1.157 内核的 profile
  （worker/selinux/cred/skb trace site、cred 写入偏移、UHID/sk_buff 偏移）。
  6.18.21 和 6.12.81 g52d15 的内核未启用 `CONFIG_AF_UNIX_OOB`，不提供 profile。
- `harness/ksu_chain.sh`：完整链 wrapper（safegate → `0x44,0x34` 配对 cred
  写 → ko_patch → post）。
- `harness/ek56661-post.sh`：root post（ksud links、`patchko`、loadko、
  ksud setup、late-load 管理器注册、KSU feature 下发、FinaSU 管理器加冕、
  enforcing 恢复）。
- `harness/stage_and_run.sh`：冷启动 staging + 全链测试入口。
- `harness/run_safegate.sh`：native permissive 阶段测试入口。
- `mod/patch_ko.py`：把 manager KO 改名为 `ek56661`、中和 init/exit
  重定位并改写导出表名的辅助脚本（历史验证用，不是 `ko_patch`）。
- `ko_patch`：按 slide/vermagic 重定位 manager KO 的独立 C 工具；App
  内置的 `ek56661-ko_patch`（与 `magicroot/ko_patch` 同一份）是
  flavor-aware 构建，Nova/Fina 跳过 `track_throne`。**该工具不是本仓库原创，也不随本
  仓库分发**：它移植自 `woshigenm/CVE-2026-98260` 的
  `app/native/ko_patch.c`（MIT，Copyright (c) 2026 woshigenm）；作者的
  flavor-aware 移植在公开的 `ek/CVE-2026-99491` 仓库
  `src/ko_patch.c` 按 GPL-2.0 分发。本仓库的引擎另有 Rust 侧的 `patchko`，
  用于 late-load init 的 enforcing 恢复位。
- `CRED-PAIRING-20261126.md`：cred 写原语的一次命中双字段优化
  （`0x44,0x34` 配对；0x28 securebits 写已移除，exec 后的能力由 file caps
  接管），附设备实测数据。
- `KSU-CHAIN.md`：运行手册；`CHAIN-PRINCIPLES.md`：全链路分步原理。

## 适用范围

- 设备实测：HONOR MLY-AN00，`6.12.58-android16-6-g142ddad31e60`（全链）；
  6.12 其余 5 个 token（`g3a7/g42f/g4b3/gcd8/gfde`）为同族字段适配，未做
  全链实机复测；
- 理论适配（待设备复测）：6.6.118 的 `g554/g893/f171/ga812`、
  6.1.157 的 `g19a/g264/g12ec/gaaa/g08de`；profile 偏移取自各自
  vmlinux/BTF，`cred_alloc_link`/`skbdata_link`/`target_link` 按各 build
  的反汇编 call site 重算；6.1.157 的 `struct cred` 为 176 字节
  （securebits 0x24、paired T/F 0x3c/0x2c）；6.18.21 的 `gfee/g928`
  （及同族）配置里 `# CONFIG_AF_UNIX_OOB is not set`，AF_UNIX 的 OOB
  原语不存在，因此不提供 6.18 profile；6.12.81 g52d15 同样关闭该配置，
  也已移除；
- 链路依赖 shell 可达的 tracefs、AF_UNIX、uhid；它不是通用 Android 利用，
  也不承诺在未列出的内核上工作。

## 前置条件

- Rust stable + aarch64 Android (bionic) 目标；无外部 crate；
- 完整链需要用户自己提供所选管理器 APK 中的 KernelSU LKM
  （`hb-manager.ko`）、`ksud`（`ksud-cleanroom`）、内核符号表
  （`syms_kernel.txt`）以及 `ko_patch`。这些组件不随本仓库分发；许可见
  `THIRD-PARTY-NOTICES.md`。

## 构建

```sh
cargo build --release
```

App 内置资产与发布名见 `KSU-CHAIN.md`。仓库保留链实现、profile、harness、
辅助脚本和文档；`REPORT.md`、`PORT.md`、`cve_reachability_report.md`、
`harness/allinone22.sh` 是历史研究记录，保留供追溯，不代表现行链；现行
规则以 `README.md`、`KSU-CHAIN.md`、`CHAIN-PRINCIPLES.md` 为准。

## 第三方组件与许可

- 本仓库原创代码：**MPL-2.0**（Mozilla Public License 2.0），见 `LICENSE`
  与 `NOTICE`。
- 文档中的 Linux 内核代码段：**GPL-2.0-only**，不属于 MPL-2.0；见
  `THIRD-PARTY-NOTICES.md` 与 `LICENSES/GPL-2.0-only.txt`。
- Google kernelCTF `EK-56661_lts` 提交：**Apache-2.0**；
  `src/official.rs`、`src/faultmap.rs` 是作者独立 Rust 实现（研究其竞态结构
  与 `lib_fault` 机制），未复制上游 C/C++；见 `LICENSES/Apache-2.0.txt`。
- KernelSU / `ksud` / 管理器 LKM：**GPL-3.0**，外部组件，不随仓库分发。
- Rust 标准库：MIT OR Apache-2.0（编译产物静态链接）。
- `Cargo.lock` 只有本包，无第三方 crate。

## 发布状态

本仓库已公开，当前 annotated tag 为 **v0.1.0**。发布材料与检查清单见
`RELEASE.md`；历史中早期 `REPORT.md` 版本的本机工作区路径已用
`filter-branch` 重写清除（当前树与历史均无该前缀）。仓库不附带任何
manager APK、LKM、`ksud` 或二进制。
