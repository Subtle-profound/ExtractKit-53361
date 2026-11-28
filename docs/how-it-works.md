# 链路原理

> 这份文档讲「为什么每一步是必需的」，不逐行解释 C 代码。源码看 `engine/src/`。

## 0. 一句话

CVE-2026-53361 给的是**一次受控的两点写**（`__skb_unlink` 摘链表 → 两个指针槽被改）。够把 `cred` 的 `uid` 清零、把 `cap_effective` 抬起来，但不够改 SELinux 状态。所以整条链的设计是：**先拿到 uid 0，再用管理器自己的内核模块把 root 变成可持久的能力**。

## 1. 环境闸门（precheck）

开跑前必须确认这些，否则后面的失败无法归因：

| 检查 | 为什么 |
| --- | --- |
| KMI（`6.6` / `6.1` / `6.12`） | 决定结构偏移（`cred` 0xb8 vs 0xb0；`skb_shared_info` 0xd8 vs 0xe0）与用哪份 `ko` |
| 页大小（4K / 16K） | `ko` 与 `slide` 对齐都按页算 |
| `/proc/sys/kernel/modules_disabled` | 为 1 时 `finit_module` 必失败，链在第 5 步断，提前拒跑 |
| lockdown | `integrity`/`confidentiality` 下模块装载被拒 |
| tracefs / `/dev/input/event*` / uhid | 第 2 步的泄漏通道；不同厂商裁剪程度不同 |
| SELinux 强制模式 | 只影响「能不能写出文件」，不影响 uid0 本身 |

判定失败时脚本以固定码退出（`exit 7`），日志里是 `R0 why=precheck_*`。

## 2. 泄漏 `cred`

两条通道，按可用性取其一：

- **uhid 读环**（`leak.rs`）：`uhid_device_add_worker` 的 CFI 链接地址 + 环形缓冲的 `read` 基础偏移，能把 `uhid` 结构里残留的堆指针读出来。
- **evdev 竞态 + tracepoint**（`traceleak.rs` / `race1.rs`）：在 `/dev/input/event*` 上制造短生命周期的对象，用 tracepoint 记录对象的分配/释放次序，再与用户态已知的 `sk_buff` 布局对齐，反推出目标进程 `struct cred` 的地址。

这一段的输出就一行：`child <pid> cred = 0xffffffffXXXXXXXX`。

## 3. 写原语

`__skb_unlink(skb, list)` 做的是：

```c
next->prev = prev;   // *(F) = T - 8
prev->next = next;   // *(T) = F
```

只要让 `next = cred + 0x44`（`cap_permitted`）、`prev = cred + 0x34`（`fsuid` + 4），一次摘除就同时完成两件事：

- `*(cred+0x34) = cred+0x44-8 = cred+0x3c` —— `fsuid` 区域被写成 `cred+0x3c` 的低 32 位
- `*(cred+0x44) = cred+0x34` —— `cap_permitted[0]` 被写成一个**看起来像合法指针**的值

随后用同一个原语的第二次调用把 `uid`、`fsuid`、`cap_effective` 收敛到目标值（`chain.rs` 里的 `stage2` → `capset`）。

**边界**：`T/F` 只能落在 `cred+0x34` 与 `cred+0x44` 这两个位置，所以 `cap_permitted` 只覆盖到第 0 个字（bit 0–31）。`CAP_MAC_ADMIN` 是 bit 33，结构上给不了。

## 4. uid 0 之后为什么不直接改 SELinux

因为做不到（见上）。而且 `setenforce 0` 在开了 `CONFIG_SECURITY_SELINUX_DEVELOP` 的机型上也要 `CAP_MAC_ADMIN`。所以链路最后一步选择了「装管理器模块」，让 `ksud` 之后用内核里的 `kernelsu` 逻辑做提权与授权，而不是靠内核态改 `selinux_state`。

## 5. 装模块（这一段是本项目的主要工作量）

1. **抽 `ko`**：管理器把各 KMI 的 `kernelsu.ko` 用 RustEmbed（`features=["compression"]`）压成**无头 raw deflate 流**（`windowBits=-15`）串在 `.rodata` 里，没有索引、没有终止符。`extractko.rs` 的做法：4 KB 分块算熵（> 7.6 视为压缩区），逐块尝试 raw inflate，按 `consumed` 顺序推进，命中带 `vermagic` 的 ELF 就留下。也兼容 ZIP 成员与裸 ELF。
2. **绑符号**：抽出来的 `ko` 是按管理器的 KMI 编译的，它的 259–261 个 `SHN_UNDEF` 在本机内核里**不一定导出**（实测有一例 82 个缺失，其中就有 `commit_creds`、`kallsyms_lookup_name`、`filp_open`）。`bindko.rs` 把每个 UND 改成 `SHN_ABS`，值写本机 `kallsyms` 地址 + slide。
3. **patch**：模块里用 `getenforce()` 判 SELinux 的地方，把 `tbnz w0, #0` 翻成 `tbz`（`kopatch.rs`，`word & !0x0100_0000`）。
4. **装**：`finit_module`。失败时按 `Unknown symbol X (err -2)` 反查还差哪个符号。
5. **注册**：管理器只认自己签名的管理器，所以 `mgrreg.rs` 读 APK 的 v2 签名块，算 `cert_size` 与 `sha256(cert)`，按 3280 B 记录写 `/data/adb/ksu/.dynamic_managers`（magic `0x4d534b44`、version 1）。之后管理器界面进入「工作中」。

> 注：上游 KernelSU 在 late-load 分支会自己 `track_throne(false)` 扫 `packages.list`；SukiSU Nova / KSUN 走 `.dynamic_managers`。老的 KernelSU 分支永不认动态注册——但 `root`/`su` 本身不受影响。

## 6. slide

所有链接值都是「编译期 kallsyms + KASLR slide」。slide 从 `worker_cfi_link` 反推：候选 `[base, alt, base ± 0xb30]`，要求 `slide & 0x1fffff == 0`。`kptr_restrict=2` 时 `/proc/kallsyms` 全是 0，所以必须靠 profile 里写死的静态链接值 + 这个约束求解。
