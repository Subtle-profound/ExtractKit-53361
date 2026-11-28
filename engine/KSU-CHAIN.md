# 56661 → KernelSU chain (branch `main`)

This branch is a standalone EK-56661 chain: it opens permissive with
its own `selinux` target, reaches root with its own cred writes, and loads
KernelSU with its own `loadko` mode. It does **not** call the 99491 engine,
its avcset/agent modes, or any other CVE chain.

## Flow

1. `ksu_chain.sh` first opens a permissive window with the same 56661
   primitive: `chain2 --attempts 300 --safegate 1 --target selinux`
   (a dataref decrement on `selinux_state`). This works under enforcing and
   is the chain's only SELinux bootstrap.
2. It creates the cred child (`chain2 ... credleak`), writes the paired
   `0x44` cap_bset + `0x34` cap_permitted store, then patches the manager
   LKM for this boot's slide and releases the child.  The old `0x28`
   securebits store is gone: it required a 4G-aligned scratch page and
   caused two panics (21:04 page_request, 22:06 SEA).  The child now tags
   the engine binary and a `/system/bin/sh` copy with
   `security.capability`; file caps survive exec despite securebits 0x2f,
   so the directly exec'd engine (and its `loadko`/`patchko` modes) keeps
   CAP_SYS_MODULE without the F write.  The mksh post shell drops its own
   caps at startup (the log shows `[post56661] CapEff: 0`); the post's
   direct `$ENGINE` execs re-apply the file caps.
3. `src/traceleak.rs` `cred_child` finishes its capability proof and execs
   the **direct engine path** (`readlink /proc/self/exe`, not the
   `/proc/self/exe` magic link) with the `execprobe` argument and the post
   path in argv, so the exec applies the `security.capability` tag set on
   the engine.  `exec_probe` then re-proves the caps and, when
   `EK56661_POST` is set, execs the file-capped `/system/bin/sh` copy
   (`/data/local/tmp/hb-sh-cap`) with the post; plain `/system/bin/sh` is
   only the fallback when the copy is missing.
4. `harness/ek56661-post.sh` runs, with no other CVE engine:
   - `cp ksud-cleanroom /data/adb/ksud` and create the
     `/data/adb/ksu/bin/{su,ksud}` links the other routes create.  There is
     no direct relabel: the root child has no CAP_MAC_ADMIN (its capability
     set is the cred address high half, `0xffffffXX`; this boot
     `0xffffff88`) and the direct `lsetxattr` on `security.selinux` only
     ever returned EINVAL; the relabel happens inside the su install
     below,
   - `ek56661 patchko <hb-manager-patched.ko>`: flips the manager LKM's
     late-load `tbnz` after `getenforce()` into a `tbz`, so loading the
     module does not call `setenforce(1)` while the wrapper's permissive
     window is open.  The site is located through the ELF symbol and CALL26
     relocation tables and checked against the surrounding
     `mov w0,#1; bl setenforce`; an unknown layout is refused without
     writing a byte, and the chain keeps the permissive-fallback path,
   - `ek56661 loadko <ko> allow_shell=... [force_feature=su_compat:0]`
     (finit_module); after a successful load the engine runs the KSU
     GRANT_ROOT handshake (magic reboot + ioctl 0x4b01) so the
     manager/shell userspace can get uid-0 su,
   - publishes `EK56661_ENF_AFTER_LOADKO`.  With patchko it stays 0 and
     `/data/adb/ksud install` runs through the su link in one pass; if the
     module restored enforcing (patchko unavailable on that LKM), the
     doomed su is skipped and the post opens a 56661-native permissive
     window first,
   - applies the requested KSU features (`su_compat`, `kernel_umount`,
     `selinux_hide`, `adb_root`) through `ksud feature set` while the
     window is still permissive, one `EK56661_FEATURE_<name>` line each
     plus a `EK56661_FEATURES` summary,
   - registers the manager package with the manager's own
     `ksud late-load --kmi … --package-name …` (userspace stages only; the
     LKM is already live), logging `EK56661_LATELOAD=ok|fail|skipped`,
   - crowns the FinaSU manager (step 4.5 in the script): saves the
     `/data/system/packages.list` mode, makes it world-readable for the
     scan, forces a throne rescan through the manager's
     `ksud dynamic set-uid <uid>` ioctl, verifies the new
     `Crowning manager:` line in dmesg, restores the mode (also from the
     exit trap), and force-stops a stale manager process.  This is needed
     because FinaSU's `ksu_cred` inherits the loader's capability word,
     which has no CAP_DAC_OVERRIDE; `dynamic set-uid` still returns E0005
     after a successful crowning, so dmesg is the verdict.  The step is
     best-effort and never gates the chain,
   - restores enforcing with a direct selinuxfs write first (uid 0 in a
     permissive window) and KSU su as fallback, printing `EK56661_ENFORCE`
     before any failure exit,
   - writes `/data/local/tmp/ek56661.done`.
5. `ksu_chain.sh` waits for that done file and only then prints
   `HB_CHAIN_DONE=1 HB_RC=…`.

## Prerequisites in `/data/local/tmp`

`ek56661`, `ksud-cleanroom`, `hb-manager.ko` (unpatched source),
`ko_patch`, `syms_kernel.txt`, `ek56661-post.sh`. `ksu_chain.sh` re-patches the
KO with the slide exported to `ek56661_slide`; no previous boot's patched
KO is reused.

## 56661 资产发布名（2026-11-24 规范）

| 角色 | 发布名 | 运行时路径 |
|---|---|---|
| 引擎 | `ek56661` | `/data/local/tmp/ek56661` |
| root post | `ek56661-post.sh` | `/data/local/tmp/ek56661-post.sh` |
| 链 wrapper | `ksu_chain.sh` | `/data/local/tmp/ksu_chain.sh` |
| KASLR slide | — | `/data/local/tmp/ek56661_slide` |
| 引擎路径桥 | — | `/data/local/tmp/ek56661_engine` |
| 完成标志 | — | `/data/local/tmp/ek56661.done` |

共用 KSU 资产保持既有名字：`hb-manager.ko`（源）、
`hb-manager-patched.ko`（当前 boot）、`ksud-cleanroom`、`ko_patch`、
`syms_kernel.txt`。发布目录 `/sdcard/cccodroid/ek56661/` 内含上述
56661 文件、共享资产和 `SHA256SUMS`。`credinfo`、`uaf_progress`、
`credchild_*`、`execprobe_*` 只是测试期内部文件，不算发布资产。

App 侧资产沿用同一套名字：`research/ek56661`（引擎）、
`research/ek56661-post.sh`（post）、`research/ek56661-run.sh`（wrapper）、
`research/ek56661-ko_patch`（与 `magicroot/ko_patch` 同一份 flavor-aware
构建）；按内核拆分的 profile/syms 放在
`research/ek56661-profiles/<token>.profile` 和
`research/ek56661-syms/<token>.txt`。App 按当前管理器包名导出
`CVE99491_FLAVOR`，56661 不再对 Nova/Fina 打 `track_throne`。

## App/log synchronization

The wrapper deliberately waits for the post child's done file before
printing the final `HB_CHAIN_DONE` marker. The app's `ProcessStreamingRunner`
treats `HB_CHAIN_DONE=1 HB_RC=` as completion; printing it earlier (when only
the parent exploit exits) would mark the task complete before the KSU child
actually finishes. Conversely, the post child inherits the exploit process's
stdout, so its lines stream to the app while it runs; the wrapper's marker
closes the status only after the real outcome.

## 构建与验证

```sh
cargo build --release
```

- g142 已实测：原生 safegate 开窗 → `0x44,0x34` 配对 cred 写 →
  cred root → `patchko` → `loadko` → `EK56661_SETUP_OK=1` → feature
  下发 → 最终 `EK56661_ENFORCE=1`。
- 冷启动复测检查 `EK56661_PATCHKO_OK`、`EK56661_ENF_AFTER_LOADKO`、
  `EK56661_SU_READY`、`EK56661_KSUD_RC`、`EK56661_LOADKO_RC`、
  `EK56661_SETUP_OK`、`EK56661_FEATURE_*`、`EK56661_SU`、
  `EK56661_ENFORCE`、模块 `Live`、`su -c id`。
- 56661 的 root 子进程能力字是 cred 地址高半 `0xffffffXX`（每 boot 不同：
  `0xffffff80` / `0xffffff88` / `0xffffff8b` 都见过）。低 3 位（CHOWN /
  DAC_OVERRIDE / DAC_READ_SEARCH）不保证有——本 boot 的 `0xffffff88`
  就没有 CAP_DAC_OVERRIDE——而 CAP_MAC_ADMIN（cap[1]）一定没有。
  enforcing 恢复先由它在 permissive 窗口内直接写
  `/sys/fs/selinux/enforce`（uid 0 过 DAC，setenforce 的 avc 检查在
  permissive 下放行），KSU su 只作后备；post 在任何失败退出前都会打印
  实际 `EK56661_ENFORCE`，App 以 `EK56661_ENFORCE=1` 判定成功。
  缺少 CAP_DAC_OVERRIDE 的 boot 上，FinaSU 的 throne 扫描读不了 0640 的
  `packages.list`，需要 4.5 的临时 mode + rescan（见管理器加冕一节）。
- 6.1 内核还需 56661 原生清 `sig_enforce/module_blacklist`；6.12 不走
  这条路径。

## 2026-11-25：开窗提速、patchko 与 feature 下发

- 孔池焚烧改为进程级一次性：第一次 safegate 前 arm 2048 个 UHID 载体
  （`hole burn=2048 kind=uhid`），这一代载体在进程生命周期内保持分配，
  safegate miss 不再重建/释放。key payload 焚烧只在 permissive 且 key
  配额已提高时可用；tmpfs `user.*` xattr 焚烧在本内核不可用
  （`CONFIG_TMPFS_XATTR` 未开启，恒 EOPNOTSUPP）。
- 冷态 enforcing 开窗因此降到秒级：终端实测
  `chain2 --target selinux` 2.87 s（attempt 3 PURGED、首次 gate
  `confirmed=true`、`full32=14`、enforce 1→0）；App 成功日志一（Nova
  管理器，安静窗口）开窗段约 2.5 s（第一次 attempt 即命中，
  `inpage=32`）。
- 开窗耗时随设备负载波动：App 成功日志二（ReSukiSU 管理器）用了 137
  次 attempt（4 次 purge、1 次 confirmed），开窗段约 15 s；当时的
  0x28 三字段流程仍各自 run=1 命中（现行只做 `0x44,0x34` 配对），
  整任务约 52 s。载体 gate 的概率性没有变化，静默窗口才是秒级的关键。
- 管理器 LKM 的 late-load init 原本在 `getenforce()==0` 时调用
  `setenforce(1)`，会把 wrapper 打开的窗口立刻关掉，第一次 su 因此
  失败、post 要再跑一次开窗（约 2.6 s）。`patchko` 把该分支的 `tbnz`
  改成 `tbz`：permissive 时跳过 printk+setenforce；enforcing 开机时仍
  会 `setenforce(1)`，不会把 enforcing 设备改成 permissive。
- patchko 的形状校验在真实日志里生效过：ReSukiSU 的 LKM 打印
  `EK56661_PATCHKO=fail reason=setenforce call shape not found after
  the tbnz`，工具拒绝写文件；该 LKM 的 late-load 本来就不恢复
  enforcing（`EK56661_ENF_AFTER_LOADKO=0`），首轮 su 直接成功，
  链按原行为继续。Nova 的 LKM 则被正常补丁，`EK56661_PATCHKO=ok`。
- App 成功日志一/二共同显示：`EK56661_ENF_AFTER_LOADKO=0`、没有
  `SETUP_FALLBACK`、`EK56661_SETUP_OK=1`、`EK56661_LATELOAD=ok`、
  `EK56661_SU=ok`、`EK56661_ENFORCE=1`、`EK56661_DONE=1`。旧构建日志
  里的 `EK56661_SELINUX_HIDE=skipped` 是 feature 放在 enforcing 恢复
  之后的问题，现已修正。
- feature 下发实机验证（终端，以及 App 日志二）：四项全部成功
  `EK56661_FEATURE_su_compat=1`、`kernel_umount=1`、`selinux_hide=1`、
  `adb_root=0`，`selinux_hide` 回读 `Status: enabled` →
  `EK56661_SELINUX_HIDE=ok`，随后 `EK56661_ENFORCE=1`。

## 管理器 flavor 与 track_throne（2026-11-24）

`ko_patch` 必须识别管理器：只有 legacy 管理器才给 KSU 打
`track_throne`（并去掉 noenforce）；Nova / Fina 这类管理器必须跳过该项，
否则 KSU 起来后管理器进程困在 ksu 域，system_server / FWB 会异常。

- 新版 `ko_patch` 读取 `CVE99491_FLAVOR`，打印
  `FLAVOR=%s legacy_patch=%d`；变量缺失按 legacy=0 处理（安全跳过）。
- App 的 56661 路线用 `magicRootFlavorForPackage()` 从当前管理器包名推导
  flavor，在 run 脚本里 `export CVE99491_FLAVOR=...`，与
  `56661-ko_patch` / `magicroot/ko_patch` 是同一份工具。
- 20:18 的一份日志：管理器 `me.yuki.fina`，旧 ko_patch 仍打印
  `TRACK_THRONE=patched`；20:22 出现 FWB_FREEZE（system_server pid 3363、
  framework pid 3504）。内核无 panic（pstore 空，PS_HOLD /
  reboot_longkey 是正常的重启记录），定性为框架/用户态冻结。
- 手工 harness 不设置 flavor 时新版 ko_patch 自动跳过 track_throne，
  不会再复现该冻结。

## 2026-11-24 实测：重启根因与修复

18:51 的全链重启已定位，**不是 KSU/ksud 路径**：

- `last_kmsg` 里 18:53:19 的 panic 栈是
  `do_exit -> task_work_run -> __fput -> sock_close -> unix_release_sock
  -> sk_skb_reason_drop -> kfree`，`kernel BUG at mm/slub.c:534`
  （`CONFIG_SLAB_FREELIST_HARDENED` 的 `BUG_ON(object == fp)` 双重释放检测）。
- 更早 18:51:24 已有一次
  `cache_from_obj: Wrong slab cache. skbuff_head_cache but object is from
  kmalloc-8k`：`unix_stream_recv_urg -> consume_skb` 把 DGRAM 数据缓冲当成
  sk_buff 释放；socket 仍持有该缓冲，进程退出时再次释放就命中 BUG。
- 触发进程是 `ek56661`，不是 sh/ksud；测试超时把 keeper 一起杀掉后，
  最后一个 fd 释放落在 ek56661 进程里。**KSU 模块没有参与这次崩溃**。
- 同一轮日志还发现 `EK56661_POST` 根本没生效：`leak_cred_exec` 和
  `cred_child` 两次 `execve` 都用 `envp=0`，环境变量被清掉；post 脚本从未
  启动。重启后 18:55 的 KSU 是 99491 App 链加载的，不是 56661 的 post。

修复（`src/chain.rs` / `src/traceleak.rs`）：

1. 任意写模式（`--wtarg`，`wtarget != 0`）把 DGRAM fake 的
   `skb->users` 设为 2。写原语在 `__skb_unlink` 里先完成，
   `consume_skb` 只减引用、不释放宿主数据缓冲；socket 关闭时只释放一次。
   递减模式（selinux）仍为 `users=1`，但递减 fake 位于 uhid anchor 的
   非 slab 输入区，错误缓存释放会被拒绝，因此同样不需要 keeper。
2. 只有页级 `uaf_probe` 仍 fork keeper（需要持有 anchor/报文页）；
   若 fork，keeper 在 destructive recv 返回后**立刻**启动、`setsid`
   脱离进程组，忽略 HUP/INT/PIPE/TERM，stdio 重定向到 `/dev/null`
   （App 的流仍能收到 EOF）。
3. post 路径通过 argv 传递：`leak_cred_exec` 把 `EK56661_POST` 放进
   credchild 的 argv，`cred_child` 再传给 `execprobe`，两次空 envp 也不丢。
4. cred 子进程启动后关闭继承的 4096 个 uhid/socket fd，post shell 和 ksud
   不再继承整棵 exploit fd 表。

已验证（2026-11-26 22:50，g142，SELinux 最终已还原 1）：

```
56661 native safegate: attempt 94 PURGED, safe gate confirmed=true, enforce 1 -> 0
FIELD 0x44,0x34 HIT run=1 (fired 1 -> 2)
credchild: uid=0 CapPrm/CapEff/CapBnd=00000000ffffff88
[execprobe] after exec: CapPrm/CapEff 00000000ffffff88
EK56661_LOADKO=rc=0 EK56661_LATELOAD=ok EK56661_SU=ok
EK56661_MANAGER=crowned uid=10347
EK56661_DONE=1 / HB_CHAIN_DONE=1
uptime 连续，dmesg 无 cache_from_obj/slub BUG
```

一次配对命中同时设置 cap_permitted 与 cap_bset；0x28 securebits 写已移除
（旧的三字段日志只保留在 git 历史中）。exec 后的能力由 file caps 保持，
详见 `CRED-PAIRING-20261126.md`。

## 链内 permissive：56661 自己的 selinux target

56661 的 credleak 需要读
`/sys/kernel/tracing/events/kmem/kmem_cache_alloc/id`，enforcing 下该文件
被 SELinux 拒绝。因此 `ksu_chain.sh` 第一步就用**同一个 56661 原语**开窗：

```
chain2 --attempts 300 --gate 0 --safegate 1 --target selinux
```

它走 `unix_stream_recv_urg` 的 dataref decrement，把
`selinux_state.enforcing` 从 1 减到 0；实测在 enforcing 下 attempt 3
`confirmed=true`，不需要 99491 或任何其他 CVE 链。窗口打开后再跑 credleak
和 `0x44,0x34` 配对写。

全链顺序（全部 56661 原生）：

1. `ksu_chain.sh` 用 `--target selinux` 开窗，确认 enforce=0。
2. 引擎在 leak_anchor 后写 `/data/local/tmp/ek56661_slide`（并打印
   `EK56661_SLIDE=0x...`）。
3. credleak + `0x44,0x34` 配对写；然后 `ko_patch` 用该 slide 和 `uname -r` 重打
   manager LKM；最后写 go marker。
4. `ek56661-post.sh` 直接 `cp` ksud、用 `ek56661 loadko` 调 finit_module；
   不调用 `wacom-99491` 的任何模式。
5. 模块加载前先 `patchko`，late-load init 不再恢复 enforcing；ksud setup
   直接在窗口内走 KSU su，su 不可用时才落到 56661 原生 permissive 兜底。
   若 LKM 没有可补丁的形状，模块 init 会自己恢复 enforcing，post 看到
   `EK56661_ENF_AFTER_LOADKO=1` 后跳过注定失败的 su，先重开窗。
6. feature 下发完成后先由 root 子进程直写 selinuxfs 恢复 enforcing=1，
   KSU su 兜底：56661 能力集没有 CAP_MAC_ADMIN，但在 permissive 窗口内
   该写由 uid 0 直接完成（DAC 通过、avc 在 permissive 放行）。模块加载
   失败时模块 init 会自行恢复；post 的 EXIT trap 也会先直写、再 su，
   确保退出时 `EK56661_ENFORCE` 反映真实状态。

## 冷启动测试清单

- 重启后把当前构建的 `ek56661`、`ksu_chain.sh`、`ek56661-post.sh`、
  `hb-manager.ko`、`syms_kernel.txt`、`ksud-cleanroom`、`ko_patch` 放到
  `/data/local/tmp`；App 资产由 App 自动 staging，不用手放。
- 直接运行 `ksu_chain.sh`：原生 safegate 开窗 → credleak → `0x44,0x34`
  配对写 → ko_patch（带管理器 flavor）→ go marker；post 的 done 文件出现前
  wrapper 不打印 `HB_CHAIN_DONE`。
- 成功后检查 `EK56661_SU_READY`、`EK56661_LOADKO_RC=0`、
  `EK56661_SETUP_OK=1`、`EK56661_ENFORCE=1`、`/sys/module/kernelsu`
  为 Live、`su -c id`。
- 全链结束后 `ps` 不应再有 `ek56661` 进程：任意写和原生 safegate 都
  不再 fork keeper，只有页级 `uaf_probe` 保留 keeper。

## 6.x 内核 profile（branch）

`profiles/ek56661-<token>.profile` 覆盖 HyperBreak 内置 token：

```
6.12 (6): g142ddad31e60  g3a7ac1674240  g42fcf008ff5c
          g4b3671e1f5b7  gcd85666d7884  gfde7767f6ef6
6.6  (4): g554929766a0d  g893e848657cc  gf17133276a57  ga812a1946391
6.1 (5): g19a495a97bff  g2646292297b1  g12ec16899c1d  gaaa383620ebf
         g08de1e2b38ba
```

6.18.21 的 `gfee/g928`（以及同族）内核配置为
`# CONFIG_AF_UNIX_OOB is not set`，`struct unix_sock` 没有 `oob_skb`，
AF_UNIX 的 OOB 原语被编译掉，因此 6.18 不提供 profile；6.12.81 的
`g52d15` 同样关闭该配置，已从 6.12 列表中移除。

引擎用 `--profile <path>` 加载；`ksu_chain.sh` 默认读
`/data/local/tmp/ek56661.profile`，也可用 `EK56661_PROFILE` 覆盖。
`stage_and_run.sh` 按 `uname -r` 的 `-g<token>` 自动选 profile。

字段：`worker_cfi_link`/`worker_cfi_link_alt`（UHID worker 的 CFI/函数
链接）、`selinux_link`、`cred_alloc_link`（`prepare_creds` 内
`bl kmem_cache_alloc*` 的返回地址：g142 `+0x2c`、6.6 g554/f171 与
6.1 `+0x20`、6.6 g893 `+0x24`）、`cred_site_low21`、`skbdata_link`
（`sock_alloc_send_pskb` 内 `bl alloc_skb_with_frags` 的返回地址：
g142 `+0x6c`、6.6 g554/f171 与 6.1 `+0x78`、6.6 g893 `+0x224`；
0 表示按 pid+req 通配）、`cred_req`、`cred_*_off`（6.12/6.6 cred 184
字节，T/F/securebits 字段 = 0x44/0x34/0x28；6.1 cred 176 字节，
T/F/securebits = 0x3c/0x2c/0x24。现行链只写 T/F 配对，securebits 不再写）、`uhid_waitq_off`（waitq.head.next，BTF 的 waitq
基址 +8）、`uhid_input_data_off`、`uhid_read_base_off`（6.12/6.6/6.1
0x58，6.18 0x50）、`target_link`（`core_pattern+0xf4`）、`skb_*_off`
（6.6 head/data/users =0xD0/0xD8/0xE4，6.12/6.18/6.1=0xD8/0xE0/0xEC）。

g142 已在本机用 `kaslrleak --profile` 验证 slide=0x13e5c00000，并完成
全链实机验证。6.12 其余 token 的 skbdata 已按各自内核收紧：
g3a7/g42f 用 `+0x6c` 值，g4b3/gcd8/gfde 用 `+0x80` 值。6.6
的 4 个 token 和 6.1.157 的 5 个 token 是按各自 vmlinux/BTF 反汇编
得到的理论适配（未实机复测）；6.1.157 的 `CONFIG_AF_UNIX_OOB=y`、
`oob_skb` 在 `unix_sock` 0x478，cred/T-F 偏移按 176 字节布局设置。
ga812 的 `target_link` 由同族 .data 布局推导，cred/skb 站点保留通配。
所有 token 仍需在对应机型上做字段写
验证后才能算实机确认。profile 只携带内核数据，不调用其它 CVE 链。

## 进程自清理

- 任意写字段（`users=2`）不再 fork keeper：DGRAM socket 仍是宿主唯一
  所有者，进程退出时只释放一次。
- SELinux safegate（非 skbhost）也不再 fork keeper：递减 fake 位于
  uhid anchor 的非 slab 输入区，`consume_skb` 的错误缓存释放被拒绝；
  victim 的 `oob_skb` 已置 NULL，载体归 uhid fd。
- 只有页级 `uaf_probe` 仍保留 keeper（它需要持有 anchor/报文页）；
  KSU 主链不走这条路径。

因此全链完成后不应残留 `ek56661` 休眠进程；下一次冷启动全链会检查
`ps`/dmesg 确认退出安全。

## 6.12 profile 数据核对（2026-11-24）

- 6.12 的 6 个 token 的 UHID worker 链接都是 `uhid_device_add_worker` **函数入口**
  （KCFI 构建的 `uhid+0x2418` 直接指向函数），不是独立的 CFI jump table；
  profile 的 `worker_cfi_link` 是历史字段名。
- `sock_alloc_send_pskb` 的 kmalloc trace 返回点有两类：g142/g3a7/g42f
  是 **+0x6c**，g4b3/gcd8/gfde 是 **+0x80**；profile 的 `skbdata_link` 必须
  写对应值。
- 6 个 6.12 BTF 的公共布局一致：cred size 0xb8，euid 0x18、fsuid 0x20、
  cap_permitted 0x38、cap_effective 0x40、cap_bset 0x48；uhid waitq 0x1178、
  input data 0x56、worker 0x2418；sk_buff 字段与 g142 相同。
- 现行 56661 只用 `0x44`+`0x34` 的配对写：`T=cred+0x44` 落 cap_bset
  低半，reciprocal `F=cred+0x34` 的高半落 cap_permitted 低半；两者都不是
  cred 真实字段偏移。`0x28`（securebits）只保留为历史/布局字段，现行链
  不再写它。不要用 99491 的 write-off 替换。

## safegate 重试与 KSU 选项（2026-11-24）

- `chain2` 在 safegate PURGED 但 `confirmed=false` 时不再立即返回，而是在同一
  进程继续下一轮 attempt；实测同一 run 内 attempt 25 miss → attempt 49
  `inpage=23 confirmed=true`，随后正常开窗。wrapper 的 3 次 run 只作为外层兜底。
- wrapper 把 `EK56661_SELINUX_HIDE` / `EK56661_ALLOW_SHELL` /
  `EK56661_SU_COMPAT` / `EK56661_KERNEL_UMOUNT` / `EK56661_ADB_ROOT` 写入
  `/data/local/tmp/ek56661_options`；root post 的 env 为空，启动时
  source 该文件。post 把 `allow_shell=${ALLOW_SHELL:-1}` 传给 `loadko`
  （`SU_COMPAT=0` 时再加 `force_feature=su_compat:0`，与 MagicRoot 的
  load-time key 一致），模块加载成功后引擎执行 KSU GRANT_ROOT，并打印
  `EK56661_GRANT_ROOT=ok|fail`。
- post 先在 permissive 窗口内创建 `/data/adb/ksu/bin/{su,ksud}` 链接并
  打印 `EK56661_SU_READY`；`EK56661_ENF_AFTER_LOADKO=0` 时模块加载后
  **一次遍历** su 路径执行 `ksud install`，`allow_shell=1` 时再做一次
  `su -c id`。su 不可用只记 `EK56661_SU=skipped`，不是链失败。
- KSU feature 必须在恢复 enforcing **之前**下发：enforcing 下 root 子
  进程仍在 shell 域，连 `/data/adb/ksu/bin/su` 都 stat 不到。四项分别
  `ksud feature set su_compat/kernel_umount/selinux_hide/adb_root`，打印
  `EK56661_FEATURE_<name>=<value>` 与 `EK56661_FEATURES`；旧标记
  `EK56661_SELINUX_HIDE=ok` 仍保留，以 `feature get` 的
  `Status: enabled` 为准。把这一步放在 enforcing 恢复之后，日志里只会
  剩下 `EK56661_SELINUX_HIDE=skipped`（上一构建的 App 成功日志就是这种
  情况）。

## KSU su 就绪与 fallback（2026-11-24）

- 99491 的 `agent_install` 在复制 ksud 后立即创建
  `/data/adb/ksu/bin/{su,ksud}` 符号链接；其他路线因此 su 路径立即可用。
- 56661 post 之前只复制 ksud，Fina/Nova 等管理器不会替它创建该路径，
  因此 60 秒 poll 白等。现在 post 在 loadko 前就创建同样的 links，
  并打印 `EK56661_SU_READY`；模块加载后按
  `/data/adb/ksu/bin/su` → `/system/bin/su` **一次遍历**执行
  `ksud install`，不再 poll，也不再重试等待。
- `/data/adb/ksud` 必须带 `u:object_r:ksu_file:s0`。不写则 enforcing
  恢复后 KSU 域/管理器无法执行 ksud：模块显示 Live，管理器却拿不到
  root。root 子进程直写 `security.selinux` 只会得到 EINVAL
  （没有 CAP_MAC_ADMIN），所以 relabel 放在 su 子进程里做——它在 ksu
  域有 CAP_MAC_ADMIN，并在同一次调用里接着执行 `ksud install`。
- fallback permissive 窗口里先重试 KSU su：
  `su -c '<engine> relabel /data/adb/ksud; /data/adb/ksud install'`。
  su 子进程在 ksu 域有 CAP_MAC_ADMIN，能补上 root 子进程做不到的
  relabel，并用管理器自己的 ksud 完成安装；之后再执行 `su -c id`。
  只有得到 `uid=0` 才记 `EK56661_SU=ok`，最终探测失败记
  `EK56661_SU=fail`。App 的成功条件要求 `su=ok`（`allow_shell=0` 时
  才接受 skipped），不再把“模块 Live 但管理器拿不到 root”报成成功。
- 如果 KSU su 的 `ksud install` 失败，post 用 56661 原生 safegate 再开
  permissive，直接执行 `/data/adb/ksud install`，然后恢复 enforcing；
  这是同一条 56661 链，不调用其它 CVE。实测 Fina 管理器下第一条 su
  路径不可用，fallback 一次成功。
- 即使 setup 失败，post 也在退出前输出 `EK56661_ENFORCE`；App 不再把
  “仍为 enforcing 的 setup 失败”误报成“可能仍为 permissive”。
- `write_done` trap 在任何早退路径（ksud 复制失败、loadko 失败）也会先
  直写 `/sys/fs/selinux/enforce`（permissive 窗口内 uid 0 可写）、再用
  现有的 KSU su 尝试 `setenforce 1`，然后写 done；两条路都不通时
  `EK56661_DONE` 里的 enforce 会如实反映实际状态。

## KSU 管理器授权与加冕（2026-11-26 更正）

早期结论（Fina uid 10317）：`ksud dynamic set-uid` 返回 E0005，于是把动态
授权当成无效并删除 3.5 段。2026-11-26 在 g142（Fina uid 10347）定位到真正
的原因：

- FinaSU 1.7 的 `kernelsu.ko` 在 init 里做 `ksu_cred = prepare_creds()`，
  复制的是**加载 LKM 的任务**的 cred。56661 root child 的能力字是 cred
  指针高半 `0xffffffXX`（本 boot 0xffffff88），没有 CAP_DAC_OVERRIDE /
  CAP_DAC_READ_SEARCH。
- `do_track_throne()` 用该 cred 打开 `/data/system/packages.list`
  （0640 system:package_info），返回 -13；late-load 的 LKM 又收不到开机期
  的 packages.list 事件，所以管理器永远不会被加冕，`is_manager()` 为
  false，UI 显示“未安装”——即使 su / ksud 完全可用。
- 证据：dmesg 的 `do_track_throne: open /data/system/packages.list
  failed: -13`；permissive 下把 mode 临时改成 0644 后，同一命令触发
  `Crowning manager: me.yuki.fina(uid=10347)`。

现行修法（post 4.5，仅 `me.yuki.fina*`）：在 permissive 窗口内保存
packages.list 的 mode → `chmod 0644` → 用管理器的 ksud 执行
`dynamic set-uid <uid>`（`SET_DYNAMIC_MANAGERS` ioctl 总会请求 throne
rescan）→ 用 dmesg 新增的 Crowning 行判定 → 恢复 mode（exit trap 再兜
一次）→ force-stop 旧管理器进程。**E0005 在加冕成功后仍会出现**（内置
trusted key 不写入 dynamic manager app 表），所以不能用它的 rc 作为成功
条件；`EK56661_MANAGER` 只看 dmesg。packages.list 的内容从未修改。

若管理器仍显示未安装：先确认 4.5 的 dmesg 判定与
`EK56661_MANAGER=crowned`，再重启管理器进程让它重新查询；不要为了
UI 长时间保持 permissive。

## 管理器注册：late-load --package-name

MagicRoot / 98260 的参考做法不碰 packages.list：LKM 已 live 后，用管理器
自己的 ksud 跑 late-load，只执行 userspace 阶段并注册 `--package-name`
（`magicroot/main/app/assets/98260/run98260.sh` 的
`register_manager_98260`）。

- 56661 post 的 3.6 段在 `ksud install` 成功后执行：
  `LD_LIBRARY_PATH=<manager libs>:/data/adb/ksu/lib64:/data/adb/ksu/lib`
  `/data/adb/ksud late-load --kmi android16-6.12 --package-name <manager> [--allow-shell]`
  KMI 由 `uname -r` 的 androidN + major.minor 计算；输出
  `EK56661_LATELOAD=ok|fail|skipped`，只记录，不作成功门槛（部分管理器的
  late-load rc 可能非 0，但注册仍生效）。
- 99491 引擎的 `ksud_setup` 把同一段 late-load 拼进 setup 字符串；管理器包
  来自 `CVE99491_KSU_MANAGER`，libs 目录来自 `CVE99491_KSUD` 的父目录；
  输出 `HB_KS_LATELOAD`，同样不作成功门槛。
- late-load 只负责 `--package-name` 注册；FinaSU 的实际加冕由 4.5 的
  临时 mode + rescan 完成（见上一节）。packages.list 的内容保持只读，
  mode 在扫描结束后立即恢复，exit trap 再兜一次。
