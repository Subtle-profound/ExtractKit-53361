# EK-56661 g142 移植笔记

> **历史记录（保留供追溯）**：本文是早期移位移植笔记，其中的地址、
> keeper 和 KSU su 结论已被现行 profile/链取代。现行规则以
> `README.md`、`KSU-CHAIN.md`、`CHAIN-PRINCIPLES.md` 为准。

设备：HONOR MLY-AN00 / Android 17 / `6.12.58-android16-6-g142`
目标身份：shell（uid 2000，`u:r:shell:s0`，Seccomp 0）；App 域待测。
参考：Google kernelCTF `EK-56661_lts` 的 `docs/exploit.md` 与
`exploit/lts-6.12.93/exploit.cc`（仅行为/事实参考，未复制代码）。

## 1. 漏洞与版本

- 引入：`8b90a9f819dc`（af_unix: Run GC on only one CPU）。
- 修复：`d82ba05263c6`（6.12.95；6.12.58 不含）。
- 本质：`unix_schedule_gc()` 在 `queue_work()` 前置
  `gc_in_progress=true`；若工作项在运行中再次入队，第二个
  `__unix_gc` 会在 `gc_in_progress==false` 下运行，关闭
  `unix_peek_fpl()` 的 seqcount 乐观锁。于是
  `MSG_PEEK`+`close(receiver)` 与 GC 竞争可让 GC 清空一个仍存活
  socket 的接收队列，产生 skb UAF。

## 2. 拓扑（stage 1 已验证）

```
victim --fd--> chain[0] --fd--> ... --> chain[n-1] --fd--> victim
```

- `victim` 是 STREAM socketpair 的一端；`chain[i]` 是 DGRAM
  socketpair；所有用户态引用关闭，只剩 SCM inflight 引用。
- `chain[n-1][0]` 保留为 receiver（唯一用户态引用）。
- GC 的 Tarjan 从 victim 开始：先检查 victim，再走长链；
  receiver 是最后检查的顶点。
- 接收线程在 victim 被检查后、receiver 被检查前：
  1. `recv_fd(receiver, MSG_PEEK)` 拿到 victim 的新 fd（`get_file`）；
  2. `close(receiver)`；
  3. GC 因 `gc_in_progress==false` 未使 seqcount 失效，
     认为 victim/receiver 都是死 SCC，清空 victim 队列。
- 命中判定：对拿到的 victim fd 做
  `recv(MSG_PEEK|MSG_DONTWAIT)`，返回 `EAGAIN` 即队列已被清空。

## 3. 本机适配事实

| 项 | 值 | 来源 |
|---|---|---|
| KASAN/MTE | 运行时关闭（cmdline `kasan=off`） | `/proc/cmdline` |
| 结构随机化 | `CONFIG_RANDSTRUCT_NONE=y` | `/proc/config.gz` |
| init_on_alloc | 1（默认开，cmdline 未覆盖） | config/cmdline |
| struct page | 64 | BTF |
| struct pipe_buffer | 40；page@0/offset@8/len@12/ops@16/flags@24 | BTF |
| struct scm_fp_list | 2064；count@0、fp@40 | BTF |
| kmalloc-4k freelist | @2048（`ALIGN_DOWN(4096/2,8)`） | `mm/slub.c:5423` |
| kmalloc-cg-* | 不存在（`cgroup.memory=nokmem`） | `/proc/slabinfo` |
| pipe_inode_info | 184；`nr_accounted`@112 | BTF |
| anon_pipe_buf_ops | `0xffffffc0812fb7c8`（链接期） | g142.elf |
| core_pattern | `0xffffffc082633cf8`；ctl_table `0xffffffc082633dd8` | g142.elf |

关键结论：

- `scm_fp_list.fp[251]` 正好落在 kmalloc-4k freelist 指针位置 2048；
  官方只发送 251 个 fd（而不是 253），使 `scm_fp_dup` 的循环
  `get_file(fpl->fp[i])`（i<251）不会碰被 freelist 指针覆盖的
  `fp[251]`，降低 panic 概率。
- 本机没有 kmalloc-cg 隔离，victim 与 reclaim spray 都落在
  kmalloc-4k，groom 噪声更大，但同缓存可回收。
- `pipe_inode_info.nr_accounted` 在 112，而 kmalloc-192 的 freelist
  指针在 96；官方 Step 9 的 resize 写在本机不会污染 freelist
  （对我们是好事）。

## 4. stage 1 实现与结果

`src/race1.rs`：`prepare_cycle()` + 两个线程。

- GC 线程（CPU0）：`trigger_gc(); sched_yield();`
- 接收线程（CPU1）：
  `busywait(kworker_delay=15µs); trigger_gc();
   sync_unix_gc_lock(); busywait(gc_delay);
   recv_fd(receiver, MSG_PEEK); close(receiver);
   sync_unix_gc_lock();`
- 判定：`recv(victim, MSG_PEEK|MSG_DONTWAIT) == EAGAIN`。

2026-11-24 实测（shell 域）：

```
[race1] attempts=30 dummy=1900 delay=5000..20000 step=5000 kworker_delay=15000
[+] RACE HIT attempt=24 gc_delay=5000
[+] RACE HIT attempt=26 gc_delay=10000
（第 3 轮 30 次未命中）
```

命中率约 1/15–1/30 次尝试；继续用 100–300 次尝试即可稳定命中。
注意：宽松判定（`recv<=0`）曾产生一次假阳性；必须只接受
`EAGAIN`。

## 5. stage 2 官方算法（待移植）

准备（`vuln_prepare`）：

1. victim STREAM pair + `slab_pin` DGRAM pair；
2. 1000–1900 个 DGRAM chain，victim 入环，receiver 留在链尾；
3. 创建 251 个 pipe，把 **write ends** 用一次 `send_fds` 放进
   victim 的接收队列（这是第一个 skb，也是 `scm_fp_dup` 的目标）；
4. 再把 receiver fd 放进 victim 队列，闭合环；
5. 关闭除 receiver 外的所有用户态引用。

竞争（官方定时）：

- 绝对起点 `start = now + 15 ms`；
- GC 线程：在 `start + gc_delay` 布置 200 个 timerfd（步进 4 µs），
  等 `start`，`trigger_gc(); sched_yield();`，随后 spray reclaim
  `scm_fp_list`（50×1 fd + 50×124 fd，eventfd）；
- 接收线程：在 `peek_time = start + gc_delay + 50 µs` 布置 700 个
  timerfd（偏移 `scm_fp_dup_delay`，步进 4 µs），等 `start`，
  busywait 15 µs，`trigger_gc()`（第二个 GC），等
  `start + gc_delay`，`recv_fd(receiver, MSG_PEEK)`，close(receiver)，
  等 `peek_time`，`recv_fds(victim, MSG_PEEK)` 触发 `scm_fp_dup`；
- GC 释放 skb 时 `unix_destruct_scm` 释放 `scm_fp_list`；reclaim
  spray 在 `get_file(fpl->fp[i])` 循环期间把该 slot 换成 eventfd
  指针 → 我们的 pipe 文件少一次 `get_file()`，但 peek 出来的 fd
  已由 `kmemdup` 复制为 pipe 指针 → 欠计数 pipe file。

后续（官方 Step 3–16）：

- 组 20 个 hold pipe 填 kmalloc-192；
- 把最后一个 SCM pipe 的 `pipe->bufs` 扩到 order-2；
- 关闭该 pipe 两端（因为欠计数，file/pipe_inode_info 被释放，
  但 peek fd 仍指向它）；
- 用 5 个 Unix socket 的 16 KB fragment 回收 order-2 页；
- 通过 peek fd 的 `fcntl(F_SETPIPE_SZ)` 释放 fragment；
- 用 KRW pipe 的 order-2 bufs 回收，写入 1 字节制造
  `pipe_buffer`（leak `page`/`anon_pipe_buf_ops`）；
- 伪造 `pipe_buffer` 扫描 RAM 找 `core_pattern` ctl_table，
  改 mode，写 handler，触发 coredump。

## 6. 风险与待解

- **退出即可能 panic**：一旦 stage 2 的欠计数成立，进程正常退出时
  关闭 fd 会对欠计数 file 做多余 `fput`；官方在最终触发前用
  `fork()+unshare(CLONE_FILES)` 的子进程持有所有 file 引用以避免。
  因此 stage 2 不能只做“跑完就退”的探针；必须连同后续链或引用
  持有方案一起跑。
- 官方定时依赖 timerfd 风暴与 15 ms 绝对时间；g142 的调度、
  8 核、`system_unbound_wq` 与其 6.12.93 目标不同，需要重新扫
  `gc_delay`/`scm_fp_dup_delay`/`kworker_delay`。
- 本机无 kmalloc-cg，`scm_fp_list` 与 `pipe_inode_info` 和其它
  内核分配共享 kmalloc-4k/192，回收命中率需实测。
- 最后阶段 SELinux 可能拒绝 shell 写 `/proc/sys/kernel/core_pattern`；
  任意读写就绪后可直接改 `core_pattern` 数组（与 ctl_table 同页，
  偏移 0xcf8），或改 cred/selinux_state。
- 需在每次危险步骤前用 KSU root 观察 `/proc/slabinfo`、dmesg，
  避免无信息 panic。
