# EK-56661 全链路分步原理

> 本文引用的 Linux 内核源码片段为 **GPL-2.0-only**，不属于本仓库的 MIT
> 许可；许可文本见 `LICENSES/GPL-2.0-only.txt`，说明见
> `THIRD-PARTY-NOTICES.md`。

本文说明分支 `56661` 的完整链：**原生 SELinux permissive → root cred →
KSU `loadko` → ksud setup**。链内不调用 99491 或任何其它 CVE 引擎；所有
写原语都来自 56661 本身。运行手册见 `KSU-CHAIN.md`。

---

## 0. 总览

```
[enforcing]
   │  ① native safegate: selinux_state.enforcing 1→0
   ▼
[permissive]
   │  ② anchor leak: slide / uhid
   │  ③ cred child leak: prepare_creds 地址
   │  ④ 配对 arbitrary write: cap_bset + cap_permitted（0x44,0x34；
   │     file caps 接管 exec，0x28 securebits 写已移除）
   │  ⑤ root child: setuid(0) + execprobe
   │  ⑥ ko_patch: 当前 boot 的 slide 重写 manager LKM
   │  ⑦ post: cp ksud → patchko → loadko → ksud install → feature
   ▼
[KSU Live, enforcing restored]
```

三个独立的 56661 原语：

| 原语 | 触发 | 效果 |
|---|---|---|
| dataref decrement | `consume_skb(fake)` 且 `users=1` | 目标 32 位值减一（`selinux_state.enforcing`） |
| arbitrary 8-byte write | `__skb_unlink(read_skb)` | `*(T)=F`、`*(F)=T-8`（cred 字段） |
| fake host free/no-free | `users=1/2` | 控制 kmalloc-8k 宿主是否被 `consume_skb` 释放 |

`users=1` 用于递减；`users=2` 用于任意写，避免把仍归 DGRAM socket 所有的
数据缓冲释放掉。

---

## 1. 基础漏洞：AF_UNIX GC 与悬垂 oob_skb

1. `socketpair(AF_UNIX, SOCK_STREAM)` 建 victim/peer；peer 发一个
   `MSG_OOB` 字节，kernel 分配一个 OOB skb 并记在
   `unix_sock->oob_skb`，同时它在 victim 的 `sk_receive_queue` 里。
2. 用 OOB sandwich（前后各若干普通 skb）把 OOB skb 夹在队列中间。
3. 触发 AF_UNIX GC（`__unix_gc`）的 `gc_in_progress` 时序窗口：GC 认为
   该 skb 可回收，把它从 hitlist 释放，但 `oob_skb` 指针没有同步清空。
4. 结果是 `oob_skb` 指向已释放的 kmalloc-8k 槽 S。S 的页若整页空出，
   会回到 buddy；随后用 UHID 的 `kmemdup(rd_data)`（kmalloc-256）或
   DGRAM 数据缓冲（kmalloc-8k）重新占用 S。
5. 对 victim 发 `recv(MSG_OOB)` 进入 `unix_stream_recv_urg()`：

```c
oob_skb = u->oob_skb;                 /* 悬垂，现被我们的对象覆盖 */
if (!(flags & MSG_PEEK)) {
    WRITE_ONCE(u->oob_skb, NULL);
    if (oob_skb->prev != &sk->sk_receive_queue &&
        !unix_skb_len(oob_skb->prev)) {
        read_skb = oob_skb->prev;     /* 第二个 fake */
        __skb_unlink(read_skb, ...);  /* 任意写在这里 */
    }
}
chunk = state->recv_actor(oob_skb, ...);  /* 零长 iov：不读数据 */
consume_skb(read_skb);                    /* 递减/释放 */
```

关键点：

- `oob_skb` 先被置 NULL；victim 关闭时不会再次释放 S。
- `read_skb = oob_skb->prev`；`unix_skb_len(read_skb)` 只要求
  `len == consumed`。
- `__skb_unlink(read_skb)` 用 `read_skb->next/prev` 做两次链表写，
  这一步不依赖 `consume_skb` 是否释放。
- 零长 iov 让 `recv_actor` 在 header 路径 short-copy，不访问
  `skb_shinfo()`；tile 把 `data_len` 设为 `0xffffffff`，保证 `copy>0`。

---

## 2. fake sk_buff 布局（g142 6.12.58 BTF）

`struct sk_buff` 大小 0xf8；本链使用的字段：

| 偏移 | 字段 | 本链取值 |
|---|---|---|
| 0x00 | next | 递减：self；写：`T-8` |
| 0x08 | prev | 递减：self；写：`F`（可写 scratch） |
| 0x44 | UNIXCB(skb).consumed | 1，和 len 相等 |
| 0x58 | _skb_refdst | 1（奇数，`SKB_DST_NOREF`） |
| 0x60 | destructor | 0（不调用） |
| 0x70 | len | 1 |
| 0x74 | data_len | 递减路径 `0xffffffff`；写路径 0 |
| 0x7e | cloned/nohdr/pp_recycle 位 | 0x01（cloned=1） |
| 0xd8 | head | `target-0x20`（shinfo 在 target） |
| 0xec | users | 递减=1；任意写=2 |

`skb_shared_info.dataref` 在 target+0x20；`consume_skb` 在
`cloned=1` 时先对 target 做 `atomic_sub_return(1, target)`：

- 值不为 1：递减成功，32 位 target 减一，不释放 head；
- 值恰为 1：会继续释放 `head`，目标必须是可 kfree 的地址，风险高。

因此 `selinux_state.enforcing` 这类“1→0”的目标适合递减；cred 字段用
`__skb_unlink` 的 8 字节写，不依赖递减。

### 2.1 为什么任意写要 `users=2`

任意写路径的 fake 宿主是 DGRAM 的数据缓冲 A（kmalloc-8k，真实 slab
对象）。`consume_skb(A)` 会调用
`kmem_cache_free(skbuff_head_cache, A)`：

- `users=1`：缓存不匹配先 WARN（`cache_from_obj: Wrong slab cache`），
  对象仍可能被释放；DGRAM socket 关闭时再释放一次，命中
  `BUG_ON(object == fp)`（`mm/slub.c:534`），内核 panic。
- `users=2`：`skb_unref` 只把 2 减到 1，直接返回，不进入
  `skb_release_data`/`kfree_skbmem`。写已在 `__skb_unlink` 完成；
  DGRAM socket 仍是唯一所有者，关闭时正常释放一次。

`users=1` 的递减路径中，SELinux safegate 的 fake 位于非 slab 的
uhid anchor 输入区，`consume_skb` 的错误缓存释放会被拒绝，且 victim 的
`oob_skb` 已置 NULL，因此 safegate 也可以退出；只有页级 `uaf_probe`
仍需要 keeper。任意写使用 `users=2`，同样不需要 keeper。

---

## 3. 地址与 KASLR：anchor leak

`chain2` 先 `pin_cpu(0)`、`preopen_uhid(4096)`，再 `leak_anchor()`：

- 用 UHID 的 worker 分配和 CFI jump table 入口
  `LINKED_WORKER_CFI_JT_G142` 求 text slide；
- 同时取得 `uhid_device` 地址 `u`；
- 校验 slide 2MB 对齐、`u & 0xfff == 0` 等；
- 把 slide 写 `/data/local/tmp/ek56661_slide`，打印
  `EK56661_SLIDE=0x...`。KSU 的 manager LKM 必须用这个 slide 重新
  `ko_patch`。

6.12 其它内核适配的核心，就是为每个 token 提供这个 anchor 所需的
链接地址/CFI 入口和 UHID 偏移。

### 3.1 活 OOB 地址 S

`safe gate` 之前，`prepare()` 在 OOB skb **仍然存活**时调用
`probe_live_oob(victim)`：

- 发一次零长 `MSG_OOB|MSG_PEEK`；
- 从 per-CPU raw trace 的 `skb:skb_copy_datagram_iovec` 记录里取
  `skb` 地址，即 S；
- 只读探针不触碰悬垂槽，字段由内核维护，安全。

S 在 purge 释放该 skb 后不变；随后载体 spray 用与 S 相同地址的对象
覆盖它。

---

## 4. 原生 SELinux permissive（第一步）

目的：把 `selinux_state.enforcing` 从 1 减到 0。56661 自己完成，
不调用 99491。

`safe gate` 的步骤：

1. 打开 kmem 原始 trace，深排空 CPU0 backlog；
2. 在 release 之前预开 uhid 载体 fd（当前是 512 个喷载体，另有一次性的
   2048 焚烧代，见 §4.1），避免 filp/dentry 分配抢走即将释放的页；
3. 释放 groom 的两个 socket、关闭 sandwich，触发目标页回到 CPU0 的
   PCP；
4. 立即用 `UHID_CREATE2` 写 249 字节的 tile 载体（kmalloc-256），
   同时按 pid + `req=249` 收 kmalloc 记录；
5. 确认 S 被我们的某个 249 字节 blob 精确命中（`confirmed=true`）；
6. 发零长 `recv(MSG_OOB)`（非 PEEK），走 dataref decrement：
   `target = LINKED_SELINUX_STATE + slide`，`enforcing 1→0`；
7. `users=1`；递减 fake 位于 uhid anchor 的非 slab 输入区，
   `consume_skb` 的错误缓存释放被拒绝，victim 的 `oob_skb` 已置 NULL，
   载体归 uhid fd，因此不 fork keeper。

实测：enforcing 下 attempt 3 可 `confirmed=true`，enforce 1→0。这个
顺序很重要：56661 的 credleak 需要读 kmem 事件 id，而 enforcing 下
shell 域被 SELinux 拒绝；safegate 先把窗口打开，credleak 才能继续。

失败边界：

- `confirmed=false`：不发破坏性 recv，本次 chain2 返回；wrapper 会重跑。
- S 页未被载体覆盖时强行 fire 可能用外来槽，已由 confirmed 门禁止。
- tile 的 `data_len=0xffffffff` + 零长 iov 保证 actor 不触碰坏
  `skb_shinfo`。

### 4.1 孔池焚烧（2026-11-25）

- kmalloc-256 的系统孔池必须先被填满，safegate 的载体 spray 才会向
  page allocator 要新 slab、接住被释放的目标页。焚烧在进程内只做一次：
  第一次 safegate 前 arm 2048 个 UHID 载体（`UHID_CREATE2` 的 rd_data
  kmemdup），这一代载体保留到进程退出；safegate miss 不再重建/释放。
  旧写法每次 attempt 重建 2048 个载体，既慢、又把刚烧好的孔池重新填回
  空洞。
- key payload 焚烧（`add_key`，datalen 232 → 256 B）只在 permissive 且
  key 配额已提高时可用；tmpfs `user.*` xattr 焚烧在本内核不可用
  （`CONFIG_TMPFS_XATTR` 未开启，恒 EOPNOTSUPP）。
- 效果：冷态 enforcing 开窗从分钟级降到秒级；安静窗口实测 2.5–3 s，
  忙时 gate 概率下降仍可能要上百次 attempt（App 日志约 15 s）。
  实测数据见 `KSU-CHAIN.md`「2026-11-25」一节。

---

## 5. cred 子进程与地址泄漏

`leak_cred_exec()`：

1. 打开 `kmem:kmem_cache_alloc` 原始 trace，读事件 id；
2. fork 子进程，子进程 `execve("/proc/self/exe", ["ek56661",
   "credchild", token], envp=0)`；execve 一定走 `prepare_creds()`；
3. 父进程按子 pid + `req=0xb8` + 调用点
   `prepare_creds+0x2c`（`LINK_ALLOC_CRED+slide`）过滤 kmalloc 记录；
4. 把 `token pid cred_addr faddr` 写入 `/data/local/tmp/credinfo`；
   `faddr` 是由该子进程全部 kmalloc 候选两侧夹住的 4G 边界。

子进程进入 `cred_child()`：

- 立即关闭从 exploit 继承的 4096 个 uhid/socket fd（只留 stdio），
  避免 post shell/ksud 继承整棵 fd 表；
- 轮询 `/data/local/tmp/credchild_go_<token>`，等待放行。

---

## 6. cred 写（现行：0x44,0x34 配对 + file caps）

> **2026-11-26 现行：不再做 0x28/F 写。** `0x44,0x34` 配对命中后，cred
> child 在私有 mount ns 里把 / 设为 private、把 /data remount 去掉
> MS_NOSUID（仅该 ns），再用 CAP_SETFCAP 给 /data 上的引擎二进制和
> `/system/bin/sh` 副本设置 `security.capability`（effective）；exec 时
> file caps 不受 securebits 0x2f 影响，post 的 `loadko` 与 shell 保留
> caps。tmpfs 在本内核不支持 security.capability（EOPNOTSUPP）。下面的 0x28/F 内容是
> 历史方案（该 F 写曾导致 21:04 page_request、22:06 SEA 两次 panic）。

父 chain2 读取 `credinfo`，确定：

- `T = cred + off`，写三个地址：`0x44`（cap_bset）、`0x28`
  （securebits + padding）、`0x34`（cap_permitted）；
- 单字段（`0x28`）的 `F` 必须是低 32 位为 0 的**已映射可写**页。cred
  自身的 4G 窗口 base 不可靠（可能低于 RAM bank，或落在只读的内核镜像
  线性映射别名上，21:03 g142 实跑即因此 panic）。credleak 阶段改为收集
  子进程全部 kmalloc 指针，选两侧都有活动指针夹住、间距最小的 4G 边界
  作为 F；无可用边界时退回 uhid anchor 的 4G 窗口；`--faddr` 仍可覆盖。
  paired 写的 `F = cred + 0x34` 不受影响。

6.12 的 `struct cred` 布局（BTF）：euid 0x18、fsuid 0x20、
securebits 0x28、cap_inheritable 0x30、cap_permitted 0x38、
cap_effective 0x40、cap_bset 0x48。8 字节写 `F` 时：

- `T=0x34`：0x34-0x37 清零（cap_inheritable 高半），
  0x38-0x3b = 0xffffff8b → cap_permitted 低 32 位；
- `T=0x44`：0x44-0x47 清零（cap_effective 高半），
  0x48-0x4b = 0xffffff8b → cap_bset 低 32 位；
- `T=0x28`：0x28-0x2b = 0（securebits 清零），0x2c-0x2f = 0xffffff8b
  （padding，不参与能力）。该进程的 securebits 非 0，execve 会因此
  丢掉 permitted/effective；先清 0，exec 才能保留 caps。

为什么三次都必须写：shell 的 `CapPrm=0`，需要 `0x34` 建立 permitted；
shell 的 `CapBnd=0x8000c0` 不含 CAP_SYS_MODULE，需要 `0x44` 扩大 bset；
securebits 非 0，需要 `0x28` 清零。2026-11-24 20:50 去掉 `0x28` 的
两字段实测：credchild 自身仍为 `CapPrm/Eff=0xffffff89`，但 execprobe
exec 后 CapPrm/Eff 归 0，post 的 `loadko` 得到 EPERM；恢复 `0x28`
后旧日志的 execprobe 保留 `0xffffff89`。cap_effective 由
`capset(effective=permitted)` 提升，euid/fsuid 由 `setuid(0)` 改变，
不需要单独写。

`skbhost` 模式：

1. 建 DGRAM socketpair，发送 0x1C00 字节数据；数据缓冲落在 kmalloc-8k；
2. 数据里构造第二个 fake（即 `read_skb`）：
   `next=T-8`、`prev=F`、consumed=len=1、cloned=1、head=target-0x20、
   `users=2`；
3. 通过 kmalloc trace 的 `sock_alloc_send_pskb+0x6c` 调用点找到该
   8k 缓冲地址 A；
4. `prepare()` 建 victim/OOB sandwich，purge 得到悬垂 S；
5. safegate 用 249 字节 tile 覆盖 S：tile 的 `prev = A`；
6. 破坏性 recv：
   - `oob_skb = S`（tile），`oob_skb->prev = A`；
   - `read_skb = A`，`__skb_unlink(A)`：
     `*(T) = F`，`*(F) = T-8`；
   - `consume_skb(A)`：users=2 → 只 2→1，不释放 A；
7. DGRAM socket 仍拥有 A；进程退出/keeper 被杀时只释放一次，安全。

写入结果是 cap_permitted 与 cap_bset 都为 `0x00000000ffffff8b`
（含 CAP_SYS_MODULE、CAP_DAC_OVERRIDE，不含 CAP_MAC_ADMIN）；这既够
post 加载模块/执行 ksud，也保留了“56661 不能靠 capability 直接改
SELinux 策略”的边界。enforcing 的恢复不依赖 CAP_MAC_ADMIN，而是在
permissive 窗口内由 uid 0 直写 selinuxfs（见 §8）。

`cred_child` 被放行后：

- `raise_effective()` 把 permitted 提升到 effective；
- `setuid(0)`（CAP_SETUID 在 0xffffff89 内）；
- 挂 tmpfs 写 proof，读 `/proc/self/status` 写入
  `credchild_<token>.txt`；
- 用 `/proc/self/exe execprobe <token> <post>` 替换自身。

### 6.1 为什么 post 路径走 argv

`cred_child` 和 `exec_probe` 的两次 exec 都使用 `envp=0`（干净环境、
确保 exec 走 `prepare_creds`）。环境变量 `EK56661_POST` 会被清掉，
所以 post 路径由 `leak_cred_exec` 读入后放进 argv，沿
`credchild → execprobe → sh` 传递。

---

## 7. root 子进程与 post

`exec_probe()`：

- 打印/记录 Uid、CapPrm/CapEff/CapBnd；
- `raise_effective()`；
- unshare mount namespace + tmpfs proof；
- 若无模块文件，用 `finit_cap_probe` 证明 CAP_SYS_MODULE；
- 把结果写 `/data/local/tmp/execprobe_<token>.txt`；
- 取 `args[3]`（或 `EK56661_POST`）作为 post 路径；优先 exec
  `security.capability` 标记过的 `/data/local/tmp/hb-sh-cap` 副本
  （不存在时才退回 `/system/bin/sh`），envp=0。

post shell 以 uid 0 + file caps 启动（值来自 cred 地址高半 `0xffffffXX`；
本 boot `0xffffff88`），且除 stdio 外没有继承 exploit 的 fd。mksh 启动后会
丢弃自己的 caps（日志里的 `[post56661] CapEff: 0`），但 post 直接 exec
`$ENGINE` 的 `loadko`/`patchko` 仍会重新应用文件能力。

---

## 8. KSU 装载（全 56661 原生）

`ksu_chain.sh` 在字段写完后：

1. 读 `ek56661_slide`；
2. `ko_patch hb-manager.ko hb-manager-patched.ko syms_kernel.txt
   <slide> "$(uname -r)"`；
3. 写 go marker，放行 root 子进程。

`ek56661-post.sh`：

1. 检查 `enforce=0`（窗口由 wrapper 的 safegate 打开，不由 post 拼接
   其它 CVE）；
2. `mkdir -p /data/adb`；
3. `cp ksud-cleanroom /data/adb/ksud`，创建
   `/data/adb/ksu/bin/{su,ksud}` 链接并打印 `EK56661_SU_READY`。不再
   直接 relabel：root 子进程没有 CAP_MAC_ADMIN，直写
   `security.selinux` 只会 EINVAL；relabel 放到第 6 步的 su 子进程里。
   post 启动时 source `/data/local/tmp/ek56661_options`，取得
   `selinux_hide` / `allow_shell` / `su_compat` / `kernel_umount` /
   `adb_root`；
4. `ek56661 patchko hb-manager-patched.ko`：用 ELF 符号表与
   `CALL26` 重定位找到 LKM late-load 分支里 `getenforce()` 之后的
   `tbnz`，校验 `mov w0,#1; bl setenforce` 形状后改成 `tbz`。加载模块
   因此不会在 permissive 窗口里触发 `setenforce(1)`；形状不符时不写
   文件，链走旧兜底；
5. `ek56661 loadko hb-manager-patched.ko allow_shell=<0|1>
   [force_feature=su_compat:0]`：
   - `openat` + `finit_module(fd, params, 0)`；
   - 引擎打印 `EK56661_LOADKO=rc=...`；rc=0 时立刻执行 KSU
     GRANT_ROOT（`reboot(0xdeadbeef,0xcafebabe)` 取 fd + ioctl 0x4b01），
     打印 `EK56661_GRANT_ROOT=ok|fail`，让管理器/shell 拿到 uid-0 su；
   - 随后打印 `EK56661_ENF_AFTER_LOADKO`；
6. `EK56661_ENF_AFTER_LOADKO=0` 时按 `/data/adb/ksu/bin/su` →
   `/system/bin/su` **一次遍历**执行
   `su -c '<engine> relabel /data/adb/ksud; /data/adb/ksud install'`，
   再 `su -c id`，uid=0 才记 `EK56661_SU=ok`；若模块恢复了 enforcing
   （该 LKM 没有可补丁形状），跳过注定失败的 su，用 56661 原生
   safegate 重开 permissive 后重试（同一条链，不借其它 CVE）；
7. 恢复 enforcing **之前**，在窗口内通过 su 下发 KSU feature
   `su_compat` / `kernel_umount` / `selinux_hide` / `adb_root`
   （`ksud feature set`），打印 `EK56661_FEATURE_*` 与
   `EK56661_FEATURES`；
8. 先用 root 子进程直写 `/sys/fs/selinux/enforce`（permissive 窗口内
   uid 0 可写），KSU su `setenforce 1` 兜底，退出前打印实际
   `EK56661_ENFORCE`；`allow_shell=1` 而 su 未验证时记
   `EK56661_SU=fail`，App 判失败；
9. 写 `ek56661.done`（`EK56661_DONE=0/1`、`enforce`）。

`ko_patch` 的环境里要带管理器 flavor（`CVE99491_FLAVOR`）：Nova/Fina
跳过 `track_throne`，legacy 管理器才打它。App 由当前管理器包名推导并
export；手工 harness 缺变量时按 legacy=0 安全跳过。详见 `KSU-CHAIN.md`
「管理器 flavor 与 track_throne」。

`EK56661_KSUD_RC`、`EK56661_LOADKO_RC`、`EK56661_SETUP_OK`、
`EK56661_ENFORCE` 是 App/日志的判定字段。

---

## 9. App/日志同步

- wrapper 只在 `ek56661.done` 出现后打印
  `HB_CHAIN_DONE=1 HB_RC=...`；runner 以该行作为完成信号。
- post 子进程的 stdout 是链的 stdout，会实时流到 App。
- 主链不 fork keeper；页级 `uaf_probe` 的 keeper 会 `setsid`、
  忽略 HUP/INT/PIPE/TERM、stdio 重定向 `/dev/null`：App 管道的 EOF
  只由真正的链进程决定。
- 任意写模式 `users=2` 时 `core_pattern_mode` 保持 644；
  不要再用“644→643”判断成功，改看 `safe_fired`/`EK56661_*`/done。
- 测试/runner 超时必须大于整条链（safegate 重试 + 配对写 + post）；
  任意写 `users=2` 和 safegate 递减路径都可随进程退出安全释放，
  只有页级 `uaf_probe` 的 keeper 例外。

---

## 10. 失败模式与恢复

| 现象 | 原因 | 处理 |
|---|---|---|
| `cache_from_obj ... kmalloc-8k` WARN | `users=1` 的 fake 宿主被错误释放 | 任意写必须 `users=2`；safegate 递减 fake 走非 slab 输入区 |
| `BUG at mm/slub.c:534` + panic | 同一宿主二次释放 | 任意写 users=2；只有 `uaf_probe` 需要 keeper |
| `confirmed=false` | 载体没有精确落在 S | wrapper 重跑 safegate；不要绕过门 |
| cred 子进程没有 root | 字段未命中/错 cred | 检查 `safe_fired` 与 credinfo；重跑字段 |
| post 未启动 | `EK56661_POST` 丢失 | 现在走 argv；检查 execprobe 输出 |
| `finit_module` 失败 | KO 不是当前 slide/vermagic | 重跑 ko_patch；检查 `uname -r` |
| enforce 仍为 0 | 模块加载失败且未到恢复步骤 | 窗口内由 root 子进程直写 selinuxfs；模块没加载成功则按原状重启 |

56661 原生 safegate 只负责 1→0；把 enforcing 写回 1 由 post 的 root
子进程在 permissive 窗口内直接写 selinuxfs（uid 0、avc 放行），KSU su
只作后备。设计上不要在 post 里借其它 CVE 链的 CAP_MAC_ADMIN 来收尾。

---

## 11. 6.x 适配清单（每个内核 token）

本分支的 g142 地址是链接期常量；换内核时至少需要：

1. **KASLR/anchor**：UHID worker 分配点（6.12 的 worker 链接是函数
   入口，不是独立 CFI jump table）；校验 2MB slide。
2. **UHID 偏移**：`uhid_device` 的 `input_buf`、`waitq`、
   `rd_data`、worker 函数偏移；`kmalloc-256/8k` 几何。
3. **trace 调用点**：`sock_alloc_send_pskb` 内 `bl alloc_skb_with_frags`
   的返回地址（g142 `+0x6c`、6.6 g554/f171 `+0x78`、6.6 g893 `+0x224`、
   6.18 `+0x80`）；`prepare_creds` 内 `bl kmem_cache_alloc*` 的返回地址
   （g142/6.18 `+0x2c`、6.6 g554/f171 `+0x20`、6.6 g893 `+0x24`）；
   另需 `kmem_cache_alloc` 事件 id、`skb_copy_datagram_iovec` 事件。
   这些偏移按每个 build 反汇编确认，不能照抄 g142。
4. **目标符号**：`selinux_state`、`core_pattern`（用 `core_pattern+0xf4`，
   让伪造 shinfo 落在零填充区）、`core_pattern.mode` 等（native safegate
   只需要 `selinux_state`）。
5. **写地址**：只需 `0x44`（cap_bset 低半）与 `0x34`（cap_permitted
   低半）组成一次配对写；`F=cred+0x34` 由引擎从泄露的 cred 地址派生，
   不再做 4G 对齐 scratch 写。0x28 securebits 写已移除（两次 panic，
   且 shell securebits 0x2f 锁定）；exec 后的能力由 file caps 保持：
   cred child 在 private mount ns 内把 `/data` remount 去掉 MS_NOSUID，
   再给引擎与 `/system/bin/sh` 副本打 `security.capability`。
   不要与 99491 的 write-off 混用。
6. **6.1 额外**：`sig_enforce`/`module_blacklist` 的 56661 原生清零；
   6.12 一般不需要，但仍要按内核确认。

适配时应把上述值放进独立的 `56661-profiles/<token>.profile`，引擎按
`uname -r` 的 token 读取；不要在代码里硬编码多个内核的分支。profile
只提供数据，不调用其它 CVE 链。
