# ExtractKit · CVE-2026-53361 内核提权链

> 把 CVE-2026-53361（uhid / evdev 侧的内核内存破坏）做成**可分发的 Android 提权链路**：环境闸门 → 泄 `cred` → 写原语 → `uid0` → 取管理器自带的 `kernelsu.ko` 装进内核 → 注册动态管理器。

当前版本 **9.503**（APK 在 [Releases](../../releases)）。

---

## 一、这条链在做什么

| 阶段 | 做什么 | 关键实现 |
| --- | --- | --- |
| 1. 环境闸门 | 探页大小、KMI、SELinux、`modules_disabled`、lockdown、tracefs 可用性 | `engine/src/official.rs`、`payload/ek53361_chain.sh` |
| 2. 泄 `cred` | 用 uhid 字符设备的输入环 + evdev 竞态，把目标进程 `struct cred` 的地址泄出来 | `engine/src/leak.rs`、`engine/src/traceleak.rs`、`engine/src/race1.rs` |
| 3. 写原语 | 一次 `__skb_unlink` 双向链表摘除 = 两个受控写（`*(T)=F`、`*(F)=T-8`） | `engine/src/stage2.rs`、`engine/src/ring.rs` |
| 4. `uid0` | 用写原语把 `cred->uid/fsuid` 清零并抬 `cap_effective` | `engine/src/chain.rs` |
| 5. 装模块 | 从用户自己装的管理器 APK 的 `lib*.so` 里抽 `kernelsu.ko`，把它的未定义符号绑到本机 `kallsyms` 绝对地址，patch 掉 `getenforce` 判定后 `finit_module` | `engine/src/extractko.rs`、`engine/src/bindko.rs`、`engine/src/kopatch.rs` |
| 6. 注册管理器 | 按 APK 的 v2 签名算 `cert_size + sha256(cert)`，写 `/data/adb/ksu/.dynamic_managers` | `engine/src/mgrreg.rs` |

链路结构上是**只覆盖 `cred->cap_permitted[0]`**（`T = cred+0x44`、`F = cred+0x34`），所以拿不到 `CAP_MAC_ADMIN`（bit 33）。这是设计边界，不是 bug：本链目标是把 `uid` 打到 0 并把管理器装活，不靠改 SELinux 状态。

---

## 二、支持矩阵（9.503 内置 6 条 per-build profile）

| KMI | 内核 | token | 校验 | 真机 |
| --- | --- | --- | --- | --- |
| 6.6 | 6.6.118-android15-8-g554929766a0d-abogki544555896-4k | `g554929766a0d` | 公式全等 · 259/259 UND 可绑 | ✅ 实测全链 |
| 6.6 | 6.6.118-android15-8-ga812a1946391-abogki576098434-4k | `ga812a1946391` | 公式全等 · wildcard 收敛为实测锚点 | 未实测 |
| 6.6 | 6.6.118-android15-8-g0908354dac1b | `g0908354dac1b` | 公式全等 · 有全量 kallsyms | 未实测 |
| 6.6 | 6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k | `g082e5a98dac1` | 公式全等 · 有全量 kallsyms | 未实测 |
| 6.1 | 6.1.157-android14-11-g19a495a97bff | `g19a495a97bff` | 公式全等 · 261/261 UND 可绑 | 未实测 |
| 6.12 | 6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k | `gdf8d34cadbf7` | 公式全等 · 259/259 UND 可绑 | 未实测 |

「公式全等」= `worker_cfi_link` / `selinux_link` / `cred_alloc_link` / `skbdata_link` / `target_link` 五条，逐条与对应内核 `kallsyms` 反算值相等（differences = 0）。

**不在表内的内核也能跑**：只要在内置「标定」里导入过本机 `boot.img`，App 会按本机符号表现场生成 profile（支持 6.6 / 6.1 / 6.12 三个模板），见 [docs/calibration.md](docs/calibration.md)。

---

## 三、profile 的五条链接（这是整条链唯一的「每机器」参数）

```
worker_cfi_link  = kallsyms[uhid_device_add_worker] + w      # w = 0（6.6 / 6.1 / 6.12 实测都是 0）
selinux_link     = kallsyms[selinux_state]
cred_alloc_link  = kallsyms[prepare_creds]        + 0x20
skbdata_link     = kallsyms[sock_alloc_send_pskb]  + 0x78
target_link      = kallsyms[core_pattern]          + 0xf4
```

> 注：上游 profile 里 `worker_cfi_link` 曾写成 `符号 + 0x288`。用 boot 内核实测：入口处是 `paciasp; stp x29, x30, [sp, #-0x20]!`（`3f2303d5 fd7bbea9`），`+0x288` 落在函数体中间的 `b #0x10`。9.503 已全部改回函数入口、`alt = 0`。

结构偏移（`cred_req`、`cred_uid_off`、`skb_data_off` …）按 KMI 继承：6.6 → `0xb8/0x28/0x34/0x44`、`0xd8/0xd0/0xe4`；6.1 → `0xb0/0x24/0x2c/0x3c`、`0xe0/0xd8/0xec`；6.12 同 6.6 的 cred、`0xe0/0xd8/0xec` 的 skb。

---

## 四、怎么用

1. 装 App，准备运行环境：`Shizuku`（推荐）或任意可用的 `adb shell` / root shell。
2. 主页「标定 → 导入本机固件包」选官方 `boot.img` / `Image`，解析出 `kallsyms` 与结构偏移。
3. 选「执行链路 → CVE-2026-53361 · 内核提权链」，点「开始提权」。
4. 打开右下角圆钮看运行日志；日志落 `/data/local/tmp/ek53361/logs/`。
5. 成功判据：日志出现 `RESULT=OK`，且管理器界面进入「工作中」（模块 live）。

设备侧落地物（去特征命名）：
```
/data/local/tmp/ek53361/EK-53361        # 引擎
/data/local/tmp/ek53361/ek53361_chain.sh
/data/local/tmp/ek53361/ek53361_post.sh
/data/local/tmp/ek53361/profiles/ek53361-g*.profile
/data/local/tmp/ek53361/syms/<token>.txt   # 标定产出的本机符号表
```

---

## 五、仓库结构

```
engine/                     # 链路引擎（Rust，MPL-2.0，源自上游 CVE-2026-53361 并修改）
  src/chain.rs             # 提权三步：capset / set_file_caps / KSU 握手（ioctl 0x4b01）
  src/leak.rs traceleak.rs # cred 泄漏
  src/stage2.rs ring.rs    # 写原语
  src/extractko.rs         # 从管理器 .so 抽 kernelsu.ko（raw deflate / zip / plain）
  src/bindko.rs            # 把 ko 的 SHN_UNDEF 绑到本机 kallsyms 绝对地址
  src/mgrreg.rs            # 写 /data/adb/ksu/.dynamic_managers
  mod/                     # 上游的模块 patch 工具（含 patch_ko.py）
  profiles/                # 上游 profile 与说明
payload/                    # 设备侧脚本 + 6 条内置 profile
docs/                       # 原理 / 支持矩阵 / 标定 / 9.503 记要
```

## 六、自己构建引擎

```bash
cd engine
cargo build --release            # 产物 target/release/ek53361
# 单独编 ko_patch 时要改名入口，否则会和引擎的 main 撞：
cc -Dmain=ko_patch_cli ko_patch.c -o ko_patch
```

---

## 七、9.503 变更摘要

- 内置表 8 → 6：删掉 `g893e848657cc`、`gf17133276a57` 两条纯占位（无任何符号表资产，259 个 UND 全缺，bindko 进不了场）。
- 新增表外现场生成：标定过的内核按本机 `kallsyms` 生成 profile（模板 6.6 / 6.1 / 6.12 三份）。
- `worker_cfi_link` 由 `+0x288` 改回函数入口（6.1 / 6.12 两条都改）。
- `ga812a1946391` 两处 wildcard 收敛为实测锚点；6 张精简符号表按各 KMI `ko` 的 UND 精确重生（259 / 261 / 259，缺 0）。
- 新增两份全量 `kallsyms`（`g0908354dac1b`、`g082e5a98dac1`）。
- 完整历史见 [CHANGELOG.md](CHANGELOG.md)。

---

## 八、许可与致谢

- 本仓库以 **Mozilla Public License 2.0** 分发（见 [LICENSE](LICENSE)）。链路引擎派生自 [Aoki-Shinshi/CVE-2026-53361](https://github.com/Aoki-Shinshi/CVE-2026-53361)（MPL-2.0，Copyright (c) 2026 Aoki-Shinshi），修改范围、Apache-2.0 部分与第三方清单见 [NOTICE](NOTICE) 与 [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md)。
- 本仓库分发的是**引擎源码**（MPL-2.0 §3.2 要求的对应源码即 `engine/`）与**设备侧脚本**；APK 作为 Release 资产单独提供。
- 不捆绑 KernelSU / SukiSU / Shizuku 的任何代码或二进制：运行时由用户自己安装的管理器提供 `ksud` 与 `kernelsu.ko`。

## 九、适用范围

仅用于**自有设备**的内核健壮性验证，或在明确授权的测试环境里复现与验证 CVE-2026-53361。