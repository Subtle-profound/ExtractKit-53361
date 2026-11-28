# CHANGELOG

## 9.503

- 内置 profile 表 8 → 6，删掉 `g893e848657cc`、`gf17133276a57`：两者无任何符号表资产，259 个 UND 全缺，`bindko` 进不了场，`loadko` 必然 ENOENT。
- 新增「表外现场生成」：标定过的内核按本机 `kallsyms` 生成 profile（模板 6.6 / 6.1 / 6.12 三份），缺锚点则拒绝并给出两条明确拒跑文案。
- `worker_cfi_link` 从 `符号 + 0x288` 改回函数入口（6.1 `g19a495a97bff`、6.12 `gdf8d34cadbf7`），`alt` 归零。
- `ga812a1946391` 的 `cred_alloc_link` / `skbdata_link` 由 wildcard 收敛为实测锚点。
- 6 张精简符号表按各 KMI `ko` 的 UND 精确重生：6.6×4 = 259、6.1 = 261、6.12 = 259，缺 0。
- 新增两份全量 `kallsyms`：`g0908354dac1b`（987,764 B）、`g082e5a98dac1`（1,008,356 B）。
- 界面：主页与面板的适配文案改三档（已适配 / 已标定可现场生成 / 不在表内）。
- 验收：`chk9503.py` 77 项断言全过；6 条 profile 的五个链接字段与 `kallsyms` 反算值差异为 0。

## 9.501

- 6.12 分支首次给出 `gdf8d34cadbf7` 的 per-build profile（后被 9.503 修正 worker 值）。

## 9.500

- `ek53361_post.sh` 引入 `launch_mgr()`（按包名/用户拉起管理器再判活）与 `EK53361_KSU_RESULT=` 结果行。

## 9.488

- 移除「每 boot 一次 fire 名额」的守卫。该守卫是本地自加的死代码（`fired.$BOOTID` 只读不写），真机同 boot 连跑四轮已证伪其必要性。

## 9.487

- `extractko` 支持三种封装：裸 ELF、ZIP 成员（含 `csize=0` 的 data descriptor）、raw deflate 串；名字判据放宽到 `kernelsu|ksunext|kowsu`。
- `post.sh` 三态注册（`dynamic` / `self`）；`chain.sh` 开跑前 precheck（`modules_disabled=1`、lockdown 直接拒跑，exit 7）。

## 9.486

- 标定结果落盘为 `EkSymsStore`：`bindko` 优先用本机符号表，而不是 APK 内置表。

## 9.485

- 53361 的链路面板独立分支，不再落到 98260 的六支列表。

## 9.484

- 走「动态管理器」注册：`mgrreg` 写 `/data/adb/ksu/.dynamic_managers`，管理器显示「工作中」。
