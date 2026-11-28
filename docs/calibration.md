# 标定：从官方 boot.img 算出这台机器的 profile

## 一、为什么要标定

整条链只有 5 个「每台机器不同」的值（其余都是 KMI 家族固定的结构偏移）。这 5 个值全部来自 `kallsyms`，而 `kptr_restrict=2` 的机器上 `/proc/kallsyms` 读出来是 0。所以只能从官方固件里把 `kallsyms` 抽出来。

## 二、输入

- `boot.img`（Android boot image v0–v4 均可，magic `ANDROID!`）
- 或解压后的 `Image`（裸内核）
- 若拿到的是 sparse 镜像（`0xED26FF3A`），先 unsparse
- 压缩格式：gzip / lz4 / zstd（引擎内置解压；不认识的容器会明确报「不是可识别的 boot.img」）

## 三、算哪五个值

```
worker_cfi_link  = kallsyms[uhid_device_add_worker] + w      # w = 0
selinux_link     = kallsyms[selinux_state]
cred_alloc_link  = kallsyms[prepare_creds]        + 0x20
skbdata_link     = kallsyms[sock_alloc_send_pskb]  + 0x78
target_link      = kallsyms[core_pattern]          + 0xf4
```

加号后面的偏移不是猜的：`prepare_creds+0x20` 是「返回的 cred 指针在函数返回前的存放槽」，`sock_alloc_send_pskb+0x78` 是 `skb_shared_info` 的取址点，`core_pattern+0xf4` 是 `target_link` 期望落的位置。这三个在 6.6.118 与 6.1.157 两颗不同 KMI 上都实测一致。

## 四、结构偏移从哪来

`cred_req`、`cred_uid_off`、`cred_fsuid_off`、`cred_caps_off`、`skb_data_off`、`skb_head_off`、`skb_users_off`、`uhid_*` 这些按 KMI 继承：

| KMI | cred_req | uid | fsuid | caps | skb data/head/users |
| --- | --- | --- | --- | --- | --- |
| 6.6 | 184 | 0x28 | 0x34 | 0x44 | 0xd8 / 0xd0 / 0xe4 |
| 6.1 | 176 | 0x24 | 0x2c | 0x3c | 0xe0 / 0xd8 / 0xec |
| 6.12 | 184 | 0x28 | 0x34 | 0x44 | 0xe0 / 0xd8 / 0xec |

## 五、表外内核怎么跑

1. 标定成功后，App 把符号表存成 `filesDir/ek-syms/k-<sha16>.txt`（格式 `NAME 0xADDR`，带 `#` 头），release 串一并记下。
2. 执行 53361 时，若内置表没命中但 KMI 有模板（6.6 / 6.1 / 6.12），就用本机符号表 + 模板结构偏移**现场生成** profile，并在界面标「已标定 · 本机生成 profile（未实测）」。
3. 生成要求五个锚点都在；缺一个就拒跑并说明缺哪个，不会带病上阵。

## 六、验收口径

对每一颗内核，应满足：

- 五条链接与 `kallsyms` 反算值**逐字段相等**（差异 0）；
- 该 KMI 的 `ko` 的 UND 数量与精简表条目数一致（259 / 261），覆盖率 100%；
- 真机跑一次，日志出现 `RESULT=OK` 且 `BINDKO=ok bound=<n> missing=0`、`LOADKO=rc=0`。
