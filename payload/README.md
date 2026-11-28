# payload/ —— 设备侧脚本与内置 profile

## 文件

```
ek53361_chain.sh     # 主脚本：precheck → 跑引擎 → slide 回填 → bindko → loadko → post
ek53361_post.sh      # 收尾：装模块后的三态注册（dynamic / self）、结果行
profiles/*.profile   # 6 条内置 per-build profile
```

## 运行时布局（`/data/local/tmp/ek53361/`）

```
EK-53361            # 引擎（659 KB）
ek53361_chain.sh
ek53361_post.sh
profiles/
syms/               # 标定产出的本机符号表 <token>.txt
slide               # 由 chain.sh 从引擎日志里 grep EK53361_SLIDE= 回填
logs/               # extract-<ts>.log
```

## 手工跑

```bash
su -c 'sh /data/local/tmp/ek53361/ek53361_chain.sh'
```

脚本接受的环境变量：

| 变量 | 含义 |
| --- | --- |
| `EK53361_PROFILE` | 指定 profile 路径（默认按 release 串选） |
| `EK53361_SYMS` | 指定符号表（默认用 `syms/<token>.txt`，其次内置） |
| `EK53361_MGR` | 指定管理器包名（默认自动检测） |
| `EK53361_KEEP` | 置 1 保留 `slide` 与中间产物 |

## 退出码

| 码 | 含义 |
| --- | --- |
| 0 | `RESULT=OK` |
| 7 | precheck 拒跑（`modules_disabled` / lockdown / 缺 tracefs / KMI 不匹配） |
| 11 | 引擎阶段失败（`CHAIN_STOP:*`，看日志定位到哪一步） |
| 12 | `bindko` 失败（还缺符号，日志有 `missing=N` 与符号名） |
| 13 | `loadko` 失败（`finit_module` 返回非 0，日志有 `dmesg` 尾部） |
