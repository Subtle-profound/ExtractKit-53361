> **历史记录（保留供追溯）**：本文是早期可达性/KASLR 探测记录，部分
> 结论已被现行链的实测取代。现行规则以 `README.md`、`KSU-CHAIN.md`、
> `CHAIN-PRINCIPLES.md` 为准。

### 74.9 KASLR 泄漏评估（g142，arm64）

- `kptr_restrict=2`：kallsyms 对 root 也返回 0，无法直接读 slide；
  `/proc/kcore` 不存在（CONFIG_PROC_KCORE=n）；/dev/kmsg 仅 root 可读。
- 官方 xdk 的 `leak_kaslr_base` 与仓库内其它 kernelCTF 泄漏实现
  （kaslr_bypass.c / libx/kaslr.c）**均为 x86_64 prefetch+RDTSCP**
  （EntryBleed 系）：
  - g142 上实现 `prfm pldl1keep` + `cntvct_el0`（19.2 MHz）探针：
    单次 prefetch 差值 0–1 tick（分辨率不足）；
    1000 次放大后 user mapped avg=112 vs unmapped avg=136 ticks，
    信号存在但极小且 min 相同；
  - 更关键的是 arm64 KPTI（CONFIG_UNMAP_KERNEL_AT_EL0）：用户页表
    只映射固定的 KPTI trampoline，内核镜像本身不在用户页表里，
    prefetch 侧信道基本无法像 x86 EntryBleed 那样泄露镜像基址。
- 结论：56661 自研链路的最后一步（KASLR）在 g142 上缺少可用的
  非特权泄漏面；要完成需研究新的 arm64 微架构/信息泄漏，
  属研究级投入且结果不确定。

### 74.10 56661 总评估（截至本轮）

已具备：官方竞争复现（~5–6%）、OOB sandwich、inotify 载体
（字段核对完毕）、arch 无关的 dataref 递减原语（源码+配置验证）、
`core_pattern.mode` 链接时地址。
缺：KASLR slide 的非特权泄漏。

建议：把 56661 资产封存（竞争、载体、原语与分析全部保留），
转回 98260/64560/99491 以完成独立 LPE；若坚持 56661，
下一步只能投入 arm64 KASLR 泄漏研究。
