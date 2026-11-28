# Security Policy

## 报告问题

- 引擎或脚本的行为问题：开 issue，附 `/data/local/tmp/ek53361/logs/` 里对应的 `extract-*.log`（内含 `RESULT=` 行与 bindko/loadko 的 rc）。
- 涉及上游内核漏洞本身（CVE-2026-53361 的成因、可利用性、修补）：走上游仓库 https://github.com/Aoki-Shinshi/CVE-2026-53361 。

## 范围

本仓库只包含用户态引擎源码、设备侧脚本与文档。它不包含内核补丁，也不提供绕过任何厂商安全策略的能力；能跑通的前提是目标内核确实存在该缺陷。
