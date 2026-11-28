# Security policy and authorized use

This repository is a security-research harness for EK-56661. It is a
working local-privilege-escalation chain for the author's own HONOR MLY-AN00
(6.12.58-android16-6-g142). `profiles/` also carries address/offset data for
other 6.12/6.6/6.1 builds, but only g142 has been verified end to end. It is
not a supported product.

## Authorized use

Use this code only on devices you own or for which you have explicit written
authorization. Running the chain:

- rewrites kernel credential fields;
- opens a permissive SELinux window using the same vulnerability;
- can load a KernelSU-compatible kernel module and install userspace;
- may panic, reboot, or leave the device in an inconsistent state.

Treat any device that ran the chain as compromised and restore it from a known
image afterwards. You are responsible for complying with the laws and
contracts that apply to you. The maintainer will not assist with unauthorized
use.

## Reporting

For sensitive reports (a new failure mode, a kernel crash, or a vulnerability
in this harness), use GitHub's private vulnerability reporting / Security
Advisories for this repository. For non-sensitive bugs, open an issue and
include the kernel release, device model, and the relevant `REPORT.md` or
`KSU-CHAIN.md` log lines.

## Scope and warranty

The harness is device- and kernel-specific. It is provided "as is", without
warranty of any kind, and may change without notice. It is not affiliated with
Google, HONOR, KernelSU, or any manager application. The CVE identifier refers
to the upstream vulnerability; public advisory links are collected in
`REPORT.md`.
