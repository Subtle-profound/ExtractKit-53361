# Third-party notices

This repository is the author's original Rust research harness. It documents
and interoperates with third-party software, but does not bundle third-party
source or binaries except for the short documentation excerpts described
below. The repository's MPL-2.0 license (`LICENSE`, `NOTICE`) covers the
author's original code only; the material below remains under its own license.

## 1. Linux kernel — documentation excerpts, GPL-2.0-only

`REPORT.md` and `CHAIN-PRINCIPLES.md` quote short excerpts of Linux kernel
6.12.58 source for identification and commentary (for example from
`mm/filemap.c`, `net/unix/af_unix.c`, `fs/notify/inotify/inotify.h`,
`drivers/hid/uhid.c`, and `kernel/workqueue.c`). The Linux kernel is
Copyright (C) Linus Torvalds and contributors and is licensed under
GPL-2.0-only (some individual files are GPL-2.0-or-later).

- Those excerpts remain under GPL-2.0-only and are **not** covered by this
  repository's MPL-2.0 license.
- The full license text is in `LICENSES/GPL-2.0-only.txt`.
- The corresponding source is the upstream Linux 6.12.58 tree
  (<https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v6.12.58>)
  and the GPL source release published by the device vendor for the tested
  kernel (HONOR MLY-AN00, 6.12.58-android16-6-g142ddad31e60).
- No kernel source file is part of this repository's build.

## 2. Google kernelCTF EK-56661_lts submission — Apache-2.0

`src/official.rs` implements the race structure described in Google's
kernelCTF submission for EK-56661
(<https://github.com/google/security-research/tree/main/pocs/linux/kernelctf/EK-56661_lts>),
and `src/faultmap.rs` implements an EFAULT-segmented `recvmsg` mechanism after
studying the submission's `lib_fault` helper. Both files are independent Rust
implementations; no upstream C/C++ code is copied or bundled.

- The upstream repository is licensed under Apache-2.0; the license text is
  in `LICENSES/Apache-2.0.txt`.
- Attribution: Google security-research kernelCTF, EK-56661_lts
  submission, Copyright Google LLC and contributors.
- No upstream source archive (`original.tar.gz`) or exploit binary is
  redistributed here.

## 3. KernelSU, ksud and manager applications — GPL-3.0, external

The full chain loads or patches a KernelSU-compatible manager LKM and uses the
manager's `ksud`/`su` userspace. KernelSU is licensed under GPL-3.0
(<https://github.com/tiann/KernelSU>); manager forks and their components
retain their own upstream licenses.

- This repository does **not** include the KernelSU kernel module,
  `ksud`, a manager APK, symbol tables, or a patched `.ko`.
- `mod/patch_ko.py` and the optional `ko_patch` tool only transform a module
  that the user obtains and runs on their own device; they contain no
  KernelSU source.
- Users are responsible for obtaining these components lawfully and for
  complying with GPL-3.0 (and any other applicable license) if they
  redistribute them. `hb-manager.ko`, `ksud-cleanroom`, `syms_kernel.txt`,
  and `ko_patch` referenced by the harness are external inputs; `ko_patch`'s
  provenance and MIT/GPL-2.0 terms are in §3a.

## 3a. `ko_patch` tool — third-party MIT, GPL-2.0 distribution

The full chain's `ko_patch` step is **not** original code of this repository and
is **not** bundled here. It is a port of `woshigenm/CVE-2026-98260`'s
`app/native/ko_patch.c`:

| Field | Value |
|---|---|
| Component | `ko_patch` C tool (external input, not distributed here) |
| Upstream | `app/native/ko_patch.c` in `woshigenm/CVE-2026-98260` (2026-11-06 version) |
| License | MIT, Copyright (c) 2026 woshigenm |
| Author's adaptation | `main` renamed to `ko_patch_cli`, provenance comments, and the flavor-aware changes (do not rewrite `track_throne`'s `ksu_cred` to `init_cred`; do not NOP the module's `setenforce`; Nova/FinaSU handle these themselves) |
| Distribution | The adapted source is published in `ek/CVE-2026-99491` under `src/ko_patch.c` and distributed there under GPL-2.0; MIT is compatible with that distribution |
| Bundled here? | No. Users who want the exact tool must obtain it from that public repository and comply with the MIT notice and the GPL-2.0 terms there |

The Rust `patchko` mode in `src/` is independent code of this repository
(MPL-2.0); it only flips the late-load `tbnz` after `getenforce()` and is not
the `ko_patch` C tool.

## 4. Rust standard library — MIT OR Apache-2.0

The Rust sources use no external crates: `Cargo.lock` contains only this
package. A compiled `ek56661` binary statically links the Rust standard
library, which is dual-licensed MIT OR Apache-2.0.

## 5. Names and trademarks

HONOR, Magic9, KernelSU, HyperBreak, MagicRoot, Fina, Nova and other product
names are trademarks of their respective owners. They are used only to
describe the tested device and the manager components. This project is not
affiliated with, sponsored by, or endorsed by any of them.
