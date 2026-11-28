# Public release checklist and compliance statement

Status: released. The repository is public since 2026-11-26 with the annotated
tag `v0.1.0`; no GitHub Release or binary attachment was created.

## Compliance inventory

| Material | Where | License | Bundled? |
|---|---|---|---|
| Author's Rust/shell/Python | `src/`, `harness/`, `mod/patch_ko.py`, docs | MPL-2.0 (`LICENSE`, `NOTICE`) | yes |
| Linux kernel source excerpts | `REPORT.md`, `CHAIN-PRINCIPLES.md` | GPL-2.0-only | quoted in docs only; no kernel source in the build; `LICENSES/GPL-2.0-only.txt` |
| Google kernelCTF EK-56661_lts submission | studied for `src/official.rs`, `src/faultmap.rs` | Apache-2.0 | independent Rust implementations, no upstream C/C++ copied; `LICENSES/Apache-2.0.txt` |
| KernelSU / ksud / manager LKM | external inputs (`hb-manager.ko`, `ksud-cleanroom`) | GPL-3.0 (upstream) | **no**; users supply them; `mod/patch_ko.py` only transforms a user-supplied `.ko` |
| `ko_patch` C tool | external input; adapted source in `ek/CVE-2026-99491` `src/ko_patch.c` | MIT (original, Copyright (c) 2026 woshigenm) / GPL-2.0 (distribution) | **no**; not original code of this repository; see `THIRD-PARTY-NOTICES.md` §3a |
| Rust standard library | statically linked in built binary | MIT OR Apache-2.0 | no vendored source; binary notice |
| Cargo dependencies | `Cargo.lock` | — | none (only this package) |
| Kernel profiles | `profiles/` | facts (addresses/offsets) | yes |

Details and attribution: `THIRD-PARTY-NOTICES.md`.

## Checklist

- [x] Add `LICENSE` (MPL-2.0), `NOTICE`, `THIRD-PARTY-NOTICES.md`, `LICENSES/`, `SECURITY.md`, `README.md` legal/scope sections.
- [x] Confirm no external Rust crates (`Cargo.lock` contains only this package).
- [x] Confirm no KernelSU/kernel/manager source or binaries are tracked (`.gitignore` excludes `*.ko`, `*.bin`, `*.c`, `*.h`).
- [x] Full-history secret scan: no keys, tokens, passwords, private keys, device serials, IMEI, or MAC addresses found.
- [x] Current tree has no local workspace paths (privacy commit `4d57341`).
- [x] **Decision: rewrite history.** The pre-scrub local workspace paths in older `REPORT.md` blobs were removed with `git filter-branch` (only those two blobs matched); hashes changed and `main` was force-pushed. The rewritten history no longer contains the local app-private path prefix.
- [x] Harness synced with the current standalone chain: `harness/ksu_chain.sh` uses the paired `0x44,0x34` cred store and the file-capability exec path (the 0x28/F securebits store is gone); `harness/ek56661-post.sh` carries the late-load manager registration, KSU feature delivery and the FinaSU crowning step (temporary `packages.list` 0644 + dynamic-manager rescan + mode restore).
- [x] **Decision: keep `ko_patch` external.** It is third-party MIT code (`woshigenm/CVE-2026-98260`), adapted by the author and published under GPL-2.0 in `ek/CVE-2026-99491`; this repository documents the provenance in `THIRD-PARTY-NOTICES.md` §3a and does not redistribute it.
- [x] Make the GitHub repository public (done 2026-11-26; the author confirmed the visibility switch).
- [x] Push an annotated tag (`v0.1.0`); no GitHub Release or binary attachment was created. If a binary is ever attached, include `LICENSE`, `THIRD-PARTY-NOTICES.md`, and the Rust std notice.
- [x] After the push, GitHub detects the repository license as MPL-2.0 (root `LICENSE`).
- [x] No manager APK, `ksud`, `hb-manager.ko`, `syms_kernel.txt`, or patched `.ko` is tracked or attached.
- [x] App repository: the MPL-2.0 56661 engine, its bundled binary/source pointer and Rust std are recorded in `app/THIRD_PARTY_NOTICES.md` and `app/docs/MPL-2.0-56661.md`; the 56661 route's KernelSU components remain external GPL-3.0. (The app repository's `GPL-ISOLATION.md` covers the 99491 plugin.)
- [ ] Review `REPORT.md` citations: the public PoCs/managers it names are citations, not bundled code; confirm no third-party code was pasted beyond the kernel excerpts covered by `THIRD-PARTY-NOTICES.md`.

## Notes

- The repository name uses EK-56661; the vulnerability and advisory links are in `REPORT.md`. This is the author's independent harness, not Google's kernelCTF submission.
- The chain is device/kernel-specific. `SECURITY.md` states the authorized-use, no-warranty, and reporting terms.
