//! Patch the manager LKM's late-load init so it does not re-enable SELinux
//! enforcing while the 53361 chain still owns the permissive window.
//!
//! `kernelsu_init`'s late-load branch ends with:
//!
//! ```text
//!     bl   getenforce
//!     tbnz w0, #0, skip        ; already enforcing -> skip
//!     adrp/add x0, "Permissive SELinux, enforcing"
//!     bl   _printk
//!     mov  w0, #1
//!     bl   setenforce
//! skip:
//! ```
//!
//! Because the 53361 wrapper opens the window *before* the post stage loads
//! this module, `getenforce()` returns 0 and the module immediately turns
//! enforcing back on.  The post then cannot exec the still-unlabelled
//! `/data/adb/ksud`, its first `su` fails silently, and it has to open a
//! second permissive window with another chain2 run (the ~2.6 s the user
//! wants gone).
//!
//! The patch flips the `tbnz` after `getenforce` into a `tbz` (clear bit 24):
//! when SELinux is permissive the branch is taken and the printk+setenforce
//! are skipped; when it is enforcing the code falls through and calls
//! `setenforce(1)` on a system that is already enforcing.  A normally
//! booting (enforcing) device can therefore never be switched to permissive
//! by this patch.
//!
//! The site is found through the ELF symbol table and the CALL26 relocation
//! to `getenforce` inside `kernelsu_init`, so it does not depend on a fixed
//! file offset or on one particular manager build: if the expected shape is
//! not found the tool refuses and the post falls back to the old behaviour.

use std::fs;

fn u16le(b: &[u8], o: usize, what: &str) -> Result<u16, String> {
    b.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| format!("truncated at {what}"))
}

fn u32le(b: &[u8], o: usize, what: &str) -> Result<u32, String> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| format!("truncated at {what}"))
}

fn u64le(b: &[u8], o: usize, what: &str) -> Result<u64, String> {
    b.get(o..o + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or_else(|| format!("truncated at {what}"))
}

struct Sec {
    name: String,
    sh_type: u32,
    offset: usize,
    size: usize,
    link: u32,
    info: u32,
    entsize: usize,
}

fn sections(data: &[u8]) -> Result<Vec<Sec>, String> {
    if data.len() < 64 || &data[..4] != b"\x7fELF" {
        return Err("not an ELF file".into());
    }
    if data[4] != 2 || data[5] != 1 {
        return Err("not ELF64 little-endian".into());
    }
    let machine = u16le(data, 0x12, "e_machine")?;
    if machine != 0xB7 {
        return Err(format!("machine 0x{machine:x} is not AArch64"));
    }
    let shoff = u64le(data, 0x28, "e_shoff")? as usize;
    let shentsize = u16le(data, 0x3A, "e_shentsize")? as usize;
    let shnum = u16le(data, 0x3C, "e_shnum")? as usize;
    let shstrndx = u16le(data, 0x3E, "e_shstrndx")? as usize;
    if shentsize < 64 || shnum == 0 || shnum > 512 || shoff >= data.len() {
        return Err("bad section header table".into());
    }
    let mut raw = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let o = shoff + i * shentsize;
        let h = data.get(o..o + 64).ok_or("truncated section header")?;
        raw.push((
            u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize,
            u32::from_le_bytes([h[4], h[5], h[6], h[7]]),
            u64::from_le_bytes(h[24..32].try_into().unwrap()) as usize,
            u64::from_le_bytes(h[32..40].try_into().unwrap()) as usize,
            u32::from_le_bytes([h[40], h[41], h[42], h[43]]),
            u32::from_le_bytes([h[44], h[45], h[46], h[47]]),
            u64::from_le_bytes(h[56..64].try_into().unwrap()) as usize,
        ));
    }
    let strtab = raw.get(shstrndx).ok_or("bad e_shstrndx")?;
    let str_off = strtab.2;
    let str_len = strtab.3;
    let strtab = data
        .get(str_off..str_off + str_len)
        .ok_or("bad shstrtab")?;
    let mut out = Vec::with_capacity(shnum);
    for (name_off, sh_type, offset, size, link, info, entsize) in raw {
        let name = if name_off < strtab.len() {
            let end = strtab[name_off..]
                .iter()
                .position(|&c| c == 0)
                .map(|n| name_off + n)
                .unwrap_or(strtab.len());
            String::from_utf8_lossy(&strtab[name_off..end]).into_owned()
        } else {
            String::new()
        };
        out.push(Sec {
            name,
            sh_type,
            offset,
            size,
            link,
            info,
            entsize,
        });
    }
    Ok(out)
}

struct Sym {
    name: String,
    value: u64,
    size: u64,
}

fn symbols(data: &[u8], secs: &[Sec], symtab_idx: usize) -> Result<Vec<Sym>, String> {
    let st = secs.get(symtab_idx).ok_or("bad symtab index")?;
    let strsec = secs
        .get(st.link as usize)
        .ok_or("bad symtab strtab link")?;
    let strtab = data
        .get(strsec.offset..strsec.offset + strsec.size)
        .ok_or("bad symtab strtab")?;
    let entsize = if st.entsize >= 24 { st.entsize } else { 24 };
    let count = st.size / entsize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let o = st.offset + i * entsize;
        let e = data.get(o..o + 24).ok_or("truncated symbol")?;
        let name_off = u32::from_le_bytes([e[0], e[1], e[2], e[3]]) as usize;
        let value = u64::from_le_bytes(e[8..16].try_into().unwrap());
        let size = u64::from_le_bytes(e[16..24].try_into().unwrap());
        let name = if name_off < strtab.len() {
            let end = strtab[name_off..]
                .iter()
                .position(|&c| c == 0)
                .map(|n| name_off + n)
                .unwrap_or(strtab.len());
            String::from_utf8_lossy(&strtab[name_off..end]).into_owned()
        } else {
            String::new()
        };
        out.push(Sym { name, value, size });
    }
    Ok(out)
}

const R_AARCH64_CALL26: u32 = 283;

/// Match `tbnz w0, #0, imm14` (Rt=0, bit number 0).
fn is_tbnz_w0_bit0(w: u32) -> bool {
    (w & 0xFFF8_001F) == 0x3700_0000
}

/// After clearing bit 24 it must be `tbz w0, #0, imm14`.
fn is_tbz_w0_bit0(w: u32) -> bool {
    (w & 0xFFF8_001F) == 0x3600_0000
}

fn patch(data: &mut [u8]) -> Result<(usize, u32, u32), String> {
    let secs = sections(data)?;
    let init_idx = secs
        .iter()
        .position(|s| s.name == ".init.text")
        .ok_or("no .init.text")?;
    let init = &secs[init_idx];
    let symtab_idx = secs
        .iter()
        .position(|s| s.sh_type == 2)
        .ok_or("no symtab")?;
    let syms = symbols(data, &secs, symtab_idx)?;
    let find = |n: &str| syms.iter().position(|s| s.name == n);
    let kinit = find("kernelsu_init").ok_or("no kernelsu_init symbol")?;
    let get_idx = find("getenforce").ok_or("no getenforce symbol")?;
    let set_idx = find("setenforce").ok_or("no setenforce symbol")?;
    let (kv, ks) = (syms[kinit].value, syms[kinit].size);
    if ks == 0 {
        return Err("kernelsu_init has zero size".into());
    }
    // The relocation section whose sh_info targets .init.text.
    let rela = secs
        .iter()
        .find(|s| s.sh_type == 4 && s.info as usize == init_idx)
        .ok_or("no .rela.init.text")?;
    let entsize = if rela.entsize >= 24 { rela.entsize } else { 24 };
    let count = rela.size / entsize;

    let mut get_site = None;
    let mut set_sites: Vec<usize> = Vec::new();
    for i in 0..count {
        let o = rela.offset + i * entsize;
        let e = data.get(o..o + 24).ok_or("truncated reloc")?;
        let r_offset = u64::from_le_bytes(e[0..8].try_into().unwrap()) as usize;
        let r_info = u64::from_le_bytes(e[8..16].try_into().unwrap());
        let r_type = (r_info & 0xFFFF_FFFF) as u32;
        let r_sym = (r_info >> 32) as usize;
        if r_type != R_AARCH64_CALL26 {
            continue;
        }
        if r_sym == get_idx {
            // Only the call inside kernelsu_init and only if the very next
            // instruction is the expected tbnz w0, #0.
            if (r_offset as u64) >= kv && (r_offset as u64) < kv + ks && get_site.is_none() {
                let insn_off = init.offset + r_offset + 4;
                let w = u32le(data, insn_off, "getenforce tbnz")?;
                if is_tbnz_w0_bit0(w) {
                    get_site = Some((r_offset, insn_off, w));
                }
            }
        } else if r_sym == set_idx {
            set_sites.push(r_offset);
        }
    }
    let (site, insn_off, word) = get_site.ok_or("no getenforce->tbnz site in kernelsu_init")?;

    // Verify the shape: the setenforce call must follow this tbnz within a
    // short block, preceded by `mov w0, #1`.
    let set_ok = set_sites.iter().any(|&y| {
        let near = y > site + 4 && y <= site + 0x40;
        if !near {
            return false;
        }
        let prev = init.offset + y - 4;
        u32le(data, prev, "mov before setenforce")
            .map(|w| w == 0x5280_0020)
            .unwrap_or(false)
    });
    if !set_ok {
        return Err("setenforce call shape not found after the tbnz".into());
    }

    let patched = word & !0x0100_0000;
    if !is_tbz_w0_bit0(patched) {
        return Err(format!("cannot derive tbz from 0x{word:08x}"));
    }
    data[insn_off..insn_off + 4].copy_from_slice(&patched.to_le_bytes());
    Ok((insn_off, word, patched))
}

/// `ek53361 patchko <module.ko> [out.ko]` — patch in place by default.
/// `args` is the slice after the subcommand.
pub fn patchko(args: &[String]) -> i32 {
    let path = args.first().cloned().unwrap_or_default();
    if path.is_empty() {
        eprintln!("usage: ek53361 patchko <module.ko> [out.ko]");
        return 2;
    }
    let out = args.get(1).cloned().unwrap_or_else(|| path.clone());
    let mut data = match fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            println!("EK53361_PATCHKO=fail reason=read:{e}");
            return 1;
        }
    };
    match patch(&mut data) {
        Ok((off, before, after)) => {
            if let Err(e) = fs::write(&out, &data) {
                println!("EK53361_PATCHKO=fail reason=write:{e}");
                return 1;
            }
            println!(
                "EK53361_PATCHKO=ok off=0x{off:x} insn=0x{before:08x}->0x{after:08x} file={out}"
            );
            0
        }
        Err(e) => {
            println!("EK53361_PATCHKO=fail reason={e}");
            1
        }
    }
}
