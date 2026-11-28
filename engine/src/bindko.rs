//! Bind the undefined symbols of an extracted manager LKM to absolute kernel
//! addresses read from a kallsyms dump, so that the kernel's symbol resolver
//! never consults the export table.
//!
//! Rationale: finit_module() runs simplify_symbols(); any undefined symbol the
//! running kernel does not export fails with "Unknown symbol X (err -2)" and
//! the syscall returns ENOENT. Converting every undefined symbol to an
//! absolute (SHN_ABS) symbol with its runtime address (link-time kallsyms
//! value + this boot's KASLR slide) makes the loader apply the relocations
//! directly. This mirrors the upstream "ko_patch" step.
//!
//! Usage: bindko <in.ko> <out.ko> <syms-file> [slide]
//!   syms-file accepts either kallsyms lines ("ADDR TYPE NAME") or compact
//!   lines ("NAME 0xADDR").

use std::collections::HashMap;
use std::fs;

const SHN_ABS: u16 = 0xfff1;

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64le(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
fn put_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

struct Shdr {
    name: u32,
    offset: usize,
    size: usize,
    entsize: usize,
}

fn sections(b: &[u8]) -> Vec<Shdr> {
    let shoff = u64le(b, 0x28) as usize;
    let shentsize = u16le(b, 0x3A) as usize;
    let shnum = u16le(b, 0x3C) as usize;
    let mut out = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let o = shoff + i * shentsize;
        out.push(Shdr {
            name: u32le(b, o),
            offset: u64le(b, o + 0x18) as usize,
            size: u64le(b, o + 0x20) as usize,
            entsize: u64le(b, o + 0x38) as usize,
        });
    }
    out
}

fn cstr(b: &[u8], off: usize) -> Option<String> {
    if off >= b.len() {
        return None;
    }
    let end = b[off..].iter().position(|&c| c == 0)? + off;
    std::str::from_utf8(&b[off..end]).ok().map(|s| s.to_string())
}

fn read_syms(path: &str) -> Result<HashMap<String, u64>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read:{}", e))?;
    let mut map = HashMap::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.is_empty() {
            continue;
        }
        if t.len() >= 3 {
            // kallsyms: ADDR TYPE NAME
            if let Ok(addr) = u64::from_str_radix(t[0].trim_start_matches("0x"), 16) {
                map.entry(t[2].to_string()).or_insert(addr);
                continue;
            }
        }
        if t.len() >= 2 {
            // compact: NAME 0xADDR
            if let Some(h) = t[1].strip_prefix("0x").or_else(|| t[1].strip_prefix("0X")) {
                if let Ok(addr) = u64::from_str_radix(h, 16) {
                    map.entry(t[0].to_string()).or_insert(addr);
                }
            } else if let Ok(addr) = t[1].parse::<u64>() {
                map.entry(t[0].to_string()).or_insert(addr);
            }
        }
    }
    Ok(map)
}

fn parse_slide(s: Option<&String>) -> u64 {
    match s {
        None => 0,
        Some(v) => {
            let v = v.trim();
            if let Some(h) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).unwrap_or(0)
            } else {
                v.parse::<u64>().unwrap_or(0)
            }
        }
    }
}

pub fn run(args: &[String]) {
    if args.len() < 3 {
        println!("EK53361_BINDKO=fail reason=usage bindko <in.ko> <out.ko> <syms> [slide]");
        return;
    }
    let (src, dst, syms_path) = (&args[0], &args[1], &args[2]);
    let slide = parse_slide(args.get(3));
    let mut b = match fs::read(src) {
        Ok(v) => v,
        Err(e) => {
            println!("EK53361_BINDKO=fail reason=read:{}", e);
            return;
        }
    };
    if b.len() < 64 || &b[0..5] != b"\x7fELF\x02" || b[5] != 1 {
        println!("EK53361_BINDKO=fail reason=not_elf64_le");
        return;
    }
    if u16le(&b, 0x10) != 1 {
        println!("EK53361_BINDKO=fail reason=not_et_rel");
        return;
    }
    let shstrndx = u16le(&b, 0x3E) as usize;
    let secs = sections(&b);
    if secs.len() <= shstrndx {
        println!("EK53361_BINDKO=fail reason=no_shstrtab");
        return;
    }
    let shstr_base = secs[shstrndx].offset;
    let name_of = |s: &Shdr| cstr(&b, shstr_base + s.name as usize).unwrap_or_default();

    let mut symtab: Option<(usize, usize, usize)> = None; // offset, size, entsize
    let mut strtab_base = 0usize;
    let mut ksymtab_name_at: Option<(usize, usize)> = None; // (abs offset in file, len)
    for s in &secs {
        let n = name_of(s);
        match n.as_str() {
            ".symtab" => symtab = Some((s.offset, s.size, if s.entsize == 0 { 24 } else { s.entsize })),
            ".strtab" => strtab_base = s.offset,
            "__ksymtab" => {
                let at = shstr_base + s.name as usize;
                let len = cstr(&b, at).map(|x| x.len()).unwrap_or(0);
                ksymtab_name_at = Some((at, len));
            }
            _ => {}
        }
    }
    let (st_off, st_size, st_ent) = match symtab {
        Some(v) => v,
        None => {
            println!("EK53361_BINDKO=fail reason=no_symtab");
            return;
        }
    };
    let map = match read_syms(syms_path) {
        Ok(m) => m,
        Err(e) => {
            println!("EK53361_BINDKO=fail reason=syms:{}", e);
            return;
        }
    };

    let count = st_size / st_ent;
    let mut bound = 0usize;
    let mut missing: Vec<String> = Vec::new();
    for i in 0..count {
        let o = st_off + i * st_ent;
        if o + 24 > b.len() {
            break;
        }
        let st_name = u32le(&b, o);
        let st_shndx = u16le(&b, o + 6);
        if st_shndx != 0 || st_name == 0 {
            continue;
        }
        let name = match cstr(&b, strtab_base + st_name as usize) {
            Some(n) => n,
            None => continue,
        };
        // The kernel resolves this pseudo symbol itself.
        if name == "_GLOBAL_OFFSET_TABLE_" {
            continue;
        }
        match map.get(&name) {
            Some(&link) => {
                let addr = link.wrapping_add(slide);
                put_u16(&mut b, o + 6, SHN_ABS);
                put_u64(&mut b, o + 8, addr);
                bound += 1;
            }
            None => missing.push(name),
        }
    }

    if let Some((at, len)) = ksymtab_name_at {
        if len > 1 {
            // Rename the export section so find_module_sections() skips it and
            // verify_exported_symbols() cannot collide with a live module.
            let last = at + len - 1;
            b[last] = if b[last] == b'X' { b'Y' } else { b'X' };
        }
    }

    if let Err(e) = fs::write(dst, &b) {
        println!("EK53361_BINDKO=fail reason=write:{}", e);
        return;
    }
    println!(
        "EK53361_BINDKO_IO src={} dst={} size={} slide=0x{:x} syms={}",
        src,
        dst,
        b.len(),
        slide,
        map.len()
    );
    if missing.is_empty() {
        println!("EK53361_BINDKO=ok bound={} missing=0", bound);
    } else {
        let head: Vec<String> = missing.iter().take(12).cloned().collect();
        println!(
            "EK53361_BINDKO=partial bound={} missing={} names={}",
            bound,
            missing.len(),
            head.join(",")
        );
    }
}
