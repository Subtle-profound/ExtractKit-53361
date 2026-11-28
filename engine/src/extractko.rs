//! EK-53361: pick the kernel module that belongs to the running kernel out of a
//! root manager's userspace blob.
//!
//! Managers built with RustEmbed features = ["compression"] store every bundled
//! file as a *headerless raw-deflate* stream (flate2 DeflateEncoder, no gzip or
//! zlib wrapper), packed back to back inside .rodata with no index and no
//! terminator. A plain "find .modinfo" therefore sees nothing.
//!
//! 9.479 speed rework (真机实测 extractko 卡了 3 分钟以上):
//!   pass 1 "fast": 先用 4 KiB 块熵筛出高熵 run，只在每个 run 的头部 4 KiB 里
//!          逐字节试解；一旦解出真流就按 consumed 直接跳到下一段流的起点。
//!          Nova / KernelSU 的首流都在 run 起点 +22 / +582 字节，一次就中。
//!   pass 2 "slow": fast 没找到匹配 KMI 的模块时才退回全区逐字节扫（外部有超时）。
//!
//! usage: EK-53361 extractko <blob> <out_dir> [release]

use std::fs;

// 单支 ko 的输出上限。老值 2 MB 只够 KernelSU（365 KB），MapleSu 这种
// 没 strip 的单支 4~7.7 MB 一律判失败 ⇒ 永远不成候选（9.488 实测）。
const SCAN_CAP: usize = 12 << 20;
// 流起点探测的输出上限：只为分辨"这里是不是 raw deflate 流的开头"，
// 假起点（自同步位置）在很短的输出后就会出错，成本被 8 KB 钉死。
const PROBE: usize = 64;
const MAXSYM: usize = 288;
const BLOCK: usize = 4096;
/// 全局 inflate 尝试预算。一次失败的 inflate 约 10~20 µs，20 MB 的包里
/// 逐字节试等于几分钟；这里把 fast/slow 两遍都钉死上限，超了就报
/// slow_budget_exceeded，让上层知道扫不完，而不是静默卡死。
/// 压缩流首字节一定是 dynamic block（b & 6 == 4），只在这些位置试，
/// 密度 1/4，1.4 M 次约 5.6 MB 原文，正常包首流都在前几百 KB 内。
const TRIES_FAST: usize = 600_000;
const TRIES_TOTAL: usize = 2_000_000;

const LBASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEXT: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DBASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEXT: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];

struct Bits<'a> {
    b: &'a [u8],
    p: usize,
    cur: u32,
    n: u32,
}

impl<'a> Bits<'a> {
    fn new(b: &'a [u8], p: usize) -> Self {
        Bits { b, p, cur: 0, n: 0 }
    }
    fn bit(&mut self) -> Option<u32> {
        if self.n == 0 {
            if self.p >= self.b.len() {
                return None;
            }
            self.cur = self.b[self.p] as u32;
            self.p += 1;
            self.n = 8;
        }
        let v = self.cur & 1;
        self.cur >>= 1;
        self.n -= 1;
        Some(v)
    }
    fn bits(&mut self, k: u32) -> Option<u32> {
        let mut v = 0u32;
        for i in 0..k {
            v |= self.bit()? << i;
        }
        Some(v)
    }
}

#[derive(Clone, Copy)]
struct Huff {
    count: [u16; 16],
    sym: [u16; MAXSYM],
    nsym: usize,
}

impl Huff {
    fn new(lens: &[u8]) -> Option<Huff> {
        let mut count = [0u16; 16];
        for &l in lens {
            let li = l as usize;
            if li < 16 {
                count[li] += 1;
            }
        }
        count[0] = 0;
        let mut offs = [0u16; 16];
        let mut s = 0u16;
        for i in 1..16 {
            offs[i] = s;
            s = s.checked_add(count[i])?;
        }
        if s as usize > MAXSYM {
            return None;
        }
        let mut sym = [0u16; MAXSYM];
        for (i, &l) in lens.iter().enumerate() {
            let li = l as usize;
            if li != 0 && li < 16 && i < MAXSYM {
                let o = offs[li] as usize;
                if o < MAXSYM {
                    sym[o] = i as u16;
                    offs[li] += 1;
                }
            }
        }
        Some(Huff { count, sym, nsym: s as usize })
    }

    fn decode(&self, bs: &mut Bits) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= bs.bit()? as i32;
            let count = self.count[len] as i32;
            if code - first < count {
                let at = index + (code - first);
                if at < 0 || at as usize >= self.nsym {
                    return None;
                }
                return Some(self.sym[at as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

fn fixed_tables() -> &'static (Huff, Huff) {
    static F: std::sync::OnceLock<(Huff, Huff)> = std::sync::OnceLock::new();
    F.get_or_init(|| {
        let mut l = [0u8; 288];
        for i in 0..144 {
            l[i] = 8;
        }
        for i in 144..256 {
            l[i] = 9;
        }
        for i in 256..280 {
            l[i] = 7;
        }
        for i in 280..288 {
            l[i] = 8;
        }
        let d = [5u8; 30];
        (
            Huff::new(&l).unwrap_or(Huff { count: [0; 16], sym: [0; MAXSYM], nsym: 0 }),
            Huff::new(&d).unwrap_or(Huff { count: [0; 16], sym: [0; MAXSYM], nsym: 0 }),
        )
    })
}

fn read_dynamic(bs: &mut Bits) -> Option<(Huff, Huff)> {
    const ORD: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = bs.bits(5)? as usize + 257;
    let hdist = bs.bits(5)? as usize + 1;
    let hclen = bs.bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return None;
    }
    let mut cl = [0u8; 19];
    for i in 0..hclen {
        cl[ORD[i]] = bs.bits(3)? as u8;
    }
    let clh = Huff::new(&cl)?;
    let total = hlit + hdist;
    let mut lens = [0u8; 320];
    let mut i = 0usize;
    while i < total {
        let s = clh.decode(bs)?;
        if s < 16 {
            lens[i] = s as u8;
            i += 1;
        } else {
            let (val, rep) = match s {
                16 => {
                    if i == 0 {
                        return None;
                    }
                    (lens[i - 1], 3 + bs.bits(2)? as usize)
                }
                17 => (0u8, 3 + bs.bits(3)? as usize),
                _ => (0u8, 11 + bs.bits(7)? as usize),
            };
            if i + rep > total {
                return None;
            }
            for _ in 0..rep {
                lens[i] = val;
                i += 1;
            }
        }
    }
    Some((Huff::new(&lens[..hlit])?, Huff::new(&lens[hlit..total])?))
}

/// 解一段 raw deflate；返回 (输出, 消耗的输入字节)。任何非法编码都返回 None。
/// finish=true：输出超过 cap 视为失败（老语义）；
/// finish=false：输出到 cap 就停，第三项为 true 表示"是 cap 截断的"。
fn inflate_c(src: &[u8], start: usize, cap: usize, finish: bool) -> Option<(Vec<u8>, usize, bool)> {
    let mut bs = Bits::new(src, start);
    let mut out: Vec<u8> = Vec::with_capacity(2048);
    loop {
        let last = bs.bit()?;
        let ty = bs.bits(2)?;
        match ty {
            0 => {
                bs.n = 0;
                let p = bs.p;
                if p + 4 > src.len() {
                    return None;
                }
                let len = (src[p] as usize) | ((src[p + 1] as usize) << 8);
                let nlen = (src[p + 2] as usize) | ((src[p + 3] as usize) << 8);
                if len != (!nlen & 0xffff) {
                    return None;
                }
                let s = p + 4;
                if s + len > src.len() {
                    return None;
                }
                if out.len() + len > cap {
                    if finish {
                        return None;
                    }
                    return Some((out, bs.p - start, true));
                }
                out.extend_from_slice(&src[s..s + len]);
                bs.p = s + len;
            }
            1 | 2 => {
                let owned;
                let (lit, dist): (&Huff, &Huff) = if ty == 1 {
                    let f = fixed_tables();
                    (&f.0, &f.1)
                } else {
                    owned = read_dynamic(&mut bs)?;
                    (&owned.0, &owned.1)
                };
                loop {
                    let s = lit.decode(&mut bs)?;
                    if s < 256 {
                        if out.len() >= cap {
                            if finish {
                                return None;
                            }
                            return Some((out, bs.p - start, true));
                        }
                        out.push(s as u8);
                    } else if s == 256 {
                        break;
                    } else {
                        let si = (s - 257) as usize;
                        if si >= 29 {
                            return None;
                        }
                        let len = LBASE[si] as usize + bs.bits(LEXT[si] as u32)? as usize;
                        let ds = dist.decode(&mut bs)? as usize;
                        if ds >= 30 {
                            return None;
                        }
                        let d = DBASE[ds] as usize + bs.bits(DEXT[ds] as u32)? as usize;
                        if d > out.len() {
                            return None;
                        }
                        if out.len() + len > cap {
                            if finish {
                                return None;
                            }
                            return Some((out, bs.p - start, true));
                        }
                        let mut at = out.len() - d;
                        for _ in 0..len {
                            let b = out[at];
                            out.push(b);
                            at += 1;
                        }
                    }
                }
            }
            _ => return None,
        }
        if last == 1 {
            break;
        }
        if out.len() >= cap {
            if finish {
                return None;
            }
            return Some((out, bs.p - start, true));
        }
    }
    Some((out, bs.p - start, false))
}

fn inflate(src: &[u8], start: usize, cap: usize) -> Option<(Vec<u8>, usize)> {
    inflate_c(src, start, cap, true).map(|(o, c, _)| (o, c))
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?]))
}
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(o)?,
        *b.get(o + 1)?,
        *b.get(o + 2)?,
        *b.get(o + 3)?,
    ]))
}
fn rd_u64(b: &[u8], o: usize) -> Option<u64> {
    let mut a = [0u8; 8];
    for i in 0..8 {
        a[i] = *b.get(o + i)?;
    }
    Some(u64::from_le_bytes(a))
}

struct Ko {
    vermagic: String,
    text: u64,
}

fn parse_ko(b: &[u8]) -> Option<Ko> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
        return None;
    }
    if rd_u16(b, 16)? != 1 || rd_u16(b, 18)? != 183 {
        return None;
    }
    let shoff = rd_u64(b, 0x28)? as usize;
    let shent = rd_u16(b, 0x3a)? as usize;
    let shnum = rd_u16(b, 0x3c)? as usize;
    let shstrndx = rd_u16(b, 0x3e)? as usize;
    if shent < 64 || shnum == 0 || shnum > 4096 || shstrndx >= shnum {
        return None;
    }
    let sect = |i: usize| -> Option<(usize, u32, usize, usize)> {
        let base = shoff.checked_add(i.checked_mul(shent)?)?;
        if base.checked_add(64)? > b.len() {
            return None;
        }
        let nm = rd_u32(b, base)? as usize;
        let ty = rd_u32(b, base + 4)?;
        let off = rd_u64(b, base + 0x18)? as usize;
        let sz = rd_u64(b, base + 0x20)? as usize;
        Some((nm, ty, off, sz))
    };
    let (_, _, stroff, strsz) = sect(shstrndx)?;
    if stroff.checked_add(strsz)? > b.len() {
        return None;
    }
    let names = &b[stroff..stroff + strsz];
    let cstr = |off: usize| -> String {
        match names.get(off..) {
            Some(s) => {
                let e = s.iter().position(|&c| c == 0).unwrap_or(s.len());
                String::from_utf8_lossy(&s[..e]).into_owned()
            }
            None => String::new(),
        }
    };
    let mut vermagic: Option<String> = None;
    let mut is_ksu = false;
    let mut text = 0u64;
    for i in 0..shnum {
        let (nm, ty, off, sz) = match sect(i) {
            Some(v) => v,
            None => continue,
        };
        if ty == 8 || off.checked_add(sz)? > b.len() {
            continue;
        }
        let name = cstr(nm);
        if name == ".text" {
            text = sz as u64;
        }
        if name == ".modinfo" {
            for ent in b[off..off + sz].split(|&c| c == 0) {
                let s = String::from_utf8_lossy(ent);
                if let Some(v) = s.strip_prefix("name=") {
                    let n = v.trim().to_ascii_lowercase();
                    // 9.487: 不止 kernelsu —— 上游/分支命名有 kernelsu_next、KernelSU-Next、
                    // kowsu 等；名字是判据，但不能只认一个拼写。
                    if n.contains("kernelsu") || n.contains("ksunext") || n.contains("kowsu") {
                        is_ksu = true;
                    }
                }
                if let Some(v) = s.strip_prefix("vermagic=") {
                    vermagic = Some(v.trim().to_string());
                }
            }
        }
    }
    if !is_ksu {
        return None;
    }
    Some(Ko { vermagic: vermagic?, text })
}

pub fn kernel_release_guess() -> String {
    if let Ok(s) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let t = s.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    String::new()
}

fn release_word(v: &str) -> &str {
    v.split(' ').next().unwrap_or("")
}

fn kmi_of(rel: &str) -> String {
    let mut v: Vec<String> = Vec::new();
    for p in rel.split('.') {
        let d: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
        if d.is_empty() {
            break;
        }
        v.push(d);
        if v.len() == 2 {
            break;
        }
    }
    v.join(".")
}

/// 每个 4 KiB 块是不是"像压缩数据"（熵 > 6.6）。压缩流所在块一定命中。
fn hot_blocks(b: &[u8]) -> Vec<bool> {
    let nb = (b.len() + BLOCK - 1) / BLOCK;
    let mut v = vec![false; nb];
    for i in 0..nb {
        let s = i * BLOCK;
        let e = (s + BLOCK).min(b.len());
        let mut h = [0u32; 256];
        for &c in &b[s..e] {
            h[c as usize] += 1;
        }
        let len = (e - s) as f64;
        let mut ent = 0f64;
        for &c in h.iter() {
            if c > 0 {
                let p = c as f64 / len;
                ent -= p * p.log2();
            }
        }
        v[i] = ent > 6.6;
    }
    v
}

const K_DEFLATE: u8 = 0;
const K_PLAIN: u8 = 1;
const K_ZIP: u8 = 2;

fn kind_name(k: u8) -> &'static str {
    match k {
        K_PLAIN => "plain",
        K_ZIP => "zip",
        _ => "deflate",
    }
}

struct Best {
    score: u8,
    /// vermagic 与设备页大小是否对得上（1 对 / 0 不对），只在 score 相同时比
    pk: u8,
    text: u64,
    off: usize,
    vermagic: String,
    kind: u8,
}

struct Scan {
    streams: usize,
    kos: usize,
    best: Option<Best>,
    /// 已经花掉的 inflate 尝试次数（预算用）
    tries: usize,
    /// 设备页大小（0 = 未知，此时页大小不参与打分）
    page: u32,
    /// 是否因为预算用完而提前退出
    budget: bool,
}

/// 同 KMI 常常有两支 ko（6.6.127.ko 与 6.6.127-4k-xxx-dirty.ko），
/// 二进制里看不出别的区别，只有 vermagic 的 -4k 后缀说明目标页大小。
/// 装错那支不是立刻致命（bindko 照样能绑），但 modversions 下
/// 页大小不符会踩崩内核，所以先按设备页大小排一次序。
fn page_rank(vermagic: &str, page: u32) -> u8 {
    let has4k = vermagic.contains("-4k");
    match page {
        4096 => has4k as u8,
        16384 | 65536 => !has4k as u8,
        _ => 1,
    }
}

fn offer(s: &mut Scan, off: usize, kind: u8, obj: &[u8], want: &str, want_word: &str) -> bool {
    if obj.len() <= 64 || &obj[0..4] != b"\x7fELF" {
        return false;
    }
    let ko = match parse_ko(obj) {
        Some(k) => k,
        None => return false,
    };
    s.kos += 1;
    println!(
        "EK_KO_CAND off=0x{:x} kind={} size={} text={} vermagic={}",
        off,
        kind_name(kind),
        obj.len(),
        ko.text,
        ko.vermagic
    );
    if kmi_of(release_word(&ko.vermagic)) == want {
        let exact = release_word(&ko.vermagic) == want_word;
        let score: u8 = if exact { 2 } else { 1 };
        let pk = page_rank(&ko.vermagic, s.page);
        let better = match &s.best {
            None => true,
            Some(b) => (score, pk, ko.text) > (b.score, b.pk, b.text),
        };
        if better {
            println!("EK_KO_PICK off=0x{off:x} exact={score} page_rank={pk} text={}", ko.text);
            s.best = Some(Best { score, pk, text: ko.text, off, vermagic: ko.vermagic, kind });
        }
    }
    true
}

fn note(s: &mut Scan, off: usize, out: &[u8], want: &str, want_word: &str) -> bool {
    offer(s, off, K_DEFLATE, out, want, want_word)
}

/// 逐字节试 inflate。两个过滤条件：
/// 1) 只在 dynamic block 首字节上试（b & 6 == 4）：raw deflate 流的第一个块
///    一定是 dynamic，其它字节（stored/fixed 头、普通数据）密度降到 1/4；
/// 2) hot 给了就只扫高熵块（及其前一块）：压缩流必然落在高熵区，
///    .text/.dynstr 这类低熵区整段跳过。
/// limit 是全局尝试上限，撞上就置 s.budget 返回。
/// 流起点判定：只要解出来的前几个字节是 \x7fELF 就认。
/// 用 64 字节的输出上限：压缩区里自同步位置的假起点也能解出几 MB 垃圾，
/// 那些尝试如果跑满 12 MB 上限，20 MB 的 so 就要几分钟（9.488 实测）。
/// 只解 64 字节，假起点的成本被钉死，命中率则是 ELF 魔数的精度。
fn at_stream(blob: &[u8], i: usize) -> bool {
    match inflate_c(blob, i, PROBE, false) {
        Some((out, _cons, _cut)) => out.len() >= 4 && &out[0..4] == b"\x7fELF",
        None => false,
    }
}

fn scan_range(
    blob: &[u8],
    from: usize,
    to: usize,
    limit: usize,
    hot: Option<&[bool]>,
    want: &str,
    want_word: &str,
    s: &mut Scan,
) {
    let mut i = from;
    while i + 8 < to {
        if s.best.is_some() {
            return;
        }
        if let Some(h) = hot {
            let b = i / BLOCK;
            let ok = h.get(b).copied().unwrap_or(false) || (b > 0 && h[b - 1]);
            if !ok {
                i += 1;
                continue;
            }
        }
        if blob[i] & 6 == 4 {
            if s.tries >= limit {
                s.budget = true;
                return;
            }
            s.tries += 1;
            if !at_stream(blob, i) {
                i += 1;
                continue;
            }
            if let Some((out, cons, _cut)) = inflate_c(blob, i, SCAN_CAP, false) {
                s.streams += 1;
                let is_elf = note(s, i, &out, want, want_word);
                if s.best.is_some() {
                    return;
                }
                // 只有确实解出 ELF 才按 consumed 跳：假起点（自同步位置）也能解出
                // 几 MB 垃圾，跳过去会把后面真正的流起点整段跳过（9.488 实测）。
                if is_elf && cons >= 64 {
                    // consumed 可能比真实流尾少 1..16 字节（尾块后的补零），
                    // 往回留 16 字节让逐字节走补上，否则链会在第二个流处断掉。
                    i = (i + cons).saturating_sub(16);
                    continue;
                }
            }
        }
        i += 1;
    }
}

// 这些管理器的包是 RustEmbed + `compression`：每份资源压成**无头 raw deflate**
// 串在 .rodata 里。所有流的第一块都是 dynamic Huffman，编码同一个 ELF 头，
// 首两字节稳定为 0xED 0xFD（Nova 与 KernelSU 全部 16 个流实测一致）。
// 逐字节试 inflate 太贵（~16 µs/次），改用这个 2 字节签名先定位候选，
// 命中率 ≈ 1/65536，一个 7 MB 的 so 只有百来个候选，毫秒级。
fn scan_sig(blob: &[u8], sig: [u8; 2], want: &str, want_word: &str, s: &mut Scan) -> usize {
    if blob.len() < 8 {
        return 0;
    }
    let mut hits = 0usize;
    let mut i = 0usize;
    let end = blob.len() - 8;
    while i < end {
        if blob[i] == sig[0] && blob[i + 1] == sig[1] {
            hits += 1;
            s.tries += 1;
            if !at_stream(blob, i) {
                i += 1;
                continue;
            }
            if let Some((out, _cons, _cut)) = inflate_c(blob, i, SCAN_CAP, false) {
                s.streams += 1;
                note(s, i, &out, want, want_word);
                if s.best.is_some() {
                    return hits;
                }
            }
        }
        i += 1;
    }
    hits
}

/// ET_REL 对象在 blob 里的真实字节数：节区表尾与所有非 NOBITS 节的 (off+size) 取最大。
fn elf_extent(b: &[u8]) -> Option<usize> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" || b[4] != 2 {
        return None;
    }
    let shoff = rd_u64(b, 0x28)? as usize;
    let shent = rd_u16(b, 0x3a)? as usize;
    let shnum = rd_u16(b, 0x3c)? as usize;
    if shent < 64 || shnum == 0 || shnum > 4096 {
        return None;
    }
    let mut end = shoff.checked_add(shnum.checked_mul(shent)?)?;
    for i in 0..shnum {
        let base = shoff + i * shent;
        if base + 64 > b.len() {
            return None;
        }
        let ty = rd_u32(b, base + 4)?;
        if ty == 8 {
            continue;
        }
        let off = rd_u64(b, base + 0x18)? as usize;
        let sz = rd_u64(b, base + 0x20)? as usize;
        let e = off.checked_add(sz)?;
        if e > end {
            end = e;
        }
    }
    if end > b.len() {
        return None;
    }
    Some(end)
}

/// zip 容器（有分支把 .ko 打进 assets 或以 zip 内嵌）：走本地文件头，
/// method 0 直取，method 8 走 raw deflate。返回 (对象字节, 下一段起点)。
fn zip_entry(blob: &[u8], i: usize) -> Option<(Vec<u8>, usize)> {
    if i + 30 > blob.len() || &blob[i..i + 4] != b"PK\x03\x04" {
        return None;
    }
    let method = rd_u16(blob, i + 8)?;
    let csize = rd_u32(blob, i + 18)? as usize;
    let nlen = rd_u16(blob, i + 26)? as usize;
    let xlen = rd_u16(blob, i + 28)? as usize;
    let dstart = i + 30 + nlen + xlen;
    if dstart + 8 > blob.len() || csize > (8 << 20) {
        return None;
    }
    // bit 3（data descriptor）的条目本地头里 csize=0，只能靠 deflate 自己结束
    if csize == 0 {
        return match method {
            8 => inflate(blob, dstart, SCAN_CAP).map(|(d, cons)| (d, dstart + cons)),
            _ => None,
        };
    }
    if dstart + csize > blob.len() {
        return None;
    }
    let next = dstart + csize;
    match method {
        0 => Some((blob[dstart..next].to_vec(), next)),
        8 => inflate(blob, dstart, SCAN_CAP).map(|(d, _)| (d, next)),
        _ => None,
    }
}

fn materialize(blob: &[u8], b: &Best) -> Option<Vec<u8>> {
    match b.kind {
        K_PLAIN => {
            let s = &blob[b.off..];
            elf_extent(s).map(|e| s[..e].to_vec())
        }
        K_ZIP => zip_entry(blob, b.off).map(|(d, _)| d),
        _ => inflate(blob, b.off, SCAN_CAP).map(|(d, _)| d),
    }
}

/// 9.487: 明文 ET_REL 与 zip 容器。两者都是线性扫魔法，几 MB 的 blob 毫秒级。
fn scan_containers(blob: &[u8], want: &str, want_word: &str, s: &mut Scan) -> usize {
    let mut found = 0usize;
    let mut i = 0usize;
    while i + 8 < blob.len() {
        if blob[i] == 0x7f && &blob[i..i + 4] == b"\x7fELF" {
            if let Some(ext) = elf_extent(&blob[i..]) {
                if ext >= 4096 && offer(s, i, K_PLAIN, &blob[i..i + ext], want, want_word) {
                    found += 1;
                }
            }
            i += 4;
            continue;
        }
        if blob[i] == b'P' && &blob[i..i + 4] == b"PK\x03\x04" {
            if let Some((data, _)) = zip_entry(blob, i) {
                if offer(s, i, K_ZIP, &data, want, want_word) {
                    found += 1;
                }
            }
            i += 4;
            continue;
        }
        i += 1;
    }
    found
}

pub fn run(args: &[String]) {
    if args.len() < 2 {
        println!("EK_KO=none");
        println!("EK_KO_REASON=usage");
        return;
    }
    let blob_path = args[0].clone();
    let out_dir = args[1].clone();
    let release = match args.get(2) {
        Some(r) if !r.trim().is_empty() => r.trim().to_string(),
        _ => kernel_release_guess(),
    };
    let blob = match fs::read(&blob_path) {
        Ok(b) => b,
        Err(e) => {
            println!("EK_KO=none");
            println!("EK_KO_REASON=read:{e}");
            return;
        }
    };
    let want = kmi_of(&release);
    let want_word = release_word(&release).to_string();
    let page: u32 = args
        .get(3)
        .and_then(|p| p.trim().parse::<u32>().ok())
        .unwrap_or(0);
    println!(
        "EK_KO_BLOB size={} release={} kmi={} page={}",
        blob.len(),
        release,
        want,
        page
    );

    let mut s = Scan { streams: 0, kos: 0, best: None, tries: 0, page, budget: false };
    let plain = scan_containers(&blob, &want, &want_word, &mut s);
    println!("EK_KO_SCAN pass=container objects={} kos={}", plain, s.kos);
    let sig_hits = if s.best.is_some() {
        0
    } else {
        scan_sig(&blob, [0xed, 0xfd], &want, &want_word, &mut s)
    };
    println!("EK_KO_SCAN pass=sig hits={} streams={} objects={}", sig_hits, s.streams, s.kos);

    let hot = hot_blocks(&blob);

    // ---- pass 1: 每个高熵 run 的头部逐字节试，成功即按 consumed 跳 ----
    let nb = hot.len();
    let mut bi = 0usize;
    let mut runs = 0usize;
    while bi < nb && s.best.is_none() {
        if !hot[bi] {
            bi += 1;
            continue;
        }
        let sb = bi;
        while bi < nb && hot[bi] {
            bi += 1;
        }
        // 只认 >= 8 块（32 KiB）的 run：真正的资源包是连续几百 KB 的压缩区，
        // 而 .rodata 的字符串区会产生大量 1 块的“噪声 run”，逐个试太贵。
        if bi - sb < 32 {
            continue;
        }
        runs += 1;
        let from = sb * BLOCK;
        let to = (bi * BLOCK).min(blob.len());
        // 流的起点可能落在上一个低熵块里（Nova 的首流就在 run 首块之前 0x996 处），
        // 所以窗口往前多留两块，give_up 用整个窗口长度。
        scan_range(&blob, from, to, TRIES_FAST, None, &want, &want_word, &mut s);
        if s.best.is_some() {
            break;
        }
    }
    println!(
        "EK_KO_SCAN pass=fast runs={} hot={} streams={} objects={}",
        runs,
        hot.iter().filter(|x| **x).count(),
        s.streams,
        s.kos
    );

    // ---- pass 2: 只有 fast 没拿到匹配 KMI 的模块时才全区逐字节扫 ----
    let mut pass = "sig";
    if s.best.is_none() {
        pass = "slow";
        println!(
            "EK_KO_SCAN pass=slow start size={} tries={} budget={}",
            blob.len(), s.tries, TRIES_TOTAL
        );
        scan_range(&blob, 0, blob.len(), TRIES_TOTAL, None, &want, &want_word, &mut s);
        println!("EK_KO_SCAN pass=slow done tries={} budget={}", s.tries, s.budget);
    }

    match s.best {
        Some(b) => {
            let data = match materialize(&blob, &b) {
                Some(d) => d,
                None => {
                    println!("EK_KO=none");
                    println!("EK_KO_REASON=materialize_failed:{}:0x{:x}", kind_name(b.kind), b.off);
                    return;
                }
            };
            if let Err(e) = fs::create_dir_all(&out_dir) {
                println!("EK_KO=none");
                println!("EK_KO_REASON=mkdir:{e}");
                return;
            }
            let path = format!("{}/mgr.ko", out_dir.trim_end_matches('/'));
            if let Err(e) = fs::write(&path, &data) {
                println!("EK_KO=none");
                println!("EK_KO_REASON=write:{e}");
                return;
            }
            println!("EK_KO_SRC=embedded");
            println!("EK_KO_OFF=0x{:x}", b.off);
            println!("EK_KO_PATH={path}");
            println!("EK_KO_SIZE={}", data.len());
            println!("EK_KO_VERMAGIC={}", b.vermagic);
            println!("EK_KO_KMI={want}");
            println!("EK_KO_EXACT={}", if b.score == 2 { 1 } else { 0 });
            println!(
                "EK_KO_STREAMS={} OBJECTS={} PASS={pass} TRIES={} PAGE={}",
                s.streams, s.kos, s.tries, s.page
            );
        }
        None => {
            println!("EK_KO=none");
            if s.budget {
                println!(
                    "EK_KO_REASON=slow_budget_exceeded:{want}:tries={}:streams={}:objects={}",
                    s.tries, s.streams, s.kos
                );
            } else {
                println!(
                    "EK_KO_REASON=no_kmi_match:{want}:streams={}:objects={}:pass={pass}:tries={}",
                    s.streams, s.kos, s.tries
                );
            }
        }
    }
}
