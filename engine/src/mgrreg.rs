// 9.484: compute the manager APK's v2 signing certificate (size + sha256) and
// register it in /data/adb/ksu/.dynamic_managers before the module is loaded.
//
// Why: kernel/include/manager_identity.h is_manager() only compares
// ksu_manager_appid, which throne_tracker writes after matching the APK
// signature against expected_size/expected_sha256. kernel/core/init.c runs
// ksu_dynamic_manager_load() + track_throne(false) inside the late-load path,
// so dropping the entry on disk *before* finit_module makes the kernel adopt
// the manager itself - no CAP_MAC_ADMIN, no module_param, no ioctl.
//
// The module's own compiled-in expectation matches the certificate we extract
// here (cert_size 860 / sha256 947ae944...eef for SukiSU Nova v3.0.0-r1), so
// the same bytes the APK really carries are what the kernel verifies.
use std::fs;

const FILE: &str = "/data/adb/ksu/.dynamic_managers";
const MAGIC: u32 = 0x4d53_4b44;
const VERSION: u32 = 1;
const ENTRY_SIZE: usize = 204; // u32 cert_size, u32 uid, char[128], char[65] -> pad 4
const MAX_ENTRIES: usize = 16;
const V2_ID: u32 = 0x7109_871a;

fn rd32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}
// length-prefixed slice: u32 len + payload
fn lp(b: &[u8], o: usize, end: usize) -> Option<(usize, usize)> {
    let n = rd32(b, o)? as usize;
    let s = o + 4;
    if s + n > end || s + n > b.len() {
        return None;
    }
    Some((s, s + n))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    let mut w = [0u32; 64];
    for chunk in msg.chunks(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

/// returns (cert_size, sha256-hex of the first v2 certificate)
fn v2_cert(apk: &[u8]) -> Result<(u32, String), String> {
    let mut eocd: Option<usize> = None;
    let n = apk.len();
    let lo = n.saturating_sub(66000);
    let mut i = n.saturating_sub(22);
    loop {
        if i < lo {
            break;
        }
        if &apk[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    let eocd = eocd.ok_or_else(|| "no EOCD".to_string())?;
    let cd_off = rd32(apk, eocd + 16).ok_or_else(|| "eocd".to_string())? as usize;
    if cd_off < 32 || cd_off > n || &apk[cd_off - 16..cd_off] != b"APK Sig Block 42" {
        return Err("no APK signing block".to_string());
    }
    let sz = rd64(apk, cd_off - 24).ok_or_else(|| "block size".to_string())? as usize;
    if sz + 8 > cd_off {
        return Err("bad block size".to_string());
    }
    let mut o = cd_off - 8 - sz + 8;
    let end = cd_off - 24;
    while o + 12 <= end {
        let plen = rd64(apk, o).ok_or_else(|| "pair".to_string())? as usize;
        let pid = rd32(apk, o + 8).ok_or_else(|| "pair id".to_string())?;
        let vstart = o + 12;
        let vend = o + 8 + plen;
        if plen < 4 || vend > end {
            break;
        }
        if pid == V2_ID {
            let (s, e) = lp(apk, vstart, vend).ok_or_else(|| "signers".to_string())?;
            let (s2, e2) = lp(apk, s, e).ok_or_else(|| "signer".to_string())?;
            let (sd_s, sd_e) = lp(apk, s2, e2).ok_or_else(|| "signed data".to_string())?;
            let (_d_s, d_e) = lp(apk, sd_s, sd_e).ok_or_else(|| "digests".to_string())?;
            let (c_s, c_e) = lp(apk, d_e, sd_e).ok_or_else(|| "certs".to_string())?;
            let (cs, ce) = lp(apk, c_s, c_e).ok_or_else(|| "cert".to_string())?;
            let cert = &apk[cs..ce];
            return Ok((cert.len() as u32, hex(&sha256(cert))));
        }
        o = vend;
    }
    Err("no v2 signature".to_string())
}

fn build_state(cert_size: u32, uid: u32, package: &str, hash: &str) -> Vec<u8> {
    let mut s = Vec::with_capacity(16 + MAX_ENTRIES * ENTRY_SIZE);
    s.extend_from_slice(&MAGIC.to_le_bytes());
    s.extend_from_slice(&VERSION.to_le_bytes());
    s.extend_from_slice(&1u32.to_le_bytes()); // enabled
    s.extend_from_slice(&1u32.to_le_bytes()); // count
    let mut e = vec![0u8; ENTRY_SIZE];
    e[0..4].copy_from_slice(&cert_size.to_le_bytes());
    e[4..8].copy_from_slice(&uid.to_le_bytes());
    let pb = package.as_bytes();
    let pn = pb.len().min(127);
    e[8..8 + pn].copy_from_slice(&pb[..pn]);
    let hb = hash.as_bytes();
    let hn = hb.len().min(64);
    e[136..136 + hn].copy_from_slice(&hb[..hn]);
    s.extend_from_slice(&e);
    s.resize(16 + MAX_ENTRIES * ENTRY_SIZE, 0);
    s
}

pub fn run(args: &[String]) -> i32 {
    let mut apk_path = String::new();
    let mut package = String::new();
    let mut uid: u32 = 0;
    let mut dry = false;
    let mut outp = FILE.to_string();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dry" => dry = true,
            "--out" => {
                if let Some(v) = it.next() {
                    outp = v.clone();
                }
            }
            _ => {
                if apk_path.is_empty() {
                    apk_path = a.clone();
                } else if package.is_empty() {
                    package = a.clone();
                } else if uid == 0 {
                    uid = a.parse().unwrap_or(0);
                }
            }
        }
    }
    if apk_path.is_empty() || package.is_empty() {
        println!("EK53361_MGRREG=fail reason=usage (mgrreg <apk> <package> <appid> [--dry])");
        return 2;
    }
    let apk = match fs::read(&apk_path) {
        Ok(v) => v,
        Err(e) => {
            println!("EK53361_MGRREG=fail reason=read:{}", e);
            return 1;
        }
    };
    let (cert_size, hash) = match v2_cert(&apk) {
        Ok(v) => v,
        Err(e) => {
            println!("EK53361_MGRREG=fail reason={}", e);
            return 1;
        }
    };
    let bytes = build_state(cert_size, uid, &package, &hash);
    if !dry {
        if let Some(dir) = std::path::Path::new(&outp).parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Err(e) = fs::write(&outp, &bytes) {
            println!(
                "EK53361_MGRREG=fail reason=write:{} cert_size={} hash={}",
                e, cert_size, hash
            );
            return 1;
        }
    }
    println!(
        "EK53361_MGRREG=ok cert_size={} hash={} appid={} pkg={} bytes={} file={}{}",
        cert_size,
        hash,
        uid,
        package,
        bytes.len(),
        outp,
        if dry { " dry=1" } else { "" }
    );
    0
}
