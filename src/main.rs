//! recluse: a small Firecracker sandbox with automatic checkpoints and undo.
//!
//! One sandbox ("default") per RECLUSE_HOME. The disk uses a device-mapper thin
//! pool (thin snapshots) on plain ext4; guest memory uses Firecracker diff
//! snapshots chained together, with each checkpoint's cumulative memory image
//! built by a detached finalizer process so the guest is only paused for the
//! snapshot itself.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
    fn setsid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn umask(mask: u32) -> u32;
}

const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const SIGKILL: i32 = 9;

const GUEST_MEM_MIB: u64 = 512;
const GUEST_VCPUS: u64 = 2;
const GUEST_PORT: u32 = 5005;
const VOLUME_SECTORS: u64 = 4_194_304; // 2 GiB rootfs volume
const THIN_POOL_SECTORS: u64 = 33_554_432; // 16 GiB thin pool
const THIN_POOL_BLOCK_SECTORS: u64 = 128; // 64 KiB thin blocks
const THIN_BLOCK_BYTES: u64 = 65_536;
const SANITIZED_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_GUEST_LINE: usize = 6 * 1024 * 1024;
const DEFAULT_RUN_TIMEOUT_SECS: u64 = 300;

type R<T> = Result<T, String>;

// ---------------------------------------------------------------------------
// Configuration and small helpers
// ---------------------------------------------------------------------------

struct Config {
    home: PathBuf,
    assets: PathBuf,
    sandbox_dir: PathBuf,
}

impl Config {
    fn from_env() -> Config {
        let home = PathBuf::from(env::var("RECLUSE_HOME").unwrap_or_else(|_| "/var/lib/recluse".into()));
        let assets = PathBuf::from(env::var("RECLUSE_ASSETS").unwrap_or_else(|_| "/opt/recluse".into()));
        let sandbox_dir = home.join("sandboxes").join("default");
        Config {
            home,
            assets,
            sandbox_dir,
        }
    }
    fn jailer_bin(&self) -> PathBuf {
        self.assets.join("bin").join("jailer")
    }
    fn fc_bin(&self) -> PathBuf {
        self.assets.join("bin").join("firecracker")
    }
    fn editor_bin(&self) -> PathBuf {
        self.assets.join("bin").join("snapshot-editor")
    }
    fn kernel(&self) -> PathBuf {
        self.assets.join("base").join("vmlinux")
    }
    fn rootfs(&self) -> PathBuf {
        self.assets.join("base").join("rootfs-ready.ext4")
    }
    fn lock_path(&self) -> PathBuf {
        self.home.join("sandboxes").join("default.lock")
    }
    fn lock_sandbox(&self) -> R<FileLock> {
        let sandboxes = self.home.join("sandboxes");
        fs::create_dir_all(&sandboxes)
            .map_err(|e| format!("create {}: {}", sandboxes.display(), e))?;
        set_mode(&sandboxes, 0o700)?;
        flock_file(&self.lock_path(), false)
    }
    fn validate_assets(&self) -> R<()> {
        let bin = self.assets.join("bin");
        let base = self.assets.join("base");
        check_trusted(&self.assets, 0).map_err(|e| format!("RECLUSE_ASSETS is not trusted: {}", e))?;
        check_trusted(&bin, 0).map_err(|e| format!("RECLUSE_ASSETS is not trusted: {}", e))?;
        check_trusted(&base, 0).map_err(|e| format!("RECLUSE_ASSETS is not trusted: {}", e))?;
        for p in [self.fc_bin(), self.jailer_bin(), self.editor_bin()] {
            check_trusted(&p, 2)
                .map_err(|e| format!("RECLUSE_ASSETS is not trusted ({}): {}", p.display(), e))?;
        }
        for p in [self.kernel(), self.rootfs()] {
            check_trusted(&p, 1)
                .map_err(|e| format!("RECLUSE_ASSETS is not trusted ({}): {}", p.display(), e))?;
        }
        Ok(())
    }
}

fn set_mode(path: &Path, mode: u32) -> R<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {}", path.display(), e))
}

fn make_private_dir(path: &Path) -> R<()> {
    fs::create_dir_all(path).map_err(|e| format!("create {}: {}", path.display(), e))?;
    set_mode(path, 0o700)
}

fn check_trusted(path: &Path, kind: u8) -> R<()> {
    // kind: 0 = directory, 1 = regular file, 2 = executable regular file
    let md = fs::metadata(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    if kind == 0 {
        if !md.is_dir() {
            return Err(format!("{} is not a directory", path.display()));
        }
    } else {
        if !md.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        if kind == 2 && md.mode() & 0o111 == 0 {
            return Err(format!("{} is not executable", path.display()));
        }
    }
    if md.uid() != 0 {
        return Err(format!("{} is not owned by root (uid {})", path.display(), md.uid()));
    }
    if md.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is writable by group or other (mode {:o})",
            path.display(),
            md.mode() & 0o7777
        ));
    }
    Ok(())
}

fn sys_tool(name: &str) -> PathBuf {
    let candidates: &[&str] = match name {
        "ip" => &["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"],
        "iptables" => &["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"],
        "conntrack" => &["/usr/sbin/conntrack", "/sbin/conntrack", "/usr/bin/conntrack"],
        "mount" => &["/usr/bin/mount", "/bin/mount"],
        "umount" => &["/usr/bin/umount", "/bin/umount"],
        "mknod" => &["/usr/bin/mknod", "/bin/mknod"],
        "stat" => &["/usr/bin/stat", "/bin/stat"],
        "dmsetup" => &["/usr/sbin/dmsetup", "/sbin/dmsetup", "/usr/bin/dmsetup"],
        "losetup" => &["/usr/sbin/losetup", "/sbin/losetup", "/usr/bin/losetup"],
        "dd" => &["/usr/bin/dd", "/bin/dd"],
        "cp" => &["/usr/bin/cp", "/bin/cp"],
        _ => &[],
    };
    for c in candidates {
        let p = Path::new(c);
        if p.exists() {
            return p.to_path_buf();
        }
    }
    PathBuf::from(candidates.first().copied().unwrap_or(name))
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{:02x}", b)).collect();
        }
    }
    // Extremely unlikely fallback: mix time and pid.
    let t = now_unix_ms();
    let pid = std::process::id() as u128;
    format!("{:032x}", t.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(pid))
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn ps(p: &Path) -> R<&str> {
    p.to_str().ok_or_else(|| format!("path is not valid UTF-8: {}", p.display()))
}

fn data_bytes(p: &Path) -> u64 {
    fs::metadata(p).map(|m| m.blocks() * 512).unwrap_or(0)
}

fn sparse_file(p: &Path, size: u64) -> R<()> {
    let f = File::create(p).map_err(|e| format!("create {}: {}", p.display(), e))?;
    f.set_len(size).map_err(|e| format!("truncate {}: {}", p.display(), e))?;
    Ok(())
}

fn home_tag(home: &Path) -> String {
    let canonical = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let s = canonical.to_string_lossy();
    let digest = sha256(s.as_bytes());
    digest[..16].iter().map(|b| format!("{:02x}", b)).collect()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let mut a=h[0]; let mut b=h[1]; let mut c=h[2]; let mut d=h[3];
        let mut e=h[4]; let mut f=h[5]; let mut g=h[6]; let mut hh=h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh=g; g=f; f=e; e=d.wrapping_add(temp1); d=c; c=b; b=a; a=temp1.wrapping_add(temp2);
        }
        h[0]=h[0].wrapping_add(a); h[1]=h[1].wrapping_add(b); h[2]=h[2].wrapping_add(c); h[3]=h[3].wrapping_add(d);
        h[4]=h[4].wrapping_add(e); h[5]=h[5].wrapping_add(f); h[6]=h[6].wrapping_add(g); h[7]=h[7].wrapping_add(hh);
    }
    let mut out=[0u8;32];
    for (i, v) in h.iter().enumerate() {
        out[4*i..4*i+4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn sanitize_label(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Hex / base64 / tiny JSON helpers (no external crates)
// ---------------------------------------------------------------------------

fn hex_encode(s: &str) -> String {
    if s.is_empty() {
        return "-".into();
    }
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn hex_decode(s: &str) -> R<String> {
    if s == "-" {
        return Ok(String::new());
    }
    if s.len() % 2 != 0 {
        return Err("manifest: odd hex string".into());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| "manifest: bad hex".to_string())?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "manifest: bad hex".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(s: &str) -> R<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("invalid base64 length from guest".into());
    }
    let padding = bytes.iter().rev().take_while(|&&c| c == b'=').count();
    if padding > 2 {
        return Err("invalid base64 padding from guest".into());
    }
    if bytes[..bytes.len() - padding].iter().any(|&c| c == b'=') {
        return Err("invalid base64 padding from guest".into());
    }
    let mut vals = Vec::with_capacity(s.len());
    for c in bytes.iter().copied() {
        if c == b'=' {
            vals.push(0u32);
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("invalid base64 data from guest".into()),
        };
        vals.push(v as u32);
    }
    if vals.len() % 4 != 0 {
        return Err("invalid base64 length from guest".into());
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let n = (chunk[0] << 18) | (chunk[1] << 12) | (chunk[2] << 6) | chunk[3];
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    out.truncate(out.len().saturating_sub(padding));
    Ok(out)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn extract_fault_message(body: &str) -> Option<String> {
    let key = "\"fault_message\":\"";
    let start = body.find(key)? + key.len();
    let bytes = body.as_bytes();
    let mut out = String::new();
    let mut i = start;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == '"' {
            return Some(out);
        }
        if c == '\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] as char {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => out.push(other),
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Locks and manifest
// ---------------------------------------------------------------------------

struct FileLock {
    _file: File,
}

fn flock_file(path: &Path, nonblocking: bool) -> R<FileLock> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("cannot open lock {}: {}", path.display(), e))?;
    let op = if nonblocking { LOCK_EX | LOCK_NB } else { LOCK_EX };
    loop {
        let rc = unsafe { flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(FileLock { _file: file });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("cannot lock {}: {}", path.display(), err));
    }
}

fn try_flock_file(path: &Path) -> R<Option<FileLock>> {
    match flock_file(path, true) {
        Ok(l) => Ok(Some(l)),
        Err(e) => {
            // WouldBlock comes back as EWOULDBLOCK (Resource temporarily unavailable)
            if e.contains("temporarily unavailable") || e.contains("WouldBlock") || e.contains("os error 11") {
                Ok(None)
            } else {
                Err(e)
            }
        }
    }
}

#[derive(Clone)]
struct Cp {
    id: u64,
    tid: u64,
    status: String, // pending | ready | failed
    prev: String,   // "base" or previous checkpoint id
    created_ms: u128,
    pause_ms: f64,
    mem_bytes: u64,
    disk_bytes: u64,
    cum_bytes: u64,
    label: String,
    error: String,
    full: bool,
}

#[derive(Clone)]
struct Manifest {
    next_id: u64,
    next_tid: u64,
    active_tid: u64,
    fc_pid: i32,
    fc_start: u64,
    dm_pool: String,
    active_dev: String,
    loop_data: String,
    loop_meta: String,
    chain_prev: String,
    dm_pool_used_blocks: u64,
    last_restore_ms: f64,
    txn_id: u64,
    txn_tid: u64,
    force_full: bool,
    restore_tid: u64,
    pending_delete: Vec<u64>,
    token: String,
    cps: Vec<Cp>,
}

impl Manifest {
    fn serialize(&self) -> String {
        let mut s = String::new();
        s.push_str("version 2\n");
        s.push_str(&format!("next_id {}\n", self.next_id));
        s.push_str(&format!("next_tid {}\n", self.next_tid));
        s.push_str(&format!("active_tid {}\n", self.active_tid));
        s.push_str(&format!("fc_pid {}\n", self.fc_pid));
        s.push_str(&format!("fc_start {}\n", self.fc_start));
        s.push_str(&format!("dm_pool {}\n", self.dm_pool));
        s.push_str(&format!("active_dev {}\n", self.active_dev));
        s.push_str(&format!("loop_data {}\n", self.loop_data));
        s.push_str(&format!("loop_meta {}\n", self.loop_meta));
        s.push_str(&format!("chain_prev {}\n", self.chain_prev));
        s.push_str(&format!("dm_pool_used_blocks {}\n", self.dm_pool_used_blocks));
        s.push_str(&format!("last_restore_ms {:.3}\n", self.last_restore_ms));
        s.push_str(&format!("txn_id {}\n", self.txn_id));
        s.push_str(&format!("txn_tid {}\n", self.txn_tid));
        s.push_str(&format!("force_full {}\n", if self.force_full { 1 } else { 0 }));
        s.push_str(&format!("restore_tid {}\n", self.restore_tid));
        s.push_str(&format!("token {}\n", self.token));
        if !self.pending_delete.is_empty() {
            s.push_str("pending_delete");
            for t in &self.pending_delete {
                s.push_str(&format!(" {}", t));
            }
            s.push('\n');
        }
        for c in &self.cps {
            s.push_str(&format!(
                "cp {} {} {} {} {} {:.3} {} {} {} {} {} {}\n",
                c.id,
                c.tid,
                c.status,
                c.prev,
                c.created_ms,
                c.pause_ms,
                c.mem_bytes,
                c.disk_bytes,
                c.cum_bytes,
                hex_encode(&c.label),
                hex_encode(&c.error),
                if c.full { 1 } else { 0 }
            ));
        }
        s
    }
}

fn manifest_path(dir: &Path) -> PathBuf {
    dir.join("manifest")
}

fn save_manifest(dir: &Path, m: &Manifest) -> R<()> {
    let text = m.serialize();
    let tmp = dir.join("manifest.tmp");
    {
        let mut f = File::create(&tmp).map_err(|e| format!("write manifest: {}", e))?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(text.as_bytes())
            .map_err(|e| format!("write manifest: {}", e))?;
        f.sync_all().map_err(|e| format!("sync manifest: {}", e))?;
    }
    fs::rename(&tmp, manifest_path(dir)).map_err(|e| format!("commit manifest: {}", e))?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn load_manifest(dir: &Path) -> R<Manifest> {
    let p = manifest_path(dir);
    let text = fs::read_to_string(&p).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            format!(
                "no sandbox 'default' at {}; run `recluse create` first",
                dir.display()
            )
        } else {
            format!("read {}: {}", p.display(), e)
        }
    })?;
    let parse_num = |tok: Option<&&str>, what: &str| -> R<u64> {
        tok.ok_or_else(|| format!("manifest: missing {}", what))?
            .parse::<u64>()
            .map_err(|_| format!("manifest: bad {}", what))
    };
    let mut m = Manifest {
        next_id: 1,
        next_tid: 3,
        active_tid: 0,
        fc_pid: 0,
        fc_start: 0,
        dm_pool: String::new(),
        active_dev: String::new(),
        loop_data: String::new(),
        loop_meta: String::new(),
        chain_prev: "base".into(),
        dm_pool_used_blocks: 0,
        last_restore_ms: 0.0,
        txn_id: 0,
        txn_tid: 0,
        force_full: false,
        restore_tid: 0,
        pending_delete: Vec::new(),
        token: String::new(),
        cps: Vec::new(),
    };
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.is_empty() {
            continue;
        }
        match t[0] {
            "version" => {}
            "next_id" => m.next_id = parse_num(t.get(1), "next_id")?,
            "next_tid" => m.next_tid = parse_num(t.get(1), "next_tid")?,
            "active_tid" => m.active_tid = parse_num(t.get(1), "active_tid")?,
            "fc_pid" => {
                m.fc_pid = t
                    .get(1)
                    .ok_or("manifest: missing fc_pid")?
                    .parse::<i32>()
                    .map_err(|_| "manifest: bad fc_pid".to_string())?
            }
            "fc_start" => m.fc_start = parse_num(t.get(1), "fc_start")?,
            "force_full" => m.force_full = parse_num(t.get(1), "force_full")? != 0,
            "restore_tid" => m.restore_tid = parse_num(t.get(1), "restore_tid")?,
            "token" => m.token = t.get(1).unwrap_or(&"").to_string(),
            "pending_delete" => {
                m.pending_delete.clear();
                for tok in t.iter().skip(1) {
                    if let Ok(v) = tok.parse::<u64>() {
                        if v != 0 && !m.pending_delete.contains(&v) {
                            m.pending_delete.push(v);
                        }
                    }
                }
            }
            "dm_pool" => m.dm_pool = t.get(1).ok_or("manifest: missing dm_pool")?.to_string(),
            "active_dev" => m.active_dev = t.get(1).ok_or("manifest: missing active_dev")?.to_string(),
            "loop_data" => m.loop_data = t.get(1).unwrap_or(&"").to_string(),
            "loop_meta" => m.loop_meta = t.get(1).unwrap_or(&"").to_string(),
            "chain_prev" => m.chain_prev = t.get(1).unwrap_or(&"base").to_string(),
            "dm_pool_used_blocks" => m.dm_pool_used_blocks = parse_num(t.get(1), "dm_pool_used_blocks")?,
            "last_restore_ms" => {
                m.last_restore_ms = t
                    .get(1)
                    .unwrap_or(&"0")
                    .parse::<f64>()
                    .map_err(|_| "manifest: bad last_restore_ms".to_string())?
            }
            "txn_id" => m.txn_id = parse_num(t.get(1), "txn_id")?,
            "txn_tid" => m.txn_tid = parse_num(t.get(1), "txn_tid")?,
            "cp" => {
                if t.len() < 12 {
                    return Err("manifest: malformed checkpoint line".into());
                }
                m.cps.push(Cp {
                    id: t[1].parse::<u64>().map_err(|_| "manifest: bad cp id")?,
                    tid: t[2].parse::<u64>().map_err(|_| "manifest: bad cp tid")?,
                    status: t[3].to_string(),
                    prev: t[4].to_string(),
                    created_ms: t[5].parse::<u128>().map_err(|_| "manifest: bad cp time")?,
                    pause_ms: t[6].parse::<f64>().map_err(|_| "manifest: bad cp pause")?,
                    mem_bytes: t[7].parse::<u64>().map_err(|_| "manifest: bad cp mem bytes")?,
                    disk_bytes: t[8].parse::<u64>().map_err(|_| "manifest: bad cp disk bytes")?,
                    cum_bytes: t[9].parse::<u64>().map_err(|_| "manifest: bad cp cum bytes")?,
                    label: hex_decode(t[10])?,
                    error: hex_decode(t[11])?,
                    full: t.get(12).map(|v| *v == "1").unwrap_or(false),
                });
            }
            other => return Err(format!("manifest: unknown key '{}'", other)),
        }
    }
    Ok(m)
}

fn with_manifest<T, F: FnOnce(&mut Manifest) -> R<T>>(dir: &Path, f: F) -> R<T> {
    let _l = flock_file(&dir.join("manifest.lock"), false)?;
    let mut m = load_manifest(dir)?;
    let out = f(&mut m)?;
    save_manifest(dir, &m)?;
    Ok(out)
}

fn cp_dir(dir: &Path, id: u64) -> PathBuf {
    dir.join("cp").join(format!("{:06}", id))
}
fn cp_vmstate(dir: &Path, id: u64) -> PathBuf {
    cp_dir(dir, id).join("vmstate")
}
fn cp_diff(dir: &Path, id: u64) -> PathBuf {
    cp_dir(dir, id).join("mem.diff")
}
fn cp_cum(dir: &Path, id: u64) -> PathBuf {
    cp_dir(dir, id).join("mem.cum")
}

// ---------------------------------------------------------------------------
// Process helpers
// ---------------------------------------------------------------------------

fn proc_stat_fields(pid: i32) -> Option<Vec<String>> {
    let s = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let i = s.rfind(')')?;
    Some(s[i + 1..].split_whitespace().map(|x| x.to_string()).collect())
}

fn proc_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    match proc_stat_fields(pid) {
        Some(fields) => {
            let state = fields.first().map(|s| s.as_str()).unwrap_or(" ");
            state != "Z" && state != "X"
        }
        None => false,
    }
}

fn proc_starttime(pid: i32) -> Option<u64> {
    let fields = proc_stat_fields(pid)?;
    // After ")": index 0 is field 3 (state); starttime is field 22 -> index 19.
    fields.get(19)?.parse::<u64>().ok()
}

fn proc_exe(pid: i32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{}/exe", pid)).ok()
}

fn proc_cmdline(pid: i32) -> Vec<String> {
    match fs::read(format!("/proc/{}/cmdline", pid)) {
        Ok(bytes) => bytes
            .split(|b| *b == 0)
            .filter(|x| !x.is_empty())
            .map(|x| String::from_utf8_lossy(x).into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    let ca = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    ca == cb
}

fn pid_matches(pid: i32, start: u64, exe: Option<&Path>) -> bool {
    if pid <= 0 || !proc_alive(pid) {
        return false;
    }
    if start != 0 {
        if proc_starttime(pid) != Some(start) {
            return false;
        }
    }
    if let Some(expected) = exe {
        match proc_exe(pid) {
            Some(actual) => {
                if !same_path(&actual, expected) {
                    return false;
                }
            }
            None => return false,
        }
    }
    true
}

fn kill_verified(pid: i32, start: u64, exe: Option<&Path>) -> bool {
    if !pid_matches(pid, start, exe) {
        return false;
    }
    unsafe {
        kill(pid, SIGKILL);
    }
    for _ in 0..600 {
        if !proc_alive(pid) || (start != 0 && proc_starttime(pid) != Some(start)) {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    true
}

fn write_pidfile(path: &Path, pid: i32) -> R<u64> {
    let start = proc_starttime(pid).unwrap_or(0);
    let tmp = path.with_extension("pid.tmp");
    fs::write(&tmp, format!("{} {}\n", pid, start))
        .map_err(|e| format!("write {}: {}", path.display(), e))?;
    let _ = set_mode(&tmp, 0o600);
    fs::rename(&tmp, path).map_err(|e| format!("commit {}: {}", path.display(), e))?;
    Ok(start)
}

fn read_pidfile(path: &Path) -> Option<(i32, u64)> {
    let s = fs::read_to_string(path).ok()?;
    let mut it = s.split_whitespace();
    let pid = it.next()?.parse::<i32>().ok()?;
    let start = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    Some((pid, start))
}

fn is_finalizer_proc(pid: i32, start: u64, dir: &Path) -> bool {
    // Verify by start time, argv marker and sandbox path rather than the
    // current executable path: a finalizer may have been started by another
    // copy of the binary or by a binary replaced/deleted while it was running.
    if !pid_matches(pid, start, None) {
        return false;
    }
    let cmd = proc_cmdline(pid);
    if !cmd.iter().any(|a| a == "__finalize") {
        return false;
    }
    cmd.iter().any(|a| same_path(Path::new(a), dir))
}

fn find_finalizer_procs(dir: &Path) -> Vec<(i32, u64)> {
    let mut out = Vec::new();
    let me = std::process::id() as i32;
    if let Ok(rd) = fs::read_dir("/proc") {
        for ent in rd.flatten() {
            let name = ent.file_name();
            let name = name.to_string_lossy();
            let Ok(pid) = name.parse::<i32>() else { continue; };
            if pid == me {
                continue;
            }
            let Some(start) = proc_starttime(pid) else { continue; };
            if is_finalizer_proc(pid, start, dir) {
                out.push((pid, start));
            }
        }
    }
    out
}

fn run_prog(prog: &Path, args: &[&str]) -> R<String> {
    let out = Command::new(prog)
        .env("PATH", SANITIZED_PATH)
        .env_remove("LD_PRELOAD")
        .env_remove("LD_LIBRARY_PATH")
        .args(args)
        .output()
        .map_err(|e| format!("failed to run {}: {}", prog.display(), e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = format!("{} {}", stderr.trim(), stdout.trim());
        return Err(format!(
            "{} {} failed ({}): {}",
            prog.display(),
            args.join(" "),
            out.status,
            detail.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn dm(args: &[&str]) -> R<String> {
    run_prog(&sys_tool("dmsetup"), args)
}

fn dm_ignore(args: &[&str]) {
    let _ = Command::new(sys_tool("dmsetup"))
        .env("PATH", SANITIZED_PATH)
        .args(args)
        .output();
}

fn dm_pool_used_blocks(pool: &str) -> R<u64> {
    let out = dm(&["status", pool])?;
    let toks: Vec<&str> = out.split_whitespace().collect();
    let idx = toks
        .iter()
        .position(|t| *t == "thin-pool")
        .ok_or_else(|| format!("cannot parse thin-pool status: {}", out.trim()))?;
    // <start> <len> thin-pool <tx_id> <meta_used/meta_total> <data_used/data_total> ...
    let pair = toks
        .get(idx + 3)
        .ok_or_else(|| format!("cannot parse thin-pool status: {}", out.trim()))?;
    let used = pair
        .split('/')
        .next()
        .unwrap_or("")
        .parse::<u64>()
        .map_err(|_| format!("cannot parse thin-pool data usage: {}", pair))?;
    Ok(used)
}

fn map_thin(pool: &str, name: &str, tid: u64) -> R<PathBuf> {
    if !dm_remove_retry(name) {
        return Err(format!("device {} is still busy and cannot be replaced", name));
    }
    let table = format!("0 {} thin /dev/mapper/{} {}", VOLUME_SECTORS, pool, tid);
    dm(&["create", name, "--table", &table])?;
    let _ = dm(&["mknodes", name]);
    let path = PathBuf::from(format!("/dev/mapper/{}", name));
    for _ in 0..400 {
        if path.exists() {
            return Ok(path);
        }
        thread::sleep(Duration::from_millis(5));
    }
    Err(format!("mapped device {} did not appear", path.display()))
}

fn preflush_ms(path: &Path) -> f64 {
    let t0 = Instant::now();
    if let Ok(f) = File::open(path) {
        let _ = f.sync_data();
    }
    elapsed_ms(t0)
}

fn dm_device_exists(name: &str) -> bool {
    Command::new(sys_tool("dmsetup"))
        .env("PATH", SANITIZED_PATH)
        .args(["info", name])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn dm_remove_retry(name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    for _ in 0..100 {
        if !dm_device_exists(name) {
            return true;
        }
        dm_ignore(&["remove", "-f", name]);
        if !dm_device_exists(name) {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    !dm_device_exists(name)
}

fn destroy_backend(cfg: &Config, dir: &Path, m: Option<&Manifest>) {
    let tag = home_tag(&cfg.home);
    let names: Vec<String> = match m {
        Some(m) => {
            let mut v = Vec::new();
            if !m.active_dev.is_empty() {
                v.push(m.active_dev.clone());
            }
            // active_dev is "ra<tag>"; derive base device name from the same strong tag.
            v.push(format!("rz{}", tag));
            if !m.dm_pool.is_empty() {
                v.push(m.dm_pool.clone());
            }
            v
        }
        None => vec![format!("ra{}", tag), format!("rz{}", tag), format!("recluse{}", tag)],
    };
    // A just-killed Firecracker can release its block device a moment after
    // exit is visible; retry until every mapping is really gone instead of
    // leaving an orphaned active device behind.
    for _ in 0..100 {
        let mut any = false;
        for n in &names {
            if !n.is_empty() && dm_device_exists(n) {
                any = true;
                dm_ignore(&["remove", "-f", n]);
            }
        }
        if !any || !names.iter().any(|n| !n.is_empty() && dm_device_exists(n)) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mut loops: Vec<String> = Vec::new();
    if let Some(m) = m {
        if !m.loop_data.is_empty() {
            loops.push(m.loop_data.clone());
        }
        if !m.loop_meta.is_empty() {
            loops.push(m.loop_meta.clone());
        }
    }
    for f in ["recluse-data.img", "recluse-meta.img"] {
        let path = dir.join(f);
        if let Ok(out) = Command::new(sys_tool("losetup"))
            .env("PATH", SANITIZED_PATH)
            .args(["-j", &path.to_string_lossy()])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if let Some(dev) = line.split(':').next() {
                        let d = dev.trim();
                        if !d.is_empty() && !loops.iter().any(|x| x == d) {
                            loops.push(d.to_string());
                        }
                    }
                }
            }
        }
    }
    for l in loops {
        if !l.is_empty() {
            let _ = Command::new(sys_tool("losetup"))
                .env("PATH", SANITIZED_PATH)
                .args(["-d", &l])
                .output();
        }
    }
}

// ---------------------------------------------------------------------------
// Firecracker API
// ---------------------------------------------------------------------------

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn fc_request(
    sock: &Path,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> R<(u16, String)> {
    let mut stream = UnixStream::connect(sock)
        .map_err(|e| format!("connect {}: {}", sock.display(), e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let payload = body.unwrap_or("");
    let req = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        method,
        path,
        payload.len(),
        payload
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Firecracker request write failed: {}", e))?;
    let _ = stream.flush();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut header_end: Option<usize> = None;
    let mut content_len: Option<usize> = None;
    let mut status_code: Option<u16> = None;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = find_header_end(&buf) {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        status_code = head
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .and_then(|s| s.parse::<u16>().ok());
                        for line in head.lines() {
                            let lower = line.to_ascii_lowercase();
                            if lower.starts_with("content-length:") {
                                content_len = line[15..].trim().parse::<usize>().ok();
                            }
                        }
                    }
                }
                if let Some(h) = header_end {
                    // Responses without a body (204/304) end at the headers; do
                    // not wait for the server to close the connection.
                    if let Some(sc) = status_code {
                        if sc == 204 || sc == 304 {
                            break;
                        }
                    }
                    if let Some(cl) = content_len {
                        if buf.len() >= h + cl {
                            break;
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if header_end.is_some() {
                    break;
                }
                return Err(format!("Firecracker {} {} read failed: {}", method, path, e));
            }
        }
    }
    let pos = find_header_end(&buf)
        .ok_or_else(|| format!("malformed HTTP response from Firecracker for {} {}", method, path))?;
    let head = String::from_utf8_lossy(&buf[..pos]);
    let status = status_code.ok_or_else(|| {
        format!(
            "bad HTTP status line from Firecracker: {}",
            head.lines().next().unwrap_or("")
        )
    })?;
    let h = pos + 4;
    let body_bytes: &[u8] = match content_len {
        Some(cl) => &buf[h..std::cmp::min(buf.len(), h + cl)],
        None => &buf[h..],
    };
    Ok((status, String::from_utf8_lossy(body_bytes).into_owned()))
}

fn fc_call(sock: &Path, method: &str, path: &str, body: Option<&str>) -> R<String> {
    let (status, resp) = fc_request(sock, method, path, body, Duration::from_secs(30))?;
    if status >= 300 {
        let msg = extract_fault_message(&resp).unwrap_or_else(|| resp.clone());
        return Err(format!(
            "Firecracker {} {} -> HTTP {}: {}",
            method,
            path,
            status,
            msg.trim()
        ));
    }
    Ok(resp)
}

fn fc_wait_ready(sock: &Path, timeout: Duration) -> R<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match fc_request(sock, "GET", "/", None, Duration::from_millis(500)) {
            Ok((status, _)) if status < 300 => return Ok(()),
            _ => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Firecracker API socket {} did not become ready",
                        sock.display()
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn fc_pause(sock: &Path) -> R<()> {
    fc_call(sock, "PATCH", "/vm", Some(r#"{"state":"Paused"}"#))?;
    Ok(())
}

fn fc_resume(sock: &Path) -> R<()> {
    fc_call(sock, "PATCH", "/vm", Some(r#"{"state":"Resumed"}"#))?;
    Ok(())
}

fn fc_snapshot_create(sock: &Path, kind: &str, vmstate: &Path, mem: &Path) -> R<()> {
    let body = format!(
        r#"{{"snapshot_type":"{}","snapshot_path":"{}","mem_file_path":"{}","sync_snapshot_files":false}}"#,
        kind,
        json_escape(ps(&jail_path(sock, vmstate)?)?),
        json_escape(ps(&jail_path(sock, mem)?)?)
    );
    fc_call(sock, "PUT", "/snapshot/create", Some(&body))?;
    Ok(())
}

fn fc_snapshot_load(
    sock: &Path,
    vmstate: &Path,
    mem: &Path,
    active_dev_path: &Path,
    vsock: &Path,
) -> R<()> {
    let body = format!(
        r#"{{"snapshot_path":"{}","mem_backend":{{"backend_type":"File","backend_path":"{}"}},"track_dirty_pages":true,"resume_vm":true,"clock_realtime":true,"drive_overrides":[{{"drive_id":"rootfs","path_on_host":"{}"}}],"vsock_override":{{"uds_path":"{}"}}}}"#,
        json_escape(ps(&jail_path(sock, vmstate)?)?),
        json_escape(ps(&jail_path(sock, mem)?)?),
        json_escape(ps(active_dev_path)?),
        json_escape(ps(&jail_path(sock, vsock)?)?)
    );
    fc_call(sock, "PUT", "/snapshot/load", Some(&body))?;
    Ok(())
}

const JAIL_UID: u32 = 30001;
const JAIL_GID: u32 = 30001;
const CG_PARENT: &str = "recluse";

fn jail_id(cfg: &Config) -> String {
    format!("sb-{}", &home_tag(&cfg.home)[..12])
}

fn jail_root(cfg: &Config, dir: &Path) -> PathBuf {
    dir.join("jail/firecracker").join(jail_id(cfg)).join("root")
}

fn fc_matches(cfg: &Config, pid: i32, start: u64) -> bool {
    pid_matches(pid, start, None)
        && proc_exe(pid).as_deref() == Some(Path::new("/firecracker"))
        && match (
            fs::metadata(format!("/proc/{}/root/firecracker.pid", pid)),
            fs::metadata(jail_root(cfg, &cfg.sandbox_dir).join("firecracker.pid")),
        ) {
            (Ok(actual), Ok(expected)) => {
                actual.is_file() && actual.dev() == expected.dev() && actual.ino() == expected.ino()
            }
            _ => false,
        }
}

fn kill_fc(cfg: &Config, pid: i32, start: u64) -> bool {
    fc_matches(cfg, pid, start) && kill_verified(pid, start, None)
}

fn jail_path(sock: &Path, path: &Path) -> R<PathBuf> {
    let dir = sock.parent().and_then(Path::parent).ok_or("invalid socket path")?;
    for name in ["vm", "cp", "base"] {
        if let Ok(rest) = path.strip_prefix(dir.join(name)) {
            return Ok(Path::new("/").join(name).join(rest));
        }
    }
    Err(format!("not a jailed path: {}", path.display()))
}

fn jail_owner(path: &Path, mode: u32) -> R<()> {
    std::os::unix::fs::chown(path, Some(JAIL_UID), Some(JAIL_GID))
        .map_err(|e| format!("chown {}: {}", path.display(), e))?;
    set_mode(path, mode)
}

fn cg_parent() -> PathBuf {
    Path::new("/sys/fs/cgroup").join(CG_PARENT)
}

fn setup_cgroup() -> R<()> {
    for dir in [PathBuf::from("/sys/fs/cgroup"), cg_parent()] {
        fs::create_dir_all(&dir).map_err(|e| format!("create {}: {}", dir.display(), e))?;
        let control = dir.join("cgroup.subtree_control");
        let enabled = fs::read_to_string(&control).map_err(|e| format!("read {}: {}", control.display(), e))?;
        let available = fs::read_to_string(dir.join("cgroup.controllers"))
            .map_err(|e| format!("read controllers in {}: {}", dir.display(), e))?;
        let mut missing = Vec::new();
        for name in ["cpu", "memory", "pids"] {
            if !available.split_whitespace().any(|c| c == name) {
                return Err(format!("{} controller unavailable in {}", name, dir.display()));
            }
            if !enabled.split_whitespace().any(|c| c == name) {
                missing.push(format!("+{}", name));
            }
        }
        if !missing.is_empty() {
            fs::write(&control, missing.join(" ")).map_err(|e| format!("write {}: {}", control.display(), e))?;
        }
    }
    Ok(())
}

struct GuestNet {
    tap: String,
    chain: String,
    gw: String,
    guest: String,
    mac: String,
}

fn guest_net(cfg: &Config) -> GuestNet {
    let tag = home_tag(&cfg.home);
    let hash = sha256(format!("recluse-net:{}", tag).as_bytes());
    let idx = u16::from_be_bytes([hash[0], hash[1]]) % 16384;
    let base = u32::from(std::net::Ipv4Addr::new(172, 31, 0, 0)) + u32::from(idx) * 4;
    let b = sha256(format!("recluse-mac:{}", tag).as_bytes());
    GuestNet {
        tap: format!("rt{}", &tag[..12]),
        chain: format!("RECLUSE-{}", &tag[..8]),
        gw: std::net::Ipv4Addr::from(base + 1).to_string(),
        guest: std::net::Ipv4Addr::from(base + 2).to_string(),
        mac: format!("06:00:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3]),
    }
}

fn net_cmd(tool: &str, args: &[&str]) -> R<()> {
    let out = Command::new(sys_tool(tool)).env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL", "C")
        .args(args).output().map_err(|e| format!("{}: {}", tool, e))?;
    if !out.status.success() {
        return Err(format!("{} {}: {}", tool, args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn firewall(args: &[&str]) -> R<()> {
    net_cmd("iptables", args)
}

fn net_cleanup(cfg: &Config, _dir: &Path) {
    let n = guest_net(cfg);
    for (hook, direction, target) in [
        ("FORWARD", "-i", n.chain.as_str()), ("FORWARD", "-o", n.chain.as_str()),
        ("INPUT", "-i", "DROP"), ("OUTPUT", "-o", "DROP"),
    ] {
        while firewall(&["-D", hook, direction, &n.tap, "-j", target]).is_ok() {}
    }
    let _ = firewall(&["-F", &n.chain]);
    let _ = firewall(&["-X", &n.chain]);
    while firewall(&["-t", "nat", "-D", "POSTROUTING", "-s", &n.guest, "-j", "MASQUERADE"]).is_ok() {}
    let _ = net_cmd("conntrack", &["-D", "-s", &n.guest]);
    let _ = net_cmd("ip", &["link", "del", &n.tap]);
}

// spawn_firecracker removes stale hooks and TAP via jail_cleanup before setup
// and repeats cleanup on any failure, including a partial firewall install.
fn net_setup(cfg: &Config, _dir: &Path) -> R<()> {
    let n = guest_net(cfg);
    let (tap, chain, guest) = (n.tap.as_str(), n.chain.as_str(), n.guest.as_str());
    net_cmd("ip", &["tuntap", "add", "dev", tap, "mode", "tap", "user", &JAIL_UID.to_string(), "group", &JAIL_GID.to_string()])?;
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", tap), "1");
    net_cmd("ip", &["link", "set", "dev", tap, "up"])?;
    net_cmd("ip", &["addr", "add", &format!("{}/30", n.gw), "dev", tap])?;
    let forward = "/proc/sys/net/ipv4/ip_forward";
    if fs::read_to_string(forward).unwrap_or_default().trim() != "1" {
        fs::write(forward, "1").map_err(|e| format!("enable {}: {}", forward, e))?;
    }
    if let Err(e) = firewall(&["-N", chain]) {
        if !e.contains("already exists") { return Err(e); }
    }
    firewall(&["-F", chain])?;
    firewall(&["-A", chain, "-i", tap, "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"])?;
    firewall(&["-A", chain, "-i", tap, "-s", guest, "-p", "tcp", "!", "--syn", "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP"])?;
    for range in [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    ] {
        firewall(&["-A", chain, "-i", tap, "-s", guest, "-d", range, "-j", "DROP"])?;
    }
    firewall(&["-A", chain, "-i", tap, "-s", guest, "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "ACCEPT"])?;
    for proto in ["udp", "tcp"] {
        firewall(&["-A", chain, "-i", tap, "-s", guest, "-p", proto, "--dport", "53", "-j", "ACCEPT"])?;
    }
    firewall(&["-A", chain, "-i", tap, "-j", "DROP"])?;
    firewall(&["-A", chain, "-o", tap, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])?;
    firewall(&["-A", chain, "-o", tap, "-j", "DROP"])?;
    firewall(&["-I", "INPUT", "1", "-i", tap, "-j", "DROP"])?;
    firewall(&["-I", "OUTPUT", "1", "-o", tap, "-j", "DROP"])?;
    firewall(&["-I", "FORWARD", "1", "-o", tap, "-j", chain])?;
    firewall(&["-I", "FORWARD", "1", "-i", tap, "-j", chain])?;
    firewall(&["-t", "nat", "-A", "POSTROUTING", "-s", guest, "-j", "MASQUERADE"])?;
    let _ = net_cmd("conntrack", &["-D", "-s", guest]);
    Ok(())
}

fn jail_cleanup(cfg: &Config, dir: &Path) -> R<()> {
    let root = jail_root(cfg, dir);
    // A populated cgroup cannot be removed. Fail closed before touching mounts.
    let cg = cg_parent().join(jail_id(cfg));
    for attempt in 0..20 {
        match fs::remove_dir(&cg) {
            Ok(()) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) if attempt < 19 && e.raw_os_error() == Some(16) => thread::sleep(Duration::from_millis(25)),
            Err(e) => return Err(format!("remove {}: {}", cg.display(), e)),
        }
    }
    net_cleanup(cfg, dir);
    let jail = dir.join("jail");
    if !jail.exists() { return Ok(()); }
    let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
    for name in ["vm", "cp", "base", "kernel"] {
        let target = root.join(name);
        if !target.exists() { continue; }
        let abs = fs::canonicalize(&target).map_err(|e| e.to_string())?;
        let escaped = ps(&abs)?.replace('\\', r"\134").replace(' ', r"\040")
            .replace('\t', r"\011").replace('\n', r"\012");
        if !mounts.lines().any(|l| l.split_whitespace().nth(4) == Some(escaped.as_str())) { continue; }
        let tool = sys_tool("umount");
        for attempt in 0..4 {
            if run_prog(&tool, &[ps(&abs)?]).is_ok() { break; }
            if attempt == 3 {
                run_prog(&tool, &["-l", ps(&abs)?])?;
            } else {
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
    fs::remove_dir_all(&jail).map_err(|e| format!("remove {}: {}", jail.display(), e))
}

fn prepare_jail(cfg: &Config, dir: &Path, dev: &Path) -> R<()> {
    setup_cgroup()?;
    make_private_dir(&dir.join("jail"))?;
    let root = jail_root(cfg, dir);
    for path in [&root, &root.join("dev"), &root.join("dev/mapper")] {
        make_private_dir(path)?;
        jail_owner(path, 0o700)?;
    }
    for name in ["vm", "cp", "base"] {
        let host = dir.join(name);
        let target = root.join(name);
        make_private_dir(&target)?;
        jail_owner(&target, 0o700)?;
        jail_owner(&host, 0o700)?;
        run_prog(&sys_tool("mount"), &["--bind", ps(&host)?, ps(&target)?])?;
    }
    let kernel = root.join("kernel");
    File::create(&kernel).map_err(|e| e.to_string())?;
    run_prog(&sys_tool("mount"), &["--bind", ps(&cfg.kernel())?, ps(&kernel)?])?;
    let node = root.join("dev/mapper").join(dev.file_name().ok_or("invalid active device")?);
    let rdev = fs::metadata(dev).map_err(|e| format!("stat {}: {}", dev.display(), e))?.rdev();
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
    let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
    let _ = fs::remove_file(&node);
    run_prog(&sys_tool("mknod"), &[ps(&node)?, "b", &major.to_string(), &minor.to_string()])?;
    jail_owner(&node, 0o600)
}

fn spawn_firecracker(cfg: &Config, dir: &Path, dev: &Path, pid_marker: Option<&Path>) -> R<(PathBuf, PathBuf, i32, u64)> {
    jail_cleanup(cfg, dir)?;
    let result = prepare_jail(cfg, dir, dev)
        .and_then(|_| net_setup(cfg, dir))
        .and_then(|_| launch_jailer(cfg, dir, pid_marker));
    if result.is_err() { jail_cleanup(cfg, dir)?; }
    result
}

fn launch_jailer(cfg: &Config, dir: &Path, pid_marker: Option<&Path>) -> R<(PathBuf, PathBuf, i32, u64)> {
    let vm_dir = dir.join("vm");
    make_private_dir(&vm_dir)?;
    let sock = vm_dir.join("fc.sock");
    let vsock = vm_dir.join("vsock.sock");
    let _ = fs::remove_file(&sock);
    let _ = fs::remove_file(&vsock);
    let fc_log = vm_dir.join("fc.log");
    let console = vm_dir.join("console.log");
    let logf = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&fc_log)
        .map_err(|e| format!("open {}: {}", fc_log.display(), e))?;
    jail_owner(&fc_log, 0o600)?;

    // Keep the host path visible in argv, but resolve it via /vm after chroot.
    let mut mirror = jail_root(cfg, dir);
    let relative = dir.strip_prefix("/").map_err(|e| format!("sandbox path: {}", e))?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(format!("invalid sandbox path: {}", dir.display()));
        };
        mirror.push(name);
        match fs::create_dir(&mirror) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists
                && mirror.symlink_metadata().map_or(false, |m| m.is_dir()) => (),
            Err(e) => return Err(format!("create {}: {}", mirror.display(), e)),
        }
        jail_owner(&mirror, 0o700)?;
    }
    let link = mirror.join("vm");
    if fs::read_link(&link).as_deref().ok() != Some(Path::new("/vm")) {
        std::os::unix::fs::symlink("/vm", &link)
            .map_err(|e| format!("symlink {}: {}", link.display(), e))?;
    }

    // Serial console output is discarded (0-byte cap): a guest that writes to
    // /dev/ttyS0 cannot grow host disk, and no host pipe can close under the VM.
    let _ = File::create(&console).map_err(|e| format!("open {}: {}", console.display(), e))?;
    let _ = set_mode(&console, 0o600);
    let mut cmd = Command::new(cfg.jailer_bin());
    cmd.env("PATH", SANITIZED_PATH)
        .env_remove("LD_PRELOAD")
        .env_remove("LD_LIBRARY_PATH")
        .arg("--id").arg(jail_id(cfg))
        .arg("--exec-file").arg(cfg.fc_bin())
        .arg("--uid").arg(JAIL_UID.to_string())
        .arg("--gid").arg(JAIL_GID.to_string())
        .arg("--chroot-base-dir").arg(dir.join("jail"))
        .args(["--cgroup-version", "2", "--parent-cgroup", CG_PARENT])
        .args(["--cgroup", "memory.max=805306368", "--cgroup", "pids.max=256"])
        .args(["--cgroup", "cpu.max=200000 100000", "--"])
        .arg("--api-sock")
        .arg("/vm/fc.sock")
        .arg("--log-path")
        .arg(&fc_log)
        .arg("--level")
        .arg("Warning")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(logf));
    unsafe {
        cmd.pre_exec(|| {
            if setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot start Firecracker ({}): {}", cfg.jailer_bin().display(), e))?;
    let pid = child.id() as i32;
    let start = proc_starttime(pid).unwrap_or(0);
    if let Some(marker) = pid_marker {
        if let Err(e) = write_pidfile(marker, pid) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    }

    if let Err(e) = fc_wait_ready(&sock, Duration::from_secs(10)) {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(marker) = pid_marker {
            let _ = fs::remove_file(marker);
        }
        return Err(e);
    }
    for p in [&sock, &vsock, &console, &fc_log] {
        if p.exists() {
            let _ = set_mode(p, 0o600);
        }
    }
    Ok((sock, vsock, pid, start))
}

// ---------------------------------------------------------------------------
// Guest vsock client
// ---------------------------------------------------------------------------

fn read_line_bounded(
    reader: &mut BufReader<UnixStream>,
    max: usize,
    deadline: Option<Instant>,
    what: &str,
) -> R<Option<String>> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if let Some(d) = deadline {
            let now = Instant::now();
            if now >= d {
                return Err(format!("{}: timed out waiting for guest", what));
            }
            let rem = std::cmp::min(d - now, Duration::from_millis(500));
            let _ = reader.get_ref().set_read_timeout(Some(rem));
        }
        let (found, chunk_len) = {
            let avail = match reader.fill_buf() {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if let Some(d) = deadline {
                        if Instant::now() < d {
                            continue;
                        }
                    }
                    return Err(format!("{}: timed out waiting for guest", what));
                }
                Err(e) => return Err(format!("{}: read failed: {}", what, e)),
            };
            if avail.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
            }
            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                if buf.len() + pos + 1 > max {
                    return Err(format!("{}: reply from guest exceeded {} bytes", what, max));
                }
                buf.extend_from_slice(&avail[..=pos]);
                (true, pos + 1)
            } else {
                let n = avail.len();
                if buf.len() + n > max {
                    return Err(format!("{}: reply from guest exceeded {} bytes", what, max));
                }
                buf.extend_from_slice(avail);
                (false, n)
            }
        };
        reader.consume(chunk_len);
        if found {
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
    }
}

fn guest_open(vsock: &Path, deadline: Instant) -> R<BufReader<UnixStream>> {
    let mut last;
    loop {
        match UnixStream::connect(vsock) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let mut reader = BufReader::new(stream);
                let handshake = {
                    let w = reader.get_mut();
                    w.write_all(format!("CONNECT {}\n", GUEST_PORT).as_bytes())
                        .and_then(|_| w.flush())
                };
                if let Err(e) = handshake {
                    last = format!("vsock handshake write: {}", e);
                } else {
                    let hs_deadline = std::cmp::min(deadline, Instant::now() + Duration::from_secs(2));
                    match read_line_bounded(&mut reader, 64, Some(hs_deadline), "vsock handshake") {
                        Ok(Some(ack)) if ack.starts_with("OK") => return Ok(reader),
                        Ok(Some(ack)) => last = format!("vsock handshake rejected: {}", ack.trim()),
                        Ok(None) => last = "vsock handshake closed".into(),
                        Err(e) => last = e,
                    }
                }
            }
            Err(e) => last = format!("connect {}: {}", vsock.display(), e),
        }
        if Instant::now() >= deadline {
            return Err(last);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn guest_ping(vsock: &Path, timeout: Duration) -> R<()> {
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    while Instant::now() < deadline {
        match guest_open(vsock, std::cmp::min(deadline, Instant::now() + Duration::from_millis(500))) {
            Ok(mut reader) => {
                let send = {
                    let w = reader.get_mut();
                    w.write_all(b"PING\n").and_then(|_| w.flush())
                };
                if let Err(e) = send {
                    last = format!("ping write: {}", e);
                } else {
                    let pd = std::cmp::min(deadline, Instant::now() + Duration::from_secs(2));
                    match read_line_bounded(&mut reader, 64, Some(pd), "ping") {
                        Ok(Some(line)) if line.trim() == "PONG" => return Ok(()),
                        Ok(Some(line)) => last = format!("ping reply: {}", line.trim()),
                        Ok(None) => last = "ping reply: connection closed".into(),
                        Err(e) => last = e,
                    }
                }
            }
            Err(e) => last = e,
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("guest agent unreachable: {}", last))
}

fn guest_run(vsock: &Path, cmd: &str, timeout: Duration) -> R<(i32, String)> {
    let deadline = Instant::now() + timeout;
    let mut reader = guest_open(vsock, std::cmp::min(deadline, Instant::now() + Duration::from_secs(15)))?;
    let req = format!("RUN {}\n", b64_encode(cmd.as_bytes()));
    {
        let w = reader.get_mut();
        w.write_all(req.as_bytes())
            .and_then(|_| w.flush())
            .map_err(|e| format!("send command to guest: {}", e))?;
    }
    let line = match read_line_bounded(&mut reader, MAX_GUEST_LINE, Some(deadline), "guest command")? {
        Some(l) => l,
        None => return Err("guest closed the connection without a reply".into()),
    };
    let line = line.trim_end_matches(&['\r', '\n'][..]);
    if let Some(rest) = line.strip_prefix("RC ") {
        let mut it = rest.splitn(2, ' ');
        let rc = it
            .next()
            .unwrap_or("")
            .parse::<i32>()
            .map_err(|_| format!("bad exit code from guest: {}", rest))?;
        let data = b64_decode(it.next().unwrap_or(""))?;
        Ok((rc, String::from_utf8_lossy(&data).into_owned()))
    } else if let Some(rest) = line.strip_prefix("ERR ") {
        let data = b64_decode(rest)?;
        Err(format!("guest agent error: {}", String::from_utf8_lossy(&data)))
    } else {
        let preview: String = line.chars().take(200).collect();
        Err(format!("unexpected guest reply: {}", preview))
    }
}

// ---------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------

fn fc_running(cfg: &Config, m: &Manifest) -> bool {
    fc_matches(cfg, m.fc_pid, m.fc_start)
}

fn cleanup_orphan_cp_dirs(dir: &Path, m: &Manifest) {
    let keep: Vec<String> = m.cps.iter().map(|c| format!("{:06}", c.id)).collect();
    if let Ok(rd) = fs::read_dir(dir.join("cp")) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.parse::<u64>().is_ok() && !keep.contains(&name) {
                let _ = fs::remove_dir_all(ent.path());
            }
        }
    }
}

fn recover(cfg: &Config, dir: &Path) -> R<(Manifest, Vec<String>)> {
    let _ml = flock_file(&dir.join("manifest.lock"), false)?;
    let mut m = load_manifest(dir)?;
    let mut notes = Vec::new();

    // An undo that was killed/failed before committing its manifest: remove the
    // candidate VM, unmap whatever active device is present, and delete the
    // reserved thin snapshot. The committed checkpoints and old active thin
    // volume are still intact, so `recluse undo` can be retried.
    if m.restore_tid != 0 {
        let rt = m.restore_tid;
        if let Some((pid, start)) = read_pidfile(&dir.join("restore.pid")) {
            kill_fc(cfg, pid, start);
        }
        if !fc_running(cfg, &m) { jail_cleanup(cfg, dir)?; }
        dm_remove_retry(&m.active_dev);
        dm_ignore(&["message", &m.dm_pool, "0", &format!("delete {}", rt)]);
        m.restore_tid = 0;
        let _ = fs::remove_file(dir.join("restore.pid"));
        let _ = fs::remove_file(dir.join("base").join("base.mem.new"));
        let _ = fs::remove_file(dir.join("base").join("base.vmstate.new"));
        save_manifest(dir, &m)?;
        notes.push(
            "recovered an interrupted undo: candidate VM and device cleaned up, checkpoints intact".into(),
        );
    } else if dir.join("restore.pid").exists() {
        // Undo committed its manifest; keep the committed VM, drop any stale
        // marker or unrelated candidate process.
        if let Some((pid, start)) = read_pidfile(&dir.join("restore.pid")) {
            if !(pid == m.fc_pid && fc_matches(cfg, pid, start)) {
                if kill_fc(cfg, pid, start) && !fc_running(cfg, &m) {
                    jail_cleanup(cfg, dir)?;
                }
            }
        }
        let _ = fs::remove_file(dir.join("restore.pid"));
    }

    if m.txn_id != 0 {
        let id = m.txn_id;
        let tid = m.txn_tid;
        let cdir = cp_dir(dir, id);
        let _ = fs::remove_dir_all(&cdir);
        if tid != 0 {
            dm_ignore(&["message", &m.dm_pool, "0", &format!("delete {}", tid)]);
        }
        if fc_running(cfg, &m) {
            let sock = dir.join("vm").join("fc.sock");
            // Resume if the interrupted process left the guest paused.
            let _ = fc_call(&sock, "PATCH", "/vm", Some(r#"{"state":"Resumed"}"#));
        }
        // Firecracker's Diff snapshot clears the dirty-page bitmap once it
        // succeeds, so an interrupted checkpoint may have consumed dirty pages
        // without committing them. Force the next checkpoint to be a Full one.
        m.txn_id = 0;
        m.txn_tid = 0;
        m.force_full = true;
        save_manifest(dir, &m)?;
        notes.push(format!(
            "recovered an interrupted checkpoint: partial checkpoint {} discarded, sandbox left at its previous state",
            id
        ));
    }
    if !m.pending_delete.is_empty() {
        let tids = m.pending_delete.clone();
        for tid in tids {
            dm_ignore(&["message", &m.dm_pool, "0", &format!("delete {}", tid)]);
        }
        m.pending_delete.clear();
        save_manifest(dir, &m)?;
    }
    cleanup_orphan_cp_dirs(dir, &m);
    // Temp cumulative images (`mem.cum.tmp`) belong to whichever finalizer is
    // running; finalize_one removes its own temp file before starting and on
    // failure, so recovery must not touch them while a merge may be in flight.
    Ok((m, notes))
}

// ---------------------------------------------------------------------------
// Finalizer (detached background merge of a diff snapshot into a cumulative
// memory image)
// ---------------------------------------------------------------------------

fn log_finalize(log: &Path, msg: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log) {
        let _ = writeln!(f, "{} {}", now_unix_ms(), msg);
    }
}

fn spawn_finalizer(cfg: &Config, dir: &Path) -> R<()> {
    let exe = env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
    let token = with_manifest(dir, |m| {
        if m.token.is_empty() {
            m.token = random_hex(16);
        }
        Ok(m.token.clone())
    })?;
    let log_path = dir.join("finalize.log");
    let logf = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("open {}: {}", log_path.display(), e))?;
    let _ = set_mode(&log_path, 0o600);
    let logf2 = logf
        .try_clone()
        .map_err(|e| format!("clone log fd: {}", e))?;
    let dir_arg = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut cmd = Command::new(exe);
    cmd.arg("__finalize")
        .arg(&dir_arg)
        .env("RECLUSE_FINALIZER_TOKEN", token)
        .env("PATH", SANITIZED_PATH)
        .env("RECLUSE_HOME", &cfg.home)
        .env("RECLUSE_ASSETS", &cfg.assets)
        .stdin(Stdio::null())
        .stdout(Stdio::from(logf))
        .stderr(Stdio::from(logf2));
    unsafe {
        cmd.pre_exec(|| {
            if setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("cannot start finalizer: {}", e))?;
    drop(child);
    // finalize.pid is written only by the worker that actually holds
    // finalize.lock, so overlapping spawns cannot overwrite the active pid.
    Ok(())
}

fn mark_failed(dir: &Path, id: u64, err: &str, log: &Path) -> R<()> {
    with_manifest(dir, |m| {
        if let Some(c) = m.cps.iter_mut().find(|c| c.id == id) {
            c.status = "failed".into();
            c.error = err.to_string();
        }
        Ok(())
    })?;
    log_finalize(log, &format!("fail cp {} {}", id, err.replace('\n', " ")));
    Ok(())
}

fn finalize_one(cfg: &Config, dir: &Path, _m: &Manifest, cp: &Cp, log: &Path) -> R<()> {
    if env::var("RECLUSE_TEST_HOOK").ok().as_deref() == Some("finalize_sleep") {
        let ms = env::var("RECLUSE_TEST_HOOK_SLEEP_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(2000);
        thread::sleep(Duration::from_millis(ms));
    }
    let id = cp.id;
    let cdir = cp_dir(dir, id);
    let diff = cp_diff(dir, id);
    let cum = cp_cum(dir, id);
    if cp.full {
        // A Full snapshot is already a complete cumulative memory image. If a
        // previous attempt renamed mem.diff -> mem.cum and then crashed or ran
        // out of space before the manifest commit, finish from mem.cum instead
        // of treating the missing diff as a permanently broken checkpoint.
        let t0 = Instant::now();
        log_finalize(log, &format!("start cp {} full", id));
        if diff.exists() {
            if let Ok(f) = File::open(&diff) {
                f.sync_all()
                    .map_err(|e| format!("sync full memory snapshot: {}", e))?;
            }
            fs::rename(&diff, &cum)
                .map_err(|e| format!("commit full memory snapshot: {}", e))?;
        } else if cum.exists() {
            if let Ok(f) = File::open(&cum) {
                f.sync_all()
                    .map_err(|e| format!("sync full memory snapshot: {}", e))?;
            }
        } else {
            return Err(format!("snapshot file {} is missing", diff.display()));
        }
        let cum_bytes = data_bytes(&cum);
        with_manifest(dir, |m| {
            if let Some(c) = m.cps.iter_mut().find(|c| c.id == id) {
                c.status = "ready".into();
                c.error.clear();
                c.cum_bytes = cum_bytes;
            }
            Ok(())
        })?;
        log_finalize(
            log,
            &format!("done cp {} {:.1}ms {}bytes full", id, elapsed_ms(t0), cum_bytes),
        );
        return Ok(());
    }
    if !diff.exists() {
        return Err(format!("snapshot file {} is missing", diff.display()));
    }
    let src = if cp.prev == "base" {
        dir.join("base").join("base.mem")
    } else {
        let prev_id = cp
            .prev
            .parse::<u64>()
            .map_err(|_| format!("checkpoint {}: bad prev reference '{}'", id, cp.prev))?;
        cp_cum(dir, prev_id)
    };
    if !src.exists() {
        return Err(format!("base memory image {} is missing", src.display()));
    }
    let tmp = cdir.join("mem.cum.tmp");
    let _ = fs::remove_file(&tmp);
    log_finalize(log, &format!("start cp {} prev {}", id, cp.prev));
    let t0 = Instant::now();
    let work = (|| -> R<()> {
        run_prog(
            &sys_tool("cp"),
            &[
                "--sparse=always",
                "--reflink=never",
                ps(&src)?,
                ps(&tmp)?,
            ],
        )?;
        run_prog(
            &cfg.editor_bin(),
            &[
                "edit-memory",
                "rebase",
                "--memory-path",
                ps(&tmp)?,
                "--diff-path",
                ps(&diff)?,
            ],
        )?;
        if let Ok(f) = File::open(&tmp) {
            f.sync_all()
                .map_err(|e| format!("sync cumulative memory image: {}", e))?;
        }
        jail_owner(&tmp, 0o600)?;
        fs::rename(&tmp, &cum)
            .map_err(|e| format!("commit cumulative memory image: {}", e))?;
        Ok(())
    })();
    if let Err(e) = work {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let cum_bytes = data_bytes(&cum);
    with_manifest(dir, |m| {
        if let Some(c) = m.cps.iter_mut().find(|c| c.id == id) {
            c.status = "ready".into();
            c.error.clear();
            c.cum_bytes = cum_bytes;
        }
        Ok(())
    })?;
    let _ = fs::remove_file(&diff);
    log_finalize(
        log,
        &format!("done cp {} {:.1}ms {}bytes", id, elapsed_ms(t0), cum_bytes),
    );
    Ok(())
}

fn cmd_finalize(cfg: &Config, dir: &Path) -> R<()> {
    let expected = fs::canonicalize(&cfg.sandbox_dir).unwrap_or_else(|_| cfg.sandbox_dir.clone());
    let actual = fs::canonicalize(dir)
        .map_err(|_| "recluse __finalize is internal and only runs for a sandbox".to_string())?;
    if actual != expected || !manifest_path(&actual).exists() {
        return Err("recluse __finalize is internal and only runs for a sandbox".into());
    }
    let m0 = load_manifest(&actual)?;
    let token_ok = match env::var("RECLUSE_FINALIZER_TOKEN") {
        Ok(t) => !m0.token.is_empty() && t == m0.token,
        Err(_) => false,
    };
    if !token_ok {
        return Err("recluse __finalize is internal and only runs for a sandbox".into());
    }
    cfg.validate_assets()?;
    // Blocking flock: a worker spawned while another merge is running waits
    // for it and then re-reads the manifest, so a pending checkpoint can never
    // be missed because its worker exited early.
    let _lock = flock_file(&actual.join("finalize.lock"), false)?;
    if !manifest_path(&actual).exists() {
        return Ok(());
    }
    let own_pid = std::process::id() as i32;
    let _ = write_pidfile(&actual.join("finalize.pid"), own_pid);
    let log = actual.join("finalize.log");
    let res = finalize_loop(cfg, &actual, &log);
    let pid_path = actual.join("finalize.pid");
    if let Some((pid, _)) = read_pidfile(&pid_path) {
        if pid == own_pid {
            let _ = fs::remove_file(&pid_path);
        }
    }
    res
}

fn finalize_loop(cfg: &Config, dir: &Path, log: &Path) -> R<()> {
    loop {
        let m = load_manifest(dir)?;
        let next = match m.cps.iter().find(|c| c.status != "ready") {
            Some(c) => c.clone(),
            None => break,
        };
        // If the earliest unfinished checkpoint failed, mark every later
        // pending one as blocked too. The background worker never retries a
        // failed checkpoint; `recluse undo` retries them explicitly.
        if next.status == "failed" {
            let blocked: Vec<u64> = m
                .cps
                .iter()
                .skip_while(|c| c.id != next.id)
                .skip(1)
                .filter(|c| c.status == "pending")
                .map(|c| c.id)
                .collect();
            for id in blocked {
                mark_failed(
                    dir,
                    id,
                    &format!("blocked: checkpoint {} failed to finalize", next.id),
                    log,
                )?;
            }
            break;
        }
        if let Err(e) = finalize_one(cfg, dir, &m, &next, log) {
            mark_failed(dir, next.id, &e, log)?;
        }
    }
    Ok(())
}

// Make sure every checkpoint up to and including `target_id` is ready,
// retrying failed finalizes synchronously. Caller must hold finalize.lock.
fn finalize_until_locked(cfg: &Config, dir: &Path, target_id: u64) -> R<()> {
    let log = dir.join("finalize.log");
    loop {
        let m = load_manifest(dir)?;
        let target_idx = m
            .cps
            .iter()
            .position(|c| c.id == target_id)
            .ok_or_else(|| format!("checkpoint {} is no longer in history", target_id))?;
        let pos = (0..=target_idx).find(|&i| m.cps[i].status != "ready");
        let Some(i) = pos else { return Ok(()); };
        let cp = m.cps[i].clone();
        if cp.status == "failed" {
            with_manifest(dir, |m| {
                if let Some(c) = m.cps.iter_mut().find(|c| c.id == cp.id) {
                    c.status = "pending".into();
                    c.error.clear();
                }
                Ok(())
            })?;
        }
        if let Err(e) = finalize_one(cfg, dir, &m, &cp, &log) {
            let _ = mark_failed(dir, cp.id, &e, &log);
            return Err(format!(
                "checkpoint {} could not be finalized: {}; nothing was changed",
                cp.id, e
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

fn cleanup_create_failure(cfg: &Config, dir: &Path) {
    // Never touch a committed sandbox: if the manifest exists, the create
    // succeeded (or another create won) and owns this directory and devices.
    if manifest_path(dir).exists() {
        return;
    }
    if let Some((pid, start)) = read_pidfile(&dir.join("create.pid")) {
        kill_fc(cfg, pid, start);
    }
    if jail_cleanup(cfg, dir).is_err() { return; }
    destroy_backend(cfg, dir, None);
    let _ = fs::remove_dir_all(dir);
}

fn cmd_create(cfg: &Config) -> R<()> {
    let t_all = Instant::now();
    let dir = cfg.sandbox_dir.clone();
    // Serialise create/rm/run/undo through a lock that lives outside the
    // sandbox directory (never unlinked while a waiter may hold it).
    let _sandbox_lock = cfg.lock_sandbox()?;
    if manifest_path(&dir).exists() {
        return Err("sandbox 'default' already exists; run `recluse rm` first".into());
    }
    cfg.validate_assets()?;
    make_private_dir(&dir)?;
    make_private_dir(&dir.join("cp"))?;
    make_private_dir(&dir.join("vm"))?;
    make_private_dir(&dir.join("base"))?;
    // Clear leftovers from a previously failed create for this same sandbox.
    if let Some((pid, start)) = read_pidfile(&dir.join("create.pid")) {
        kill_fc(cfg, pid, start);
    }
    jail_cleanup(cfg, &dir)?;
    destroy_backend(cfg, &dir, None);

    let res = create_inner(cfg, &dir);
    if let Err(e) = res {
        cleanup_create_failure(cfg, &dir);
        return Err(format!("create failed: {}", e));
    }
    println!(
        "recluse: created sandbox 'default' (512 MiB guest, 2 GiB disk) in {} ms",
        elapsed_ms(t_all) as u64
    );
    Ok(())
}

fn create_inner(cfg: &Config, dir: &Path) -> R<()> {
    let tag = home_tag(&cfg.home);
    let pool = format!("recluse{}", tag);
    let active = format!("ra{}", tag);
    let base_dev = format!("rz{}", tag);
    let data_img = dir.join("recluse-data.img");
    let meta_img = dir.join("recluse-meta.img");
    sparse_file(&data_img, THIN_POOL_SECTORS * 512)?;
    sparse_file(&meta_img, 256 * 1024 * 1024)?;
    let _ = set_mode(&data_img, 0o600);
    let _ = set_mode(&meta_img, 0o600);

    let loop_data = run_prog(&sys_tool("losetup"), &["--find", "--show", ps(&data_img)?])?
        .trim()
        .to_string();
    let loop_meta = run_prog(&sys_tool("losetup"), &["--find", "--show", ps(&meta_img)?])?
        .trim()
        .to_string();
    if loop_data.is_empty() || loop_meta.is_empty() {
        return Err("losetup did not return loop devices".into());
    }
    let table = format!(
        "0 {} thin-pool {} {} {} 1 1 error_if_no_space",
        THIN_POOL_SECTORS, loop_meta, loop_data, THIN_POOL_BLOCK_SECTORS
    );
    dm(&["create", &pool, "--table", &table])?;
    dm(&["message", &pool, "0", "create_thin 1"])?;
    let base_path = map_thin(&pool, &base_dev, 1)?;
    run_prog(
        &sys_tool("dd"),
        &[
            &format!("if={}", cfg.rootfs().display()),
            &format!("of={}", base_path.display()),
            "bs=4M",
            "conv=sparse",
            "status=none",
        ],
    )?;
    if !dm_remove_retry(&base_dev) {
        return Err(format!("cannot unmap base device {} (still busy)", base_dev));
    }
    dm(&["message", &pool, "0", "create_snap 2 1"])?;
    let dev_path = map_thin(&pool, &active, 2)?;

    let create_pid_path = dir.join("create.pid");
    let (sock, vsock, pid, start) = spawn_firecracker(cfg, dir, &dev_path, Some(&create_pid_path))?;

    let boot = (|| -> R<()> {
        fc_call(
            &sock,
            "PUT",
            "/machine-config",
            Some(&format!(
                r#"{{"vcpu_count":{},"mem_size_mib":{},"track_dirty_pages":true}}"#,
                GUEST_VCPUS, GUEST_MEM_MIB
            )),
        )?;
        let net = guest_net(cfg);
        fc_call(
            &sock,
            "PUT",
            "/boot-source",
            Some(&format!(
                r#"{{"kernel_image_path":"{}","boot_args":"console=ttyS0 reboot=k panic=1 pci=off ip={}::{}:255.255.255.252::eth0:off net.ifnames=0"}}"#,
                "/kernel", net.guest, net.gw
            )),
        )?;
        fc_call(
            &sock,
            "PUT",
            "/drives/rootfs",
            Some(&format!(
                r#"{{"drive_id":"rootfs","path_on_host":"{}","is_root_device":true,"is_read_only":false}}"#,
                json_escape(ps(&dev_path)?)
            )),
        )?;
        fc_call(
            &sock,
            "PUT",
            "/vsock",
            Some(&format!(
                r#"{{"guest_cid":3,"uds_path":"{}"}}"#,
                json_escape(ps(&jail_path(&sock, &vsock)?)?)
            )),
        )?;
        fc_call(&sock, "PUT", "/network-interfaces/eth0", Some(&format!(
            r#"{{"iface_id":"eth0","guest_mac":"{}","host_dev_name":"{}"}}"#,
            net.mac, net.tap
        )))?;
        fc_call(&sock, "PUT", "/actions", Some(r#"{"action_type":"InstanceStart"}"#))?;
        guest_ping(&vsock, Duration::from_secs(60))
            .map_err(|e| format!("guest agent did not become ready: {}", e))?;
        // Let boot-time services settle before the base snapshot.
        thread::sleep(Duration::from_millis(400));
        Ok(())
    })();
    if let Err(e) = boot {
        kill_fc(cfg, pid, start);
        return Err(e);
    }

    let base_mem_raw = dir.join("base").join("base.mem.raw");
    let base_mem = dir.join("base").join("base.mem");
    let base_vmstate = dir.join("base").join("base.vmstate");
    let _ = preflush_ms(&dev_path);
    fc_pause(&sock)?;
    let snap_res = fc_snapshot_create(&sock, "Full", &base_vmstate, &base_mem_raw);
    let resume_res = fc_resume(&sock);
    if let Err(e) = snap_res {
        if resume_res.is_err() {
            kill_fc(cfg, pid, start);
        }
        return Err(format!("base snapshot failed: {}", e));
    }
    resume_res?;
    run_prog(
        &sys_tool("cp"),
        &[
            "--sparse=always",
            "--reflink=never",
            ps(&base_mem_raw)?,
            ps(&base_mem)?,
        ],
    )?;
    let _ = fs::remove_file(&base_mem_raw);
    for p in [&base_mem, &base_vmstate] {
        if p.exists() {
            let _ = set_mode(p, 0o600);
        }
    }

    let used = dm_pool_used_blocks(&pool)?;
    let m = Manifest {
        next_id: 1,
        next_tid: 3,
        active_tid: 2,
        fc_pid: pid,
        fc_start: start,
        dm_pool: pool,
        active_dev: active,
        loop_data,
        loop_meta,
        chain_prev: "base".into(),
        dm_pool_used_blocks: used,
        last_restore_ms: 0.0,
        txn_id: 0,
        txn_tid: 0,
        force_full: false,
        restore_tid: 0,
        pending_delete: Vec::new(),
        token: random_hex(16),
        cps: Vec::new(),
    };
    {
        let _ml = flock_file(&dir.join("manifest.lock"), false)?;
        save_manifest(dir, &m)?;
    }
    let _ = fs::remove_file(&create_pid_path);
    Ok(())
}

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

fn checkpoint_now(cfg: &Config, dir: &Path, cmd: &str) -> R<()> {
    let (id, tid, pool, active_dev, active_tid, prev, used_before, force_full) = with_manifest(dir, |m| {
        if let Some(c) = m.cps.iter().find(|c| c.status == "failed") {
            return Err(format!(
                "cannot checkpoint: checkpoint {} failed to finalize ({}); free disk space if that is the cause, then run `recluse undo` to retry or `recluse rm`",
                c.id, c.error
            ));
        }
        let id = m.next_id;
        let tid = m.next_tid;
        m.next_id = id + 1;
        m.next_tid = tid + 1;
        m.txn_id = id;
        m.txn_tid = tid;
        Ok((
            id,
            tid,
            m.dm_pool.clone(),
            m.active_dev.clone(),
            m.active_tid,
            m.chain_prev.clone(),
            m.dm_pool_used_blocks,
            m.force_full,
        ))
    })?;

    let cdir = cp_dir(dir, id);
    let work = (|| -> R<(f64, u64, u64)> {
        fs::create_dir_all(&cdir).map_err(|e| format!("create {}: {}", cdir.display(), e))?;
        jail_owner(&cdir, 0o700)?;
        let dev_path = PathBuf::from(format!("/dev/mapper/{}", active_dev));
        let _ = preflush_ms(&dev_path);
        let sock = dir.join("vm").join("fc.sock");
        let vmstate_tmp = cdir.join("vmstate.tmp");
        let mem_tmp = cdir.join("mem.diff.tmp");
        let t0 = Instant::now();
        fc_pause(&sock)?;
        if env::var("RECLUSE_TEST_HOOK").ok().as_deref() == Some("checkpoint_pause") {
            let ms = env::var("RECLUSE_TEST_HOOK_SLEEP_MS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(2000);
            thread::sleep(Duration::from_millis(ms));
        }
        let kind = if force_full { "Full" } else { "Diff" };
        let snap_res = fc_snapshot_create(&sock, kind, &vmstate_tmp, &mem_tmp);
        if let Err(e) = snap_res {
            let _ = fc_resume(&sock);
            return Err(e);
        }
        // From here on Firecracker may have cleared its dirty-page bitmap. Any
        // failure or kill must force the next checkpoint to be a Full snapshot.
        if let Ok(hook) = env::var("RECLUSE_TEST_HOOK") {
            match hook.as_str() {
                "fail_after_snapshot" => {
                    let _ = fc_resume(&sock);
                    return Err("simulated failure after snapshot".into());
                }
                "sleep_after_snapshot" => {
                    let ms = env::var("RECLUSE_TEST_HOOK_SLEEP_MS")
                        .ok()
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(2000);
                    thread::sleep(Duration::from_millis(ms));
                    let _ = fc_resume(&sock);
                    return Err("simulated kill window after snapshot".into());
                }
                _ => {}
            }
        }
        let thin_res = dm(&[
            "message",
            &pool,
            "0",
            &format!("create_snap {} {}", tid, active_tid),
        ]);
        let resume_res = fc_resume(&sock);
        if let Err(e) = thin_res {
            return Err(e);
        }
        resume_res?;
        let pause_ms = elapsed_ms(t0);
        let mem_bytes = data_bytes(&mem_tmp) + data_bytes(&vmstate_tmp);
        let used_now = dm_pool_used_blocks(&pool)?;
        let disk_bytes = used_now
            .saturating_sub(used_before)
            .saturating_mul(THIN_BLOCK_BYTES);
        if mem_tmp.exists() {
            let _ = set_mode(&mem_tmp, 0o600);
        }
        if vmstate_tmp.exists() {
            let _ = set_mode(&vmstate_tmp, 0o600);
        }
        fs::rename(&vmstate_tmp, cp_vmstate(dir, id))
            .map_err(|e| format!("commit vmstate: {}", e))?;
        fs::rename(&mem_tmp, cp_diff(dir, id)).map_err(|e| format!("commit diff snapshot: {}", e))?;
        Ok((pause_ms, mem_bytes, disk_bytes))
    })();

    let committed = match work {
        Ok((pause_ms, mem_bytes, disk_bytes)) => {
            let created_ms = now_unix_ms();
            with_manifest(dir, |m| {
                if m.cps.iter().any(|c| c.id == id) {
                    return Err(format!("internal error: checkpoint {} already exists", id));
                }
                m.txn_id = 0;
                m.txn_tid = 0;
                m.force_full = false;
                m.cps.push(Cp {
                    id,
                    tid,
                    status: "pending".into(),
                    prev,
                    created_ms,
                    pause_ms,
                    mem_bytes,
                    disk_bytes,
                    cum_bytes: 0,
                    label: cmd.to_string(),
                    error: String::new(),
                    full: force_full,
                });
                m.chain_prev = id.to_string();
                m.dm_pool_used_blocks += disk_bytes / THIN_BLOCK_BYTES;
                Ok(())
            })
        }
        Err(e) => Err(e),
    };

    match committed {
        Ok(()) => {
            // Refresh pool usage from the driver as the authoritative value.
            if let Ok(used) = dm_pool_used_blocks(&pool) {
                let _ = with_manifest(dir, |m| {
                    m.dm_pool_used_blocks = used;
                    Ok(())
                });
            }
            spawn_finalizer(cfg, dir)?;
            Ok(())
        }
        Err(e) => {
            // Roll back this checkpoint attempt and leave the sandbox running.
            // Because the failed snapshot may have consumed Firecracker's dirty
            // pages, mark the chain for a Full snapshot next time.
            let fc_alive = load_manifest(dir)
                .map(|m| fc_running(cfg, &m))
                .unwrap_or(false);
            if fc_alive {
                let sock = dir.join("vm").join("fc.sock");
                let _ = fc_call(&sock, "PATCH", "/vm", Some(r#"{"state":"Resumed"}"#));
            }
            let _ = fs::remove_dir_all(&cdir);
            dm_ignore(&["message", &pool, "0", &format!("delete {}", tid)]);
            let _ = with_manifest(dir, |m| {
                m.txn_id = 0;
                m.txn_tid = 0;
                m.force_full = true;
                Ok(())
            });
            if fc_alive {
                Err(format!(
                    "checkpoint failed: {}; the command was not run, the sandbox is unchanged and still running",
                    e
                ))
            } else {
                Err(format!(
                    "checkpoint failed: {}; Firecracker is no longer running. The previous checkpoints are intact: run `recluse undo` to restore the last checkpoint, or `recluse rm`",
                    e
                ))
            }
        }
    }
}

fn cmd_run(cfg: &Config, cmd: &str) -> R<i32> {
    let dir = cfg.sandbox_dir.clone();
    let _sandbox_lock = cfg.lock_sandbox()?;
    if !manifest_path(&dir).exists() {
        return Err("no sandbox 'default'; run `recluse create` first".into());
    }
    cfg.validate_assets()?;
    let (m, notes) = recover(cfg, &dir)?;
    for n in notes {
        eprintln!("recluse: {}", n);
    }
    if !fc_running(cfg, &m) {
        return Err(format!(
            "sandbox VM is not running (Firecracker process {} exited); the committed checkpoints are intact: run `recluse undo` to restore the last checkpoint, or `recluse rm`",
            m.fc_pid
        ));
    }
    checkpoint_now(cfg, &dir, cmd)?;
    let vsock = dir.join("vm").join("vsock.sock");
    let timeout_secs = env::var("RECLUSE_RUN_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_RUN_TIMEOUT_SECS);
    let (rc, out) = guest_run(&vsock, cmd, Duration::from_secs(timeout_secs))?;
    print!("{}", out);
    let _ = io::stdout().flush();
    Ok(rc)
}

// ---------------------------------------------------------------------------
// history
// ---------------------------------------------------------------------------

fn cmd_history(cfg: &Config, json: bool) -> R<()> {
    let dir = cfg.sandbox_dir.clone();
    let _sandbox_lock = cfg.lock_sandbox()?;
    if !manifest_path(&dir).exists() {
        return Err("no sandbox 'default'; run `recluse create` first".into());
    }
    let m = load_manifest(&dir)?;
    let vm_running = fc_running(cfg, &m);
    if json {
        let mut s = String::new();
        s.push_str(&format!(
            "{{\"sandbox\":\"default\",\"vm_running\":{},\"txn_id\":{},\"last_restore_ms\":{:.3},\"checkpoints\":[",
            vm_running, m.txn_id, m.last_restore_ms
        ));
        for (i, c) in m.cps.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"id\":{},\"status\":\"{}\",\"label\":\"{}\",\"prev\":\"{}\",\"created_ms\":{},\"pause_ms\":{:.3},\"mem_bytes\":{},\"disk_bytes\":{},\"cum_bytes\":{},\"full\":{},\"error\":\"{}\"}}",
                c.id,
                json_escape(&c.status),
                json_escape(&c.label),
                json_escape(&c.prev),
                c.created_ms,
                c.pause_ms,
                c.mem_bytes,
                c.disk_bytes,
                c.cum_bytes,
                if c.full { "true" } else { "false" },
                json_escape(&c.error)
            ));
        }
        s.push_str("]}");
        println!("{}", s);
        return Ok(());
    }
    if m.cps.is_empty() {
        println!("no checkpoints yet (each `recluse run` saves one before the command)");
        return Ok(());
    }
    println!(
        "{:>3}  {:<10} {:>9} {:>9} {:>9} {:>9}  {:<24} {}",
        "#", "STATUS", "PAUSE_MS", "MEM_MB", "DISK_MB", "CUM_MB", "WHEN", "STATE BEFORE COMMAND"
    );
    for (i, c) in m.cps.iter().enumerate() {
        let when = {
            let secs = (c.created_ms / 1000) as i64;
            // HH:MM:SS UTC is enough for a local prototype
            let day = secs % 86400;
            format!("{:02}:{:02}:{:02}", day / 3600, (day % 3600) / 60, day % 60)
        };
        println!(
            "{:>3}  {:<10} {:>9.1} {:>9.2} {:>9.2} {:>9.2}  {:<24} {}",
            i + 1,
            c.status,
            c.pause_ms,
            c.mem_bytes as f64 / 1e6,
            c.disk_bytes as f64 / 1e6,
            c.cum_bytes as f64 / 1e6,
            when,
            sanitize_label(&c.label)
        );
        if c.status == "failed" {
            println!("     error: {}", sanitize_label(&c.error));
        }
    }
    if !vm_running {
        println!("warning: sandbox VM is not running; run `recluse undo` to restore a checkpoint or `recluse rm`");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// undo
// ---------------------------------------------------------------------------

fn restore_failure(e: String) -> String {
    format!(
        "undo failed during restore: {}; the saved checkpoints are intact — run `recluse undo` again to retry, or `recluse rm`",
        e
    )
}

fn cleanup_restore(
    cfg: &Config,
    dir: &Path,
    pool: &str,
    active: &str,
    new_tid: u64,
    new_pid: i32,
    new_start: u64,
) {
    if new_pid > 0 {
        kill_fc(cfg, new_pid, new_start);
    }
    let _ = jail_cleanup(cfg, dir);
    dm_remove_retry(active);
    if new_tid != 0 {
        dm_ignore(&["message", pool, "0", &format!("delete {}", new_tid)]);
    }
    let _ = fs::remove_file(dir.join("restore.pid"));
    let _ = fs::remove_file(dir.join("base").join("base.mem.new"));
    let _ = fs::remove_file(dir.join("base").join("base.vmstate.new"));
    if let Ok(m) = load_manifest(dir) {
        if m.restore_tid == new_tid {
            let _ = with_manifest(dir, |m| {
                m.restore_tid = 0;
                Ok(())
            });
        }
    }
}

fn cmd_undo(cfg: &Config, n: usize) -> R<()> {
    let dir = cfg.sandbox_dir.clone();
    let _sandbox_lock = cfg.lock_sandbox()?;
    if !manifest_path(&dir).exists() {
        return Err("no sandbox 'default'; run `recluse create` first".into());
    }
    cfg.validate_assets()?;
    let (m0, notes) = recover(cfg, &dir)?;
    for note in notes {
        eprintln!("recluse: {}", note);
    }
    if m0.cps.is_empty() {
        return Err("no checkpoints to undo".into());
    }
    if n == 0 {
        return Err("undo count must be at least 1".into());
    }
    if n > m0.cps.len() {
        return Err(format!(
            "cannot undo {}: only {} checkpoint(s) in history",
            n,
            m0.cps.len()
        ));
    }
    let target_idx = m0.cps.len() - n;
    let target_id = m0.cps[target_idx].id;

    // Hold the finalizer lock so no background merge races with restore or
    // the cleanup of dropped checkpoints.
    let _finalize_lock = flock_file(&dir.join("finalize.lock"), false)?;
    finalize_until_locked(cfg, &dir, target_id)?;

    let m = load_manifest(&dir)?;
    let target_idx = m
        .cps
        .iter()
        .position(|c| c.id == target_id)
        .ok_or_else(|| format!("checkpoint {} disappeared from history", target_id))?;
    let target = m.cps[target_idx].clone();
    if target.status != "ready" {
        return Err(format!(
            "checkpoint {} is not ready to restore (status {})",
            target.id, target.status
        ));
    }
    let vmstate_src = cp_vmstate(&dir, target.id);
    let mem_src = cp_cum(&dir, target.id);
    if !vmstate_src.exists() || !mem_src.exists() {
        return Err(format!(
            "checkpoint {} is incomplete (missing snapshot files); nothing was changed",
            target.id
        ));
    }

    let t0 = Instant::now();
    let pool = m.dm_pool.clone();
    let active = m.active_dev.clone();
    let old_active_tid = m.active_tid;
    let old_pid = m.fc_pid;
    let old_start = m.fc_start;
    let new_tid = m.next_tid;

    // Stop the old VM and replace the active disk with a snapshot of the target.
    kill_fc(cfg, old_pid, old_start);
    jail_cleanup(cfg, &dir).map_err(|e| restore_failure(e))?;
    if !dm_remove_retry(&active) {
        return Err(restore_failure(format!(
            "cannot unmap active device {} (still busy)",
            active
        )));
    }
    // Record the restore transaction before creating anything, so recovery can
    // clean up a killed/failed undo without touching committed checkpoints.
    with_manifest(&dir, |m| {
        m.restore_tid = new_tid;
        m.next_tid = std::cmp::max(m.next_tid, new_tid + 1);
        Ok(())
    })?;

    if let Err(e) = dm(
        &["message", &pool, "0", &format!("create_snap {} {}", new_tid, target.tid)],
    ) {
        cleanup_restore(cfg, &dir, &pool, &active, new_tid, 0, 0);
        return Err(restore_failure(e));
    }
    let dev_path = match map_thin(&pool, &active, new_tid) {
        Ok(p) => p,
        Err(e) => {
            cleanup_restore(cfg, &dir, &pool, &active, new_tid, 0, 0);
            return Err(restore_failure(e));
        }
    };
    let restore_marker = dir.join("restore.pid");
    let (sock, vsock, new_pid, new_start) =
        match spawn_firecracker(cfg, &dir, &dev_path, Some(&restore_marker)) {
            Ok(v) => v,
            Err(e) => {
                cleanup_restore(cfg, &dir, &pool, &active, new_tid, 0, 0);
                return Err(restore_failure(e));
            }
        };

    let load = (|| -> R<()> {
        fc_snapshot_load(&sock, &vmstate_src, &mem_src, &dev_path, &vsock)
            .map_err(restore_failure)?;
        guest_ping(&vsock, Duration::from_secs(20))
            .map_err(|e| restore_failure(format!("guest did not respond after restore: {}", e)))?;
        Ok(())
    })();
    if let Err(e) = load {
        cleanup_restore(cfg, &dir, &pool, &active, new_tid, new_pid, new_start);
        return Err(e);
    }
    let restore_ms = elapsed_ms(t0);

    // Point the base memory image at the restored checkpoint (hard links: the
    // checkpoint files stay intact until the manifest is committed).
    let base_mem = dir.join("base").join("base.mem");
    let base_vmstate = dir.join("base").join("base.vmstate");
    let tmp_mem = dir.join("base").join("base.mem.new");
    let tmp_vm = dir.join("base").join("base.vmstate.new");
    let _ = fs::remove_file(&tmp_mem);
    let _ = fs::remove_file(&tmp_vm);
    let swap_base = (|| -> R<()> {
        fs::hard_link(&mem_src, &tmp_mem)
            .map_err(|e| restore_failure(format!("link base memory: {}", e)))?;
        fs::hard_link(&vmstate_src, &tmp_vm)
            .map_err(|e| restore_failure(format!("link base vmstate: {}", e)))?;
        fs::rename(&tmp_mem, &base_mem)
            .map_err(|e| restore_failure(format!("replace base memory: {}", e)))?;
        fs::rename(&tmp_vm, &base_vmstate)
            .map_err(|e| restore_failure(format!("replace base vmstate: {}", e)))?;
        Ok(())
    })();
    if let Err(e) = swap_base {
        cleanup_restore(cfg, &dir, &pool, &active, new_tid, new_pid, new_start);
        return Err(e);
    }

    let used = dm_pool_used_blocks(&pool).unwrap_or(m.dm_pool_used_blocks);
    let dropped: Vec<Cp> = m.cps[target_idx..].to_vec();
    let mut to_delete: Vec<u64> = m.pending_delete.clone();
    for t in dropped.iter().map(|c| c.tid).chain(std::iter::once(old_active_tid)) {
        if t != 0 && !to_delete.contains(&t) {
            to_delete.push(t);
        }
    }
    let mut updated = m.clone();
    updated.cps.truncate(target_idx);
    updated.active_tid = new_tid;
    updated.next_tid = std::cmp::max(m.next_tid, new_tid + 1);
    updated.fc_pid = new_pid;
    updated.fc_start = new_start;
    updated.chain_prev = "base".into();
    updated.force_full = false;
    updated.restore_tid = 0;
    updated.pending_delete = to_delete.clone();
    updated.dm_pool_used_blocks = used;
    updated.last_restore_ms = restore_ms;
    updated.txn_id = 0;
    updated.txn_tid = 0;
    let commit = (|| -> R<()> {
        let _ml = flock_file(&dir.join("manifest.lock"), false)?;
        save_manifest(&dir, &updated)
    })();
    if let Err(e) = commit {
        cleanup_restore(cfg, &dir, &pool, &active, new_tid, new_pid, new_start);
        return Err(restore_failure(e));
    }

    // Drop the restored checkpoint and everything newer: their states are no
    // longer reachable through undo.
    for c in &dropped {
        let _ = fs::remove_dir_all(cp_dir(&dir, c.id));
    }
    for tid in &to_delete {
        dm_ignore(&["message", &pool, "0", &format!("delete {}", tid)]);
    }
    let _ = with_manifest(&dir, |m| {
        m.pending_delete.clear();
        Ok(())
    });
    let _ = fs::remove_file(&restore_marker);
    let _ = fs::remove_file(&tmp_mem);
    let _ = fs::remove_file(&tmp_vm);

    println!(
        "recluse: undone {} checkpoint(s); restored state before \"{}\" (restore {:.0} ms)",
        n,
        sanitize_label(&target.label),
        restore_ms
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// rm
// ---------------------------------------------------------------------------

fn cmd_rm(cfg: &Config) -> R<()> {
    let dir = cfg.sandbox_dir.clone();
    let _sandbox_lock = cfg.lock_sandbox()?;
    if !dir.exists() && !manifest_path(&dir).exists() {
        println!("recluse: no sandbox 'default' to remove");
        return Ok(());
    }

    for marker in ["restore.pid", "create.pid"] {
        if let Some((pid, start)) = read_pidfile(&dir.join(marker)) {
            kill_fc(cfg, pid, start);
        }
    }
    // Kill every verified finalizer working on this sandbox (including queued
    // ones not recorded in finalize.pid and workers started from another copy
    // of the binary), then take its lock to be sure none is still running
    // before removing its directory.
    for (pid, start) in find_finalizer_procs(&dir) {
        kill_verified(pid, start, None);
    }
    if let Some((pid, start)) = read_pidfile(&dir.join("finalize.pid")) {
        if is_finalizer_proc(pid, start, &dir) {
            kill_verified(pid, start, None);
        }
    }
    if dir.exists() {
        let mut have_lock = false;
        for attempt in 0..3 {
            match try_flock_file(&dir.join("finalize.lock")) {
                Ok(Some(lock)) => {
                    drop(lock);
                    have_lock = true;
                    break;
                }
                _ => {
                    for (pid, start) in find_finalizer_procs(&dir) {
                        kill_verified(pid, start, None);
                    }
                    if attempt < 2 {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        }
        if !have_lock {
            return Err(
                "cannot remove sandbox: finalizer lock finalize.lock is still held by another process; retry `recluse rm`"
                    .into(),
            );
        }
    }
    let m_opt = load_manifest(&dir).ok();
    if let Some(m) = &m_opt {
        kill_fc(cfg, m.fc_pid, m.fc_start);
    }
    let cleanup = jail_cleanup(cfg, &dir);
    destroy_backend(cfg, &dir, m_opt.as_ref());
    cleanup?;
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|e| format!("remove {}: {}", dir.display(), e))?;
    }
    println!("recluse: removed sandbox 'default'");
    Ok(())
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

fn usage() -> &'static str {
    "usage:
  recluse create              create the sandbox (boots a Firecracker VM and saves a base snapshot)
  recluse run <command>       checkpoint the sandbox, then run <command> in the guest
  recluse history [--json]    list checkpoints still available to undo
  recluse undo [n]            restore the state before the last n commands (default 1)
  recluse rm                  stop the sandbox and remove all of its data

environment:
  RECLUSE_HOME              state directory (default /var/lib/recluse)
  RECLUSE_ASSETS            Firecracker, kernel and rootfs (default /opt/recluse)
  RECLUSE_RUN_TIMEOUT_SECS  guest command timeout (default 300)"
}

fn real_main(args: &[String]) -> R<i32> {
    if args.len() >= 2 && args[1] == "__finalize" {
        if args.len() != 3 {
            return Err("recluse __finalize is internal and only runs for a sandbox".into());
        }
        let cfg = Config::from_env();
        cmd_finalize(&cfg, Path::new(&args[2]))?;
        return Ok(0);
    }
    let cfg = Config::from_env();
    match args.get(1).map(|s| s.as_str()) {
        Some("create") => {
            cmd_create(&cfg)?;
            Ok(0)
        }
        Some("run") => {
            if args.len() < 3 {
                return Err("usage: recluse run <command>".into());
            }
            let cmd = args[2..].join(" ");
            cmd_run(&cfg, &cmd)
        }
        Some("history") => {
            let json = args[2..].iter().any(|a| a == "--json");
            cmd_history(&cfg, json)?;
            Ok(0)
        }
        Some("undo") => {
            if args.len() > 3 {
                return Err("usage: recluse undo [n]".into());
            }
            let n = match args.get(2) {
                Some(s) => s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid undo count '{}'; usage: recluse undo [n]", s))?,
                None => 1,
            };
            cmd_undo(&cfg, n)?;
            Ok(0)
        }
        Some("rm") => {
            cmd_rm(&cfg)?;
            Ok(0)
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            println!("{}", usage());
            Ok(0)
        }
        Some(other) => Err(format!("unknown command '{}'\n{}", other, usage())),
    }
}

fn main() {
    unsafe {
        umask(0o077);
    }
    env::set_var("PATH", SANITIZED_PATH);
    env::remove_var("LD_PRELOAD");
    env::remove_var("LD_LIBRARY_PATH");
    let args: Vec<String> = env::args().collect();
    let code = match real_main(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("recluse: error: {}", e);
            1
        }
    };
    std::process::exit(code);
}

