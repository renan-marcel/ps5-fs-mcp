//! Shared `#![no_std]` filesystem guardrails, pure-Rust SHA-256, Base64 codec,
//! and MCP tool schema catalog for `ps5-fs-mcp`.
#![cfg_attr(not(feature = "std"), no_std)]

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PORT: u16 = 9097;

pub const ROOT_NAMES: [&str; 4] = ["data", "temp", "homebrew", "downloads"];
pub const ROOT_PATHS: [&str; 4] = [
    "/data",
    "/user/temp",
    "/data/homebrew",
    "/user/download",
];

pub const MCP_INSTRUCTIONS: &str = "Native no_std Rust PS5 Filesystem MCP Server running directly on the PS5 (Streamable HTTP, ps5-mcp-core). Paths use safe logical roots: data (/data), temp (/user/temp), homebrew (/data/homebrew), and downloads (/user/download), e.g. 'homebrew/mygame/config.ini'. Path traversal ('..') and access to any 'pin.txt' file are strictly blocked. Destructive deletion requires confirm=true.";

pub const MCP_TOOLS_JSON: &str = r#"[
{"name":"ps5_fs_status","description":"Reports PS5 firmware, ps5-fsd version, allowed root prefixes, and available storage space on /data and /user.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{}}},
{"name":"ps5_fs_list","description":"Lists files and directories inside a logical PS5 path (e.g. 'data', 'homebrew/app', 'temp').","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"Logical path starting with data, temp, homebrew, or downloads."},"limit":{"type":"integer","default":48,"minimum":1,"maximum":64},"search":{"type":"string","default":"","description":"Optional case-insensitive filename substring filter."}}}},
{"name":"ps5_fs_stat","description":"Returns metadata (type, size, mode, mtime, and optional SHA-256 for files <= 2 MiB) for a logical PS5 path.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"sha256":{"type":"boolean","default":false,"description":"Compute SHA-256 digest when file is <= 2 MiB."}}}},
{"name":"ps5_fs_read","description":"Reads a bounded slice of a file on the PS5 (up to 4096 bytes per call) as UTF-8 or Base64.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"offset":{"type":"integer","default":0,"minimum":0},"max_bytes":{"type":"integer","default":3072,"minimum":1,"maximum":4096},"encoding":{"type":"string","enum":["utf8","base64"],"default":"utf8"}}}},
{"name":"ps5_fs_write","description":"Atomically writes a file (via temp file + rename) inside an allowed PS5 root. Supports utf8 or base64 content (up to 3072 decoded bytes per call).","annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path","content"],"properties":{"path":{"type":"string"},"content":{"type":"string"},"encoding":{"type":"string","enum":["utf8","base64"],"default":"utf8"},"create_dirs":{"type":"boolean","default":false}}}},
{"name":"ps5_fs_search","description":"Searches files matching a case-insensitive substring inside a logical directory (up to depth 3).","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["path","pattern"],"properties":{"path":{"type":"string"},"pattern":{"type":"string"},"max_results":{"type":"integer","default":24,"minimum":1,"maximum":48}}}},
{"name":"ps5_fs_delete","description":"Deletes a single regular file inside an allowed PS5 root. Requires confirm=true and blocks root paths and pin.txt.","annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","required":["path","confirm"],"properties":{"path":{"type":"string"},"confirm":{"type":"boolean","description":"Must be true to execute deletion."}}}}
]"#;

/// Parsed logical path validated against traversal and restricted filenames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogicalPath<'a> {
    pub root_idx: usize,
    pub rel: &'a str,
}

fn eq_ascii_ci(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).all(|(x, y)| x.eq_ignore_ascii_case(&y))
}

/// Strictly validate and parse a logical path such as `"data"`, `"homebrew/app/cfg.ini"`,
/// or `"temp/test.log"`. Rejects traversal (`..`), hidden dot segments, backslashes,
/// unsafe characters, and any segment named `pin.txt`.
pub fn parse_logical_path(input: &str) -> Option<LogicalPath<'_>> {
    let trimmed = input.trim().trim_matches('/');
    if trimmed.is_empty() || trimmed.len() > 192 {
        return None;
    }
    let (root, rel) = match trimmed.split_once('/') {
        Some((r, rest)) => (r, rest.trim_matches('/')),
        None => (trimmed, ""),
    };

    let root_idx = ROOT_NAMES.iter().position(|&r| r == root)?;

    if !rel.is_empty() {
        let mut depth = 0usize;
        for seg in rel.split('/') {
            depth += 1;
            if depth > 8 || seg.is_empty() || seg.len() > 64 {
                return None;
            }
            if seg.starts_with('.') || seg.contains("..") {
                return None;
            }
            if eq_ascii_ci(seg, "pin.txt") {
                return None;
            }
            if !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b' '))
            {
                return None;
            }
        }
    }

    Some(LogicalPath { root_idx, rel })
}

/// Returns `true` if a filename is safe to expose in directory listings.
pub fn is_safe_entry_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') || name.contains("..") {
        return false;
    }
    if eq_ascii_ci(name, "pin.txt") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b' '))
}

/// Pure `#![no_std]` SHA-256 (FIPS 180-4).
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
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

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        let mut idx = 0usize;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            idx += take;
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while idx + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[idx..idx + 64]);
            self.compress(&block);
            idx += 64;
        }
        if idx < data.len() {
            let rem = data.len() - idx;
            self.buf[..rem].copy_from_slice(&data[idx..]);
            self.buf_len = rem;
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Format a 32-byte digest into lowercase hex (64 ASCII bytes).
pub fn digest_to_hex<'a>(digest: &[u8; 32], out: &'a mut [u8; 64]) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    core::str::from_utf8(out).unwrap_or("")
}

/// Standard Base64 decode into a caller-provided slice (zero heap).
pub fn base64_decode(input: &str, out: &mut [u8]) -> Option<usize> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;
    let mut pos = 0usize;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            quad[qlen] = 0;
            qlen += 1;
        } else {
            if pad > 0 {
                return None;
            }
            quad[qlen] = val(b)?;
            qlen += 1;
        }
        if qlen == 4 {
            let n = ((quad[0] as u32) << 18)
                | ((quad[1] as u32) << 12)
                | ((quad[2] as u32) << 6)
                | (quad[3] as u32);
            let out_bytes = match pad {
                0 => 3,
                1 => 2,
                2 => 1,
                _ => return None,
            };
            if pos + out_bytes > out.len() {
                return None;
            }
            out[pos] = ((n >> 16) & 0xff) as u8;
            if out_bytes >= 2 {
                out[pos + 1] = ((n >> 8) & 0xff) as u8;
            }
            if out_bytes == 3 {
                out[pos + 2] = (n & 0xff) as u8;
            }
            pos += out_bytes;
            qlen = 0;
            pad = 0;
        }
    }
    if qlen != 0 {
        return None;
    }
    Some(pos)
}

/// Standard Base64 encode into a caller-provided slice (zero heap).
pub fn base64_encode<'a>(input: &[u8], out: &'a mut [u8]) -> Option<&'a str> {
    const TAB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let needed = input.len().div_ceil(3) * 4;
    if needed > out.len() {
        return None;
    }
    let mut o = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out[o] = TAB[((n >> 18) & 0x3f) as usize];
        out[o + 1] = TAB[((n >> 12) & 0x3f) as usize];
        out[o + 2] = if i + 1 < input.len() { TAB[((n >> 6) & 0x3f) as usize] } else { b'=' };
        out[o + 3] = if i + 2 < input.len() { TAB[(n & 0x3f) as usize] } else { b'=' };
        o += 4;
        i += 3;
    }
    core::str::from_utf8(&out[..o]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation_blocks_traversal_and_pin_files() {
        assert_eq!(
            parse_logical_path("homebrew/vulkan/shader.spv"),
            Some(LogicalPath {
                root_idx: 2,
                rel: "vulkan/shader.spv"
            })
        );
        assert_eq!(parse_logical_path("data"), Some(LogicalPath { root_idx: 0, rel: "" }));
        assert!(parse_logical_path("data/../etc/passwd").is_none());
        assert!(parse_logical_path("data/ps5launcher/pin.txt").is_none());
        assert!(parse_logical_path("data/PIN.TXT").is_none());
        assert!(parse_logical_path("root/something").is_none());
        assert!(parse_logical_path("data/.hidden").is_none());
    }

    #[test]
    fn sha256_matches_nist_abc_vector() {
        let mut h = Sha256::new();
        h.update(b"abc");
        let dig = h.finalize();
        let mut hex = [0u8; 64];
        assert_eq!(
            digest_to_hex(&dig, &mut hex),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn base64_roundtrip() {
        let src = b"PS5_FS_MCP_TEST_0123456789";
        let mut enc = [0u8; 64];
        let s = base64_encode(src, &mut enc).unwrap();
        let mut dec = [0u8; 64];
        let n = base64_decode(s, &mut dec).unwrap();
        assert_eq!(&dec[..n], src);
    }

    #[test]
    fn tools_catalog_has_seven_tools() {
        for name in [
            "ps5_fs_status",
            "ps5_fs_list",
            "ps5_fs_stat",
            "ps5_fs_read",
            "ps5_fs_write",
            "ps5_fs_search",
            "ps5_fs_delete",
        ] {
            assert!(MCP_TOOLS_JSON.contains(name), "missing tool {name}");
        }
    }
}
