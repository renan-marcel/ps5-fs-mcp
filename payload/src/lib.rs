//! `ps5-fsd` — Native `#![no_std]` Rust PS5 Safe Filesystem MCP Server.
//! Built on `renan-marcel/ps5-mcp-core` + `renan-marcel/PS5_PayloadSDK`.
#![cfg_attr(not(test), no_std)]

use core::ffi::{c_char, c_int};
use core::fmt::Write;

use ps5_fs_core::{
    base64_decode, base64_encode, digest_to_hex, parse_logical_path, Sha256, DEFAULT_PORT,
    MCP_INSTRUCTIONS, MCP_TOOLS_JSON, ROOT_NAMES, ROOT_PATHS, VERSION,
};
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};
use ps5_mcp_core::http::HttpWriter;
use ps5_mcp_core::json::{json_get_bool, json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{send_tool_text, McpServerInfo, McpToolHandler};
use ps5_mcp_runtime::{run_daemon, DaemonConfig, Ps5McpApp};

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const MAX_SHA256_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5FsEntry {
    is_dir: u8,
    _pad: [u8; 7],
    size_bytes: u64,
    mtime_sec: i64,
    mode: u32,
    _pad2: u32,
    name: [u8; 64],
}

impl Default for Ps5FsEntry {
    fn default() -> Self {
        Self {
            is_dir: 0,
            _pad: [0; 7],
            size_bytes: 0,
            mtime_sec: 0,
            mode: 0,
            _pad2: 0,
            name: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5FsMatch {
    path: [u8; 192],
    is_dir: u8,
    _pad: [u8; 7],
    size_bytes: u64,
}

impl Default for Ps5FsMatch {
    fn default() -> Self {
        Self {
            path: [0; 192],
            is_dir: 0,
            _pad: [0; 7],
            size_bytes: 0,
        }
    }
}

extern "C" {
    fn ps5_fs_disk_free(path: *const c_char, avail_out: *mut u64, total_out: *mut u64) -> i32;
    fn ps5_fs_stat_path(
        full_path: *const c_char,
        is_dir_out: *mut u8,
        size_out: *mut u64,
        mtime_out: *mut i64,
        mode_out: *mut u32,
    ) -> i32;
    fn ps5_fs_list_dir(
        full_path: *const c_char,
        search: *const c_char,
        out: *mut Ps5FsEntry,
        max_out: u32,
        total_out: *mut u32,
    ) -> i32;
    fn ps5_fs_read_slice(
        full_path: *const c_char,
        offset: u64,
        out_buf: *mut u8,
        max_bytes: u32,
        file_size_out: *mut u64,
    ) -> i32;
    fn ps5_fs_write_atomic(
        full_path: *const c_char,
        data: *const u8,
        data_len: u32,
        create_dirs: u8,
    ) -> i32;
    fn ps5_fs_unlink_file(full_path: *const c_char) -> i32;
    fn ps5_fs_search_dir(
        real_dir: *const c_char,
        logical_dir: *const c_char,
        pattern: *const c_char,
        out: *mut Ps5FsMatch,
        max_out: u32,
    ) -> u32;
}

/// Two-pass streaming JSON-escaped `TextContent` response (zero heap, zero truncation).
fn send_streaming_tool_text<W: HttpWriter>(
    writer: &mut W,
    id_raw: &str,
    raw_text: &str,
    is_error: bool,
) {
    let mut prefix = StackBuf::<160>::new();
    let _ = write!(
        prefix,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"",
        id_raw
    );
    let suffix: &[u8] = if is_error {
        b"\"}],\"isError\":true}}"
    } else {
        b"\"}],\"isError\":false}}"
    };

    let mut escaped_len = 0usize;
    for b in raw_text.bytes() {
        escaped_len += match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
    }

    let total_len = prefix.len() + escaped_len + suffix.len();
    let mut hdr = StackBuf::<512>::new();
    let _ = write!(
        hdr,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: X-PIN, Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        total_len
    );
    if !writer.write_all(hdr.as_bytes()) || !writer.write_all(prefix.as_bytes()) {
        return;
    }

    let mut chunk = [0u8; 512];
    let mut pos = 0usize;
    for b in raw_text.bytes() {
        if pos + 8 > chunk.len() {
            if !writer.write_all(&chunk[..pos]) {
                return;
            }
            pos = 0;
        }
        match b {
            b'"' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'"';
                pos += 2;
            }
            b'\\' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'\\';
                pos += 2;
            }
            b'\n' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'n';
                pos += 2;
            }
            b'\r' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'r';
                pos += 2;
            }
            b'\t' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b't';
                pos += 2;
            }
            0x00..=0x1F => {
                let mut tmp = StackBuf::<8>::new();
                let _ = write!(tmp, "\\u{:04x}", b);
                let tb = tmp.as_bytes();
                chunk[pos..pos + tb.len()].copy_from_slice(tb);
                pos += tb.len();
            }
            _ => {
                chunk[pos] = b;
                pos += 1;
            }
        }
    }
    if pos > 0 && !writer.write_all(&chunk[..pos]) {
        return;
    }
    let _ = writer.write_all(suffix);
}

fn resolve_real_cpath(logical: &str, out: &mut [u8; 256]) -> Option<usize> {
    let lp = parse_logical_path(logical)?;
    let base = ROOT_PATHS[lp.root_idx];
    let mut pos = 0usize;
    if base.len() + 2 + lp.rel.len() >= out.len() {
        return None;
    }
    out[pos..pos + base.len()].copy_from_slice(base.as_bytes());
    pos += base.len();
    if !lp.rel.is_empty() {
        out[pos] = b'/';
        pos += 1;
        out[pos..pos + lp.rel.len()].copy_from_slice(lp.rel.as_bytes());
        pos += lp.rel.len();
    }
    out[pos] = 0;
    Some(lp.root_idx)
}

fn cstr_to_str(buf: &[u8]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..len]).unwrap_or("")
}

fn sanitize_utf8_into<const N: usize>(bytes: &[u8], out: &mut StackBuf<N>) {
    for &b in bytes {
        if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b) {
            let ch = [b];
            if let Ok(s) = core::str::from_utf8(&ch) {
                let _ = out.write_str(s);
            }
        } else {
            let _ = out.write_str(".");
        }
    }
}

struct FsApp {
    fw_buf: StackBuf<64>,
}

impl FsApp {
    const fn new() -> Self {
        Self {
            fw_buf: StackBuf::new(),
        }
    }
}

impl McpToolHandler for FsApp {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "ps5-fsd",
            version: VERSION,
            instructions: MCP_INSTRUCTIONS,
            tools_json: MCP_TOOLS_JSON,
        }
    }

    fn call_tool<W: HttpWriter>(
        &mut self,
        name: &str,
        arguments_json: &str,
        id_raw: &str,
        writer: &mut W,
    ) {
        match name {
            "ps5_fs_status" => {
                let mut data_avail = 0u64;
                let mut data_total = 0u64;
                let mut user_avail = 0u64;
                let mut user_total = 0u64;
                unsafe {
                    let _ = ps5_fs_disk_free(c"/data".as_ptr(), &mut data_avail, &mut data_total);
                    let _ = ps5_fs_disk_free(c"/user".as_ptr(), &mut user_avail, &mut user_total);
                }
                let mut out = StackBuf::<512>::new();
                let _ = out.write_str("{\"ok\":true,\"name\":\"ps5-fsd\",\"version\":\"");
                let _ = out.write_str(VERSION);
                let _ = out.write_str("\",\"fw\":\"");
                write_json_escaped(&mut out, self.fw_buf.as_str());
                let _ = write!(
                    out,
                    "\",\"roots\":[\"data\",\"temp\",\"homebrew\",\"downloads\"],\"data_avail_bytes\":{},\"data_total_bytes\":{},\"user_avail_bytes\":{},\"user_total_bytes\":{}}}",
                    data_avail, data_total, user_avail, user_total
                );
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_fs_list" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let mut pdec = [0u8; 256];
                let logical = unescape_json_str(raw_path, &mut pdec);
                let mut cpath = [0u8; 256];
                if resolve_real_cpath(logical, &mut cpath).is_none() {
                    send_tool_text(writer, id_raw, "Invalid or blocked logical path", true);
                    return;
                }
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(48).clamp(1, 64) as u32;
                let raw_search = json_get_str(arguments_json, "search").unwrap_or("");
                let mut sdec = [0u8; 64];
                let sstr = unescape_json_str(raw_search, &mut sdec);
                let mut csearch = [0u8; 64];
                let slen = sstr.len().min(63);
                csearch[..slen].copy_from_slice(&sstr.as_bytes()[..slen]);
                csearch[slen] = 0;

                let mut entries = [Ps5FsEntry::default(); 64];
                let mut total = 0u32;
                let rc = unsafe {
                    ps5_fs_list_dir(
                        cpath.as_ptr().cast(),
                        csearch.as_ptr().cast(),
                        entries.as_mut_ptr(),
                        limit,
                        &mut total,
                    )
                };
                if rc < 0 {
                    let mut err = StackBuf::<128>::new();
                    let _ = write!(err, "Failed to list directory (errno={})", -rc);
                    send_tool_text(writer, id_raw, err.as_str(), true);
                    return;
                }
                let count = rc as usize;
                let mut out = StackBuf::<6144>::new();
                let _ = out.write_str("{\"ok\":true,\"path\":\"");
                write_json_escaped(&mut out, logical);
                let _ = write!(out, "\",\"total\":{},\"returned\":{},\"entries\":[", total, count);
                for (i, e) in entries.iter().take(count).enumerate() {
                    if i > 0 {
                        let _ = out.write_str(",");
                    }
                    let _ = out.write_str("{\"name\":\"");
                    write_json_escaped(&mut out, cstr_to_str(&e.name));
                    let _ = write!(
                        out,
                        "\",\"is_dir\":{},\"size_bytes\":{},\"mtime_sec\":{}}}",
                        e.is_dir != 0,
                        e.size_bytes,
                        e.mtime_sec
                    );
                }
                let _ = out.write_str("]}");
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_fs_stat" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let mut pdec = [0u8; 256];
                let logical = unescape_json_str(raw_path, &mut pdec);
                let want_sha = json_get_bool(arguments_json, "sha256").unwrap_or(false);
                let mut cpath = [0u8; 256];
                if resolve_real_cpath(logical, &mut cpath).is_none() {
                    send_tool_text(writer, id_raw, "Invalid or blocked logical path", true);
                    return;
                }
                let mut is_dir = 0u8;
                let mut size = 0u64;
                let mut mtime = 0i64;
                let mut mode = 0u32;
                let rc = unsafe {
                    ps5_fs_stat_path(
                        cpath.as_ptr().cast(),
                        &mut is_dir,
                        &mut size,
                        &mut mtime,
                        &mut mode,
                    )
                };
                if rc < 0 {
                    let mut err = StackBuf::<128>::new();
                    let _ = write!(err, "Path not found or stat failed (errno={})", -rc);
                    send_tool_text(writer, id_raw, err.as_str(), true);
                    return;
                }

                let mut hex_buf = [0u8; 64];
                let mut has_sha = false;
                if want_sha && is_dir == 0 && size <= MAX_SHA256_FILE_BYTES {
                    let mut hasher = Sha256::new();
                    let mut off = 0u64;
                    let mut chunk = [0u8; 2048];
                    let mut fsz = 0u64;
                    while off < size {
                        let n = unsafe {
                            ps5_fs_read_slice(
                                cpath.as_ptr().cast(),
                                off,
                                chunk.as_mut_ptr(),
                                chunk.len() as u32,
                                &mut fsz,
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                        hasher.update(&chunk[..n as usize]);
                        off += n as u64;
                    }
                    let dig = hasher.finalize();
                    let _ = digest_to_hex(&dig, &mut hex_buf);
                    has_sha = true;
                }

                let mut out = StackBuf::<512>::new();
                let _ = out.write_str("{\"ok\":true,\"path\":\"");
                write_json_escaped(&mut out, logical);
                let _ = write!(
                    out,
                    "\",\"is_dir\":{},\"size_bytes\":{},\"mtime_sec\":{},\"mode\":\"{:04o}\"",
                    is_dir != 0,
                    size,
                    mtime,
                    mode
                );
                if has_sha {
                    let _ = out.write_str(",\"sha256\":\"");
                    let _ = out.write_str(core::str::from_utf8(&hex_buf).unwrap_or(""));
                    let _ = out.write_str("\"");
                }
                let _ = out.write_str("}");
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_fs_read" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let mut pdec = [0u8; 256];
                let logical = unescape_json_str(raw_path, &mut pdec);
                let mut cpath = [0u8; 256];
                if resolve_real_cpath(logical, &mut cpath).is_none() {
                    send_tool_text(writer, id_raw, "Invalid or blocked logical path", true);
                    return;
                }
                let offset = json_get_i64(arguments_json, "offset").unwrap_or(0).max(0) as u64;
                let max_bytes = json_get_i64(arguments_json, "max_bytes")
                    .unwrap_or(3072)
                    .clamp(1, 4096) as u32;
                let enc = json_get_str(arguments_json, "encoding").unwrap_or("utf8");

                let mut raw = [0u8; 4096];
                let mut fsize = 0u64;
                let n = unsafe {
                    ps5_fs_read_slice(
                        cpath.as_ptr().cast(),
                        offset,
                        raw.as_mut_ptr(),
                        max_bytes,
                        &mut fsize,
                    )
                };
                if n < 0 {
                    let mut err = StackBuf::<128>::new();
                    let _ = write!(err, "Failed to read file (errno={})", -n);
                    send_tool_text(writer, id_raw, err.as_str(), true);
                    return;
                }
                let slice = &raw[..n as usize];
                let mut out = StackBuf::<6400>::new();
                let _ = out.write_str("{\"ok\":true,\"path\":\"");
                write_json_escaped(&mut out, logical);
                let _ = write!(
                    out,
                    "\",\"offset\":{},\"bytes_read\":{},\"file_size\":{},\"encoding\":\"",
                    offset, n, fsize
                );
                if enc == "base64" {
                    let _ = out.write_str("base64\",\"content\":\"");
                    let mut b64 = [0u8; 5600];
                    if let Some(s) = base64_encode(slice, &mut b64) {
                        let _ = out.write_str(s);
                    }
                    let _ = out.write_str("\"}");
                } else {
                    let _ = out.write_str("utf8\",\"content\":\"");
                    let mut clean = StackBuf::<4096>::new();
                    sanitize_utf8_into(slice, &mut clean);
                    write_json_escaped(&mut out, clean.as_str());
                    let _ = out.write_str("\"}");
                }
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_fs_write" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let mut pdec = [0u8; 256];
                let logical = unescape_json_str(raw_path, &mut pdec);
                let Some(lp) = parse_logical_path(logical) else {
                    send_tool_text(writer, id_raw, "Invalid or blocked logical path", true);
                    return;
                };
                if lp.rel.is_empty() {
                    send_tool_text(writer, id_raw, "Cannot overwrite a root directory", true);
                    return;
                }
                let mut cpath = [0u8; 256];
                if resolve_real_cpath(logical, &mut cpath).is_none() {
                    send_tool_text(writer, id_raw, "Path too long", true);
                    return;
                }
                let raw_content = json_get_str(arguments_json, "content").unwrap_or("");
                let mut cdec = [0u8; 4096];
                let content = unescape_json_str(raw_content, &mut cdec);
                let enc = json_get_str(arguments_json, "encoding").unwrap_or("utf8");
                let create_dirs = if json_get_bool(arguments_json, "create_dirs").unwrap_or(false) {
                    1u8
                } else {
                    0u8
                };

                let mut bin = [0u8; 3072];
                let (ptr, len) = if enc == "base64" {
                    let Some(n) = base64_decode(content, &mut bin) else {
                        send_tool_text(writer, id_raw, "Invalid base64 content (max 3072 decoded bytes)", true);
                        return;
                    };
                    (bin.as_ptr(), n as u32)
                } else {
                    if content.len() > 3072 {
                        send_tool_text(writer, id_raw, "UTF-8 content exceeds 3072-byte limit per write", true);
                        return;
                    }
                    (content.as_ptr(), content.len() as u32)
                };

                let rc = unsafe { ps5_fs_write_atomic(cpath.as_ptr().cast(), ptr, len, create_dirs) };
                if rc < 0 {
                    let mut err = StackBuf::<128>::new();
                    let _ = write!(err, "Atomic write failed (errno={})", -rc);
                    send_tool_text(writer, id_raw, err.as_str(), true);
                    return;
                }
                let mut out = StackBuf::<384>::new();
                let _ = out.write_str("{\"ok\":true,\"path\":\"");
                write_json_escaped(&mut out, logical);
                let _ = write!(out, "\",\"bytes_written\":{}}}", rc);
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_fs_search" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let mut pdec = [0u8; 256];
                let logical = unescape_json_str(raw_path, &mut pdec);
                let mut cpath = [0u8; 256];
                if resolve_real_cpath(logical, &mut cpath).is_none() {
                    send_tool_text(writer, id_raw, "Invalid or blocked logical path", true);
                    return;
                }
                let raw_pat = json_get_str(arguments_json, "pattern").unwrap_or("");
                let mut patdec = [0u8; 64];
                let pat = unescape_json_str(raw_pat, &mut patdec);
                if pat.is_empty() {
                    send_tool_text(writer, id_raw, "pattern must not be empty", true);
                    return;
                }
                let max_res = json_get_i64(arguments_json, "max_results")
                    .unwrap_or(24)
                    .clamp(1, 48) as u32;

                let mut clogical = [0u8; 192];
                let llen = logical.len().min(191);
                clogical[..llen].copy_from_slice(&logical.as_bytes()[..llen]);
                clogical[llen] = 0;

                let mut cpat = [0u8; 64];
                let plen = pat.len().min(63);
                cpat[..plen].copy_from_slice(&pat.as_bytes()[..plen]);
                cpat[plen] = 0;

                let mut matches = [Ps5FsMatch::default(); 48];
                let count = unsafe {
                    ps5_fs_search_dir(
                        cpath.as_ptr().cast(),
                        clogical.as_ptr().cast(),
                        cpat.as_ptr().cast(),
                        matches.as_mut_ptr(),
                        max_res,
                    )
                } as usize;

                let mut out = StackBuf::<5120>::new();
                let _ = write!(out, "{{\"ok\":true,\"count\":{},\"matches\":[", count);
                for (i, m) in matches.iter().take(count).enumerate() {
                    if i > 0 {
                        let _ = out.write_str(",");
                    }
                    let _ = out.write_str("{\"path\":\"");
                    write_json_escaped(&mut out, cstr_to_str(&m.path));
                    let _ = write!(
                        out,
                        "\",\"is_dir\":{},\"size_bytes\":{}}}",
                        m.is_dir != 0,
                        m.size_bytes
                    );
                }
                let _ = out.write_str("]}");
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_fs_delete" => {
                let confirm = json_get_bool(arguments_json, "confirm").unwrap_or(false);
                if !confirm {
                    send_tool_text(writer, id_raw, "Deletion requires confirm=true", true);
                    return;
                }
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let mut pdec = [0u8; 256];
                let logical = unescape_json_str(raw_path, &mut pdec);
                let Some(lp) = parse_logical_path(logical) else {
                    send_tool_text(writer, id_raw, "Invalid or blocked logical path", true);
                    return;
                };
                if lp.rel.is_empty() {
                    send_tool_text(writer, id_raw, "Cannot delete a root directory", true);
                    return;
                }
                let mut cpath = [0u8; 256];
                if resolve_real_cpath(logical, &mut cpath).is_none() {
                    send_tool_text(writer, id_raw, "Path too long", true);
                    return;
                }
                let rc = unsafe { ps5_fs_unlink_file(cpath.as_ptr().cast()) };
                if rc < 0 {
                    let mut err = StackBuf::<128>::new();
                    let _ = write!(err, "Delete failed (errno={})", -rc);
                    send_tool_text(writer, id_raw, err.as_str(), true);
                    return;
                }
                let mut out = StackBuf::<320>::new();
                let _ = out.write_str("{\"ok\":true,\"deleted\":\"");
                write_json_escaped(&mut out, logical);
                let _ = out.write_str("\"}");
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            _ => send_tool_text(writer, id_raw, "Unknown tool", true),
        }
    }
}

impl Ps5McpApp for FsApp {
    fn status_json(&mut self, fw: &str, out: &mut StackBuf<512>) {
        self.fw_buf.clear();
        let _ = self.fw_buf.write_str(fw);
        let mut data_avail = 0u64;
        let mut data_total = 0u64;
        unsafe {
            let _ = ps5_fs_disk_free(c"/data".as_ptr(), &mut data_avail, &mut data_total);
        }
        let _ = out.write_str("{\"ok\":true,\"name\":\"ps5-fsd\",\"version\":\"");
        let _ = out.write_str(VERSION);
        let _ = out.write_str("\",\"fw\":\"");
        write_json_escaped(out, fw);
        let _ = write!(
            out,
            "\",\"roots\":[\"{}\",\"{}\",\"{}\",\"{}\"],\"data_avail_bytes\":{}}}",
            ROOT_NAMES[0], ROOT_NAMES[1], ROOT_NAMES[2], ROOT_NAMES[3], data_avail
        );
    }

    fn web_ui_html(&self) -> Option<&'static str> {
        Some(WEB_UI_HTML)
    }
}

const CONFIG: DaemonConfig = DaemonConfig {
    app_name: "ps5-fsd",
    version: VERSION,
    comm_prefix: c"ps5-fsd",
    data_dir: c"/data/ps5-fs-mcp",
    pin_path: c"/data/ps5-fs-mcp/pin.txt",
    quiet_path: c"/data/ps5-fs-mcp/quiet",
    default_port: DEFAULT_PORT,
};

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn main(argc: c_int, argv: *const *const c_char, _envp: *const *const c_char) -> c_int {
    let mut app = FsApp::new();
    run_daemon(argc, argv, &CONFIG, &mut app)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}
