//! Host-side mock PS5 filesystem MCP server powered by `ps5-mcp-core` + `ps5-fs-core`
//! for validating compatibility with the official MCP Python SDK `streamable_http_client`.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ps5_fs_core::{
    base64_decode, base64_encode, digest_to_hex, is_safe_entry_name, parse_logical_path, Sha256,
    MCP_INSTRUCTIONS, MCP_TOOLS_JSON, ROOT_NAMES, VERSION,
};
use ps5_mcp_core::auth::{AuthGuard, AuthOutcome};
use ps5_mcp_core::http::{
    parse_content_length_header, parse_http_request_line, parse_pin_header, send_auth_failure,
    send_cors_preflight, send_http_response, send_pin_required, HttpMethod, HttpWriter,
};
use ps5_mcp_core::json::{json_get_bool, json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{handle_mcp_http, send_tool_text, McpServerInfo, McpToolHandler};

struct MockFsHandler {
    sandbox: PathBuf,
}

impl MockFsHandler {
    fn resolve(&self, logical: &str) -> Option<PathBuf> {
        let lp = parse_logical_path(logical)?;
        let mut p = self.sandbox.join(ROOT_NAMES[lp.root_idx]);
        if !lp.rel.is_empty() {
            p = p.join(lp.rel);
        }
        Some(p)
    }
}

fn json_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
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

fn collect_search(dir: &Path, prefix: &str, needle: &str, depth: usize, out: &mut Vec<String>, max: usize) {
    if depth == 0 || out.len() >= max {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        if out.len() >= max {
            break;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if !is_safe_entry_name(&name) {
            continue;
        }
        let full_logical = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if name.to_ascii_lowercase().contains(needle) {
            out.push(full_logical.clone());
        }
        if e.path().is_dir() {
            collect_search(&e.path(), &full_logical, needle, depth - 1, out, max);
        }
    }
}

impl McpToolHandler for MockFsHandler {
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
        let mut dec = [0u8; 4096];
        match name {
            "ps5_fs_status" => {
                let resp = format!(
                    r#"{{"ok":true,"name":"ps5-fsd","version":"{VERSION}","fw":"FW13.60","roots":["data","temp","homebrew","downloads"]}}"#
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_fs_list" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let path_str = unescape_json_str(raw_path, &mut dec);
                let Some(real) = self.resolve(path_str) else {
                    send_tool_text(writer, id_raw, "Invalid or blocked path", true);
                    return;
                };
                let mut items = Vec::new();
                if let Ok(rd) = fs::read_dir(&real) {
                    for e in rd.flatten() {
                        let nm = e.file_name().to_string_lossy().to_string();
                        if !is_safe_entry_name(&nm) {
                            continue;
                        }
                        let meta = e.metadata().ok();
                        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                        let sz = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                        items.push(format!(
                            r#"{{"name":"{}","is_dir":{},"size_bytes":{}}}"#,
                            json_escape_string(&nm),
                            is_dir,
                            sz
                        ));
                    }
                }
                let resp = format!(
                    r#"{{"ok":true,"path":"{}","count":{},"entries":[{}]}}"#,
                    json_escape_string(path_str),
                    items.len(),
                    items.join(",")
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_fs_stat" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let path_str = unescape_json_str(raw_path, &mut dec);
                let want_sha = json_get_bool(arguments_json, "sha256").unwrap_or(false);
                let Some(real) = self.resolve(path_str) else {
                    send_tool_text(writer, id_raw, "Invalid or blocked path", true);
                    return;
                };
                let Ok(meta) = fs::metadata(&real) else {
                    send_tool_text(writer, id_raw, "Path not found", true);
                    return;
                };
                let sha_part = if want_sha && meta.is_file() {
                    let bytes = fs::read(&real).unwrap_or_default();
                    let mut h = Sha256::new();
                    h.update(&bytes);
                    let dig = h.finalize();
                    let mut hex = [0u8; 64];
                    format!(r#","sha256":"{}""#, digest_to_hex(&dig, &mut hex))
                } else {
                    String::new()
                };
                let resp = format!(
                    r#"{{"ok":true,"path":"{}","is_dir":{},"size_bytes":{}{}}}"#,
                    json_escape_string(path_str),
                    meta.is_dir(),
                    meta.len(),
                    sha_part
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_fs_read" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let path_str = unescape_json_str(raw_path, &mut dec);
                let enc = json_get_str(arguments_json, "encoding").unwrap_or("utf8");
                let offset = json_get_i64(arguments_json, "offset").unwrap_or(0).max(0) as usize;
                let max_bytes = json_get_i64(arguments_json, "max_bytes").unwrap_or(3072).clamp(1, 4096) as usize;
                let Some(real) = self.resolve(path_str) else {
                    send_tool_text(writer, id_raw, "Invalid or blocked path", true);
                    return;
                };
                let Ok(bytes) = fs::read(&real) else {
                    send_tool_text(writer, id_raw, "Failed to read file", true);
                    return;
                };
                let slice = if offset < bytes.len() {
                    let end = (offset + max_bytes).min(bytes.len());
                    &bytes[offset..end]
                } else {
                    &[]
                };
                let text = if enc == "base64" {
                    let mut b64 = vec![0u8; slice.len().div_ceil(3) * 4 + 4];
                    base64_encode(slice, &mut b64).unwrap_or("").to_string()
                } else {
                    String::from_utf8_lossy(slice).to_string()
                };
                let resp = format!(
                    r#"{{"ok":true,"path":"{}","bytes_read":{},"file_size":{},"encoding":"{}","content":"{}"}}"#,
                    json_escape_string(path_str),
                    slice.len(),
                    bytes.len(),
                    enc,
                    json_escape_string(&text)
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_fs_write" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let path_str = unescape_json_str(raw_path, &mut dec).to_string();
                let raw_content = json_get_str(arguments_json, "content").unwrap_or("");
                let content_str = unescape_json_str(raw_content, &mut dec).to_string();
                let enc = json_get_str(arguments_json, "encoding").unwrap_or("utf8");
                let create_dirs = json_get_bool(arguments_json, "create_dirs").unwrap_or(false);
                let Some(real) = self.resolve(&path_str) else {
                    send_tool_text(writer, id_raw, "Invalid or blocked path", true);
                    return;
                };
                if create_dirs {
                    if let Some(parent) = real.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                let data: Vec<u8> = if enc == "base64" {
                    let mut out = vec![0u8; content_str.len()];
                    let Some(n) = base64_decode(&content_str, &mut out) else {
                        send_tool_text(writer, id_raw, "Invalid base64 content", true);
                        return;
                    };
                    out[..n].to_vec()
                } else {
                    content_str.into_bytes()
                };
                let tmp = real.with_extension("tmp");
                if fs::write(&tmp, &data).and_then(|_| fs::rename(&tmp, &real)).is_err() {
                    send_tool_text(writer, id_raw, "Failed to write file atomically", true);
                    return;
                }
                let resp = format!(
                    r#"{{"ok":true,"path":"{}","bytes_written":{}}}"#,
                    json_escape_string(&path_str),
                    data.len()
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_fs_search" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let path_str = unescape_json_str(raw_path, &mut dec).to_string();
                let raw_pat = json_get_str(arguments_json, "pattern").unwrap_or("");
                let pat = unescape_json_str(raw_pat, &mut dec).to_ascii_lowercase();
                let Some(real) = self.resolve(&path_str) else {
                    send_tool_text(writer, id_raw, "Invalid or blocked path", true);
                    return;
                };
                let mut found = Vec::new();
                collect_search(&real, &path_str, &pat, 3, &mut found, 32);
                let quoted: Vec<String> = found
                    .iter()
                    .map(|s| format!("\"{}\"", json_escape_string(s)))
                    .collect();
                let resp = format!(r#"{{"ok":true,"count":{},"matches":[{}]}}"#, found.len(), quoted.join(","));
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_fs_delete" => {
                let raw_path = json_get_str(arguments_json, "path").unwrap_or("");
                let path_str = unescape_json_str(raw_path, &mut dec).to_string();
                let confirm = json_get_bool(arguments_json, "confirm").unwrap_or(false);
                if !confirm {
                    send_tool_text(writer, id_raw, "Deletion requires confirm=true", true);
                    return;
                }
                let Some(real) = self.resolve(&path_str) else {
                    send_tool_text(writer, id_raw, "Invalid or blocked path", true);
                    return;
                };
                if fs::remove_file(&real).is_err() {
                    send_tool_text(writer, id_raw, "Failed to delete file", true);
                    return;
                }
                let resp = format!(r#"{{"ok":true,"deleted":"{}"}}"#, json_escape_string(&path_str));
                send_tool_text(writer, id_raw, &resp, false);
            }
            _ => send_tool_text(writer, id_raw, "Unknown tool", true),
        }
    }
}

fn main() {
    let pin_str = env::args().nth(1).unwrap_or_else(|| "123456".to_string());
    let sandbox = PathBuf::from(env::args().nth(2).unwrap_or_else(|| {
        env::temp_dir().join("ps5-fs-mock-sandbox").display().to_string()
    }));
    for root in ROOT_NAMES {
        let _ = fs::create_dir_all(sandbox.join(root));
    }

    let mut pin = [0u8; 6];
    pin.copy_from_slice(&pin_str.as_bytes()[..6]);
    let mut auth = AuthGuard::new(pin);
    let mut handler = MockFsHandler { sandbox };
    let start = Instant::now();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    println!("READY {port}");
    let _ = std::io::stdout().flush();

    for stream in listener.incoming().flatten() {
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        if reader.read_line(&mut first).unwrap_or(0) == 0 {
            continue;
        }
        let Some(req) = parse_http_request_line(&first) else {
            continue;
        };
        let mut pin_hdr = String::new();
        let mut content_len = 0usize;
        loop {
            let mut h = String::new();
            let n = reader.read_line(&mut h).unwrap_or(0);
            if n == 0 || h == "\r\n" || h == "\n" {
                break;
            }
            if let Some(p) = parse_pin_header(&h) {
                pin_hdr = p.to_string();
            } else if let Some(cl) = parse_content_length_header(&h) {
                content_len = cl;
            }
        }
        let mut body_bytes = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body_bytes).is_err() {
            continue;
        }
        let body = String::from_utf8_lossy(&body_bytes).to_string();

        if req.method == HttpMethod::Options {
            send_cors_preflight(&mut writer);
        } else if req.path == "/mcp" || req.path == "/mcp/" {
            if req.method == HttpMethod::Get || req.method == HttpMethod::Delete {
                handle_mcp_http(req.method, "", &mut handler, &mut writer);
                continue;
            }
            if pin_hdr.is_empty() {
                send_pin_required(&mut writer);
                continue;
            }
            match auth.verify(pin_hdr.as_bytes(), start.elapsed().as_millis() as u64) {
                AuthOutcome::Accepted => handle_mcp_http(req.method, &body, &mut handler, &mut writer),
                other => send_auth_failure(&mut writer, other),
            }
        } else {
            send_http_response(&mut writer, "404 Not Found", "application/json", b"{\"ok\":false}", true);
        }
    }
}
