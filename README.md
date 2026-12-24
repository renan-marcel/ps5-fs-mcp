# ps5-fs-mcp

**Native `#![no_std]` Rust PS5 Safe Filesystem MCP Server (`ps5-fsd.elf`)** for the [PS5 MCP Suite](https://renan-marcel.github.io/ps5-mcp-suite/).

Runs **MCP Streamable HTTP (`2025-03-26`)** directly on the PS5 (port `9097`, zero PC proxy required!) powered by [`ps5-mcp-core`](https://github.com/renan-marcel/ps5-mcp-core) + [`PS5_PayloadSDK`](https://github.com/renan-marcel/PS5_PayloadSDK), plus an embedded Web File Browser at `http://IP_DO_PS5:9097/`.

## Security Guardrails

- Restricted to 4 explicit logical roots: `data` (`/data`), `temp` (`/user/temp`), `homebrew` (`/data/homebrew`), and `downloads` (`/user/download`).
- Strict path traversal (`..`), hidden dotfile, and `pin.txt` blocking in both Rust (`ps5-fs-core`) and C (`fs_shim.c`).
- Atomic writes (`<file>.ps5fs.tmp` + `fsync` + `rename`).
- Destructive deletion requires `confirm: true` and never deletes root directories.
- 6-digit PIN (`/data/ps5-fs-mcp/pin.txt`, `0600`) with 5-try 30s lockout and `--quiet` flag.

## MCP Tools (7)

| Tool | Description |
| :--- | :--- |
| `ps5_fs_status` | Firmware, version, allowed roots, and free disk space on `/data` and `/user`. |
| `ps5_fs_list` | List files and directories inside a logical PS5 path with optional search filter. |
| `ps5_fs_stat` | Metadata (type, size, mode, mtime) + optional pure-Rust SHA-256 digest (<= 2 MiB). |
| `ps5_fs_read` | Paginated bounded read (`offset`, `max_bytes <= 4096`) as UTF-8 or Base64. |
| `ps5_fs_write` | Atomic write (UTF-8 or Base64) with optional parent directory creation. |
| `ps5_fs_search` | Recursive search (up to depth 3) by case-insensitive filename substring. |
| `ps5_fs_delete` | Delete a regular file (requires `confirm: true`). |

## Quick Start

```bash
# Claude Code (replace IP_DO_PS5 and SEU_PIN)
claude mcp add --transport http ps5-fs http://IP_DO_PS5:9097/mcp \
  --header "Authorization: Bearer SEU_PIN"
```

## Build from Source

```powershell
.\build.ps1
```

## License

`GPL-3.0-only` — see [LICENSE.txt](LICENSE.txt).
