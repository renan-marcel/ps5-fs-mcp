"""Official MCP Python SDK E2E test for ps5-fs-mcp (Streamable HTTP)."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.asyncio
async def test_ps5_fs_mcp_e2e(tmp_path: Path) -> None:
    pin = "424242"
    sandbox = tmp_path / "ps5_sandbox"
    proc = subprocess.Popen(
        [
            "cargo",
            "run",
            "--quiet",
            "-p",
            "ps5-fs-core",
            "--example",
            "mock_fs_mcp",
            "--",
            pin,
            str(sandbox),
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        assert ready.startswith("READY "), f"unexpected startup: {ready}"
        port = int(ready.split()[1])
        url = f"http://127.0.0.1:{port}/mcp"

        async with httpx.AsyncClient() as raw:
            r = await raw.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert r.status_code == 401

        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {pin}"}) as hc:
            async with streamable_http_client(url, http_client=hc) as (r, w):
                async with ClientSession(r, w) as s:
                    init = await s.initialize()
                    assert init.server_info.name == "ps5-fsd"

                    tools = await s.list_tools()
                    names = {t.name for t in tools.tools}
                    assert names == {
                        "ps5_fs_status",
                        "ps5_fs_list",
                        "ps5_fs_stat",
                        "ps5_fs_read",
                        "ps5_fs_write",
                        "ps5_fs_search",
                        "ps5_fs_delete",
                    }

                    # Security guardrails: traversal and pin.txt blocked
                    bad1 = await s.call_tool("ps5_fs_read", {"path": "data/../etc/passwd"})
                    assert bad1.is_error is True
                    bad2 = await s.call_tool("ps5_fs_read", {"path": "data/ps5launcher/pin.txt"})
                    assert bad2.is_error is True

                    # Atomic UTF-8 write + stat with SHA-256 + read
                    content = "renderer=radv\nvsync=1\n"
                    wres = json.loads(
                        (
                            await s.call_tool(
                                "ps5_fs_write",
                                {
                                    "path": "homebrew/vktest/config.ini",
                                    "content": content,
                                    "create_dirs": True,
                                },
                            )
                        ).content[0].text
                    )
                    assert wres["ok"] is True
                    assert wres["bytes_written"] == len(content)

                    stat = json.loads(
                        (
                            await s.call_tool(
                                "ps5_fs_stat",
                                {"path": "homebrew/vktest/config.ini", "sha256": True},
                            )
                        ).content[0].text
                    )
                    assert stat["sha256"] == hashlib.sha256(content.encode()).hexdigest()

                    rd = json.loads(
                        (
                            await s.call_tool(
                                "ps5_fs_read",
                                {"path": "homebrew/vktest/config.ini", "encoding": "base64"},
                            )
                        ).content[0].text
                    )
                    assert base64.b64decode(rd["content"]).decode() == content

                    # Search
                    srch = json.loads(
                        (
                            await s.call_tool(
                                "ps5_fs_search", {"path": "homebrew", "pattern": "config"}
                            )
                        ).content[0].text
                    )
                    assert srch["count"] == 1

                    # Delete without confirm fails; with confirm=True succeeds
                    d_no = await s.call_tool(
                        "ps5_fs_delete",
                        {"path": "homebrew/vktest/config.ini", "confirm": False},
                    )
                    assert d_no.is_error is True

                    d_ok = json.loads(
                        (
                            await s.call_tool(
                                "ps5_fs_delete",
                                {"path": "homebrew/vktest/config.ini", "confirm": True},
                            )
                        ).content[0].text
                    )
                    assert d_ok["ok"] is True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
