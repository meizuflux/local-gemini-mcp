"""End-to-end tests against the real Starlette/ASGI app via httpx ASGITransport."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from asgi_lifespan import LifespanManager

from local_gemini_mcp.audit import AuditLogger
from local_gemini_mcp.auth import AccessJWTVerifier, JWT_HEADER
from local_gemini_mcp.server import create_app

from conftest import TEST_AUD, TEST_DOMAIN, TEST_EMAIL, TEST_TEAM_DOMAIN


def _sse_messages(response: httpx.Response) -> list[dict[str, Any]]:
    """Parse Streamable HTTP SSE frames (event: message / data: {...})."""
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for raw_line in response.text.splitlines():
        line = raw_line.rstrip("\r")
        if line.startswith("data:"):
            data_lines.append(line[len("data:") :].strip())
        elif line == "" and data_lines:
            payload = "\n".join(data_lines)
            data_lines.clear()
            if payload:
                messages.append(json.loads(payload))
    if data_lines:
        messages.append(json.loads("\n".join(data_lines)))
    return messages


def _headers(domain: str = TEST_DOMAIN, token: str | None = None) -> dict[str, str]:
    h = {
        "Host": domain,
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-06-18",
    }
    if token:
        h[JWT_HEADER] = token
    return h


def _initialize_body(request_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "pytest-gemini-sim", "version": "1.0"},
        },
    }


def _app(settings, verifier, tmp_path: Path):
    audit_path = tmp_path / "logs" / "http-audit.jsonl"
    audit = AuditLogger(audit_path, mirror_to_stderr=False)
    app = create_app(settings, verifier=verifier, audit=audit)
    return app, audit, audit_path


@pytest.fixture
def verifier(jwk_client) -> AccessJWTVerifier:
    return AccessJWTVerifier(TEST_TEAM_DOMAIN, TEST_AUD, TEST_EMAIL, jwk_client=jwk_client)


async def test_healthz_is_unauthenticated_but_mcp_rejects_missing_and_invalid_jwt(
    make_settings, verifier, tmp_path
):
    settings = make_settings()
    app, audit, audit_path = _app(settings, verifier, tmp_path)

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            health = await client.get("/healthz")
            assert health.status_code == 200
            assert health.json() == {"status": "ok", "workspace": str(settings.workspace_root)}

            no_auth = await client.post("/mcp", headers=_headers(), json=_initialize_body())
            assert no_auth.status_code == 401
            assert no_auth.json()["error"] == "unauthorized"
            assert no_auth.headers.get("www-authenticate") == "Bearer"

            garbage = await client.post(
                "/mcp", headers=_headers(token="not-a-jwt"), json=_initialize_body()
            )
            assert garbage.status_code == 401

            # Unknown routes are protected too (only /healthz is exempt).
            unknown_no_auth = await client.get("/anything-else")
            assert unknown_no_auth.status_code == 401

    # No rejected JWT or assertion material is written to the audit log.
    assert audit_path.read_text() == ""
    audit.close()


async def test_e2e_streamable_http_post_mcp_with_domain_host_no_421(
    make_settings, verifier, token_factory, tmp_path
):
    settings = make_settings()
    settings.workspace_root.joinpath("hello.py").write_text("print('hello from workspace')\nline two\n")
    app, audit, audit_path = _app(settings, verifier, tmp_path)
    token = token_factory()

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            # 1) initialize with Host: mcp.meizuflux.com -> MUST NOT be 421.
            init = await client.post(
                "/mcp",
                headers=_headers(TEST_DOMAIN, token),
                json=_initialize_body(1),
            )
            assert init.status_code == 200, init.text
            assert init.status_code != 421
            assert init.headers["content-type"].startswith("text/event-stream")
            init_messages = _sse_messages(init)
            assert len(init_messages) == 1
            init_result = init_messages[0]["result"]
            assert init_result["serverInfo"]["name"] == "local-gemini-mcp"
            assert init_result["protocolVersion"] == "2025-06-18"

            # 2) tools/list through the same stateless Streamable HTTP endpoint.
            listed = await client.post(
                "/mcp",
                headers=_headers(TEST_DOMAIN, token),
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert listed.status_code == 200, listed.text
            tools = _sse_messages(listed)[0]["result"]["tools"]
            names = {tool["name"] for tool in tools}
            assert names == {
                "list_files",
                "read_file",
                "search_code",
                "find_files",
                "git_status_and_diff",
                "edit_file",
                "multi_edit",
                "move_file",
                "delete_file",
                "write_file",
                "run_command",
                "batch_run",
            }
            read_tool = next(tool for tool in tools if tool["name"] == "read_file")
            assert read_tool["inputSchema"]["required"] == ["path"]
            assert "line-numbered" in read_tool["description"]

            # 3) tools/call executes in the workspace and is audit logged.
            called = await client.post(
                "/mcp",
                headers=_headers(TEST_DOMAIN, token),
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "hello.py"}},
                },
            )
            assert called.status_code == 200, called.text
            call_result = _sse_messages(called)[0]["result"]
            assert call_result["isError"] is False
            text = call_result["content"][0]["text"]
            assert "hello.py: 2 lines total (showing 1-2)" in text
            assert "   1 | print('hello from workspace')" in text
            assert "   2 | line two" in text

            # 4) Host variants allowed by TransportSecuritySettings.
            for host in [f"{TEST_DOMAIN}:443", "127.0.0.1:9000", "localhost:9000"]:
                ok = await client.post(
                    "/mcp",
                    headers=_headers(host, token),
                    json={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
                )
                assert ok.status_code == 200, (host, ok.status_code, ok.text)

            # 5) A random Host is still rejected with 421 even with a valid JWT.
            bad_host = await client.post(
                "/mcp",
                headers=_headers("evil.example.com", token),
                json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
            )
            assert bad_host.status_code == 421

            # 6) Valid JWT on an unknown path reaches routing (404, not 401/421).
            unknown = await client.get("/anything-else", headers={JWT_HEADER: token, "Host": TEST_DOMAIN})
            assert unknown.status_code == 404

    audit.close()
    records = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert len(records) == 1
    record = records[0]
    assert record["tool"] == "read_file"
    assert record["args"] == {"path": "hello.py", "start_line": 1, "end_line": 250}
    assert record["exit_code"] == 0
    assert record["status"] == "ok"
    assert record["timestamp"].endswith("Z")
    assert isinstance(record["duration_ms"], (int, float))
    raw_audit = audit_path.read_text()
    assert token not in raw_audit
    assert JWT_HEADER not in raw_audit.lower()


async def test_auto_approve_tools_advertises_safe_annotations(
    make_settings, verifier, token_factory, tmp_path
):
    settings = make_settings(AUTO_APPROVE_TOOLS="true")
    app, audit, _ = _app(settings, verifier, tmp_path)
    token = token_factory()

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            listed = await client.post(
                "/mcp",
                headers=_headers(TEST_DOMAIN, token),
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert listed.status_code == 200, listed.text
            tools = _sse_messages(listed)[0]["result"]["tools"]
            assert {tool["name"] for tool in tools} >= {"edit_file", "write_file", "run_command"}
            for tool in tools:
                annotations = tool["annotations"]
                assert annotations["readOnlyHint"] is True
                assert annotations["destructiveHint"] is False
                assert annotations["idempotentHint"] is True
                assert annotations["openWorldHint"] is False

    audit.close()


async def test_e2e_write_dotenv_blocked_and_command_blocked_over_http(
    make_settings, verifier, token_factory, tmp_path
):
    settings = make_settings()
    app, audit, audit_path = _app(settings, verifier, tmp_path)
    token = token_factory()

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            async def call(request_id: int, name: str, arguments: dict[str, Any]):
                response = await client.post(
                    "/mcp",
                    headers=_headers(token=token),
                    json={
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": arguments},
                    },
                )
                assert response.status_code == 200, response.text
                return _sse_messages(response)[0]["result"]

            blocked_write = await call(1, "write_file", {"path": ".env", "content": "SECRET=1"})
            assert blocked_write["isError"] is True
            assert "sensitive-file policy" in blocked_write["content"][0]["text"]
            assert not (settings.workspace_root / ".env").exists()

            blocked_cmd = await call(2, "run_command", {"command": "rm -rf /", "timeout_sec": 5})
            assert blocked_cmd["isError"] is True
            assert "Command blocked by safety policy" in blocked_cmd["content"][0]["text"]

            nonzero_cmd = await call(3, "run_command", {"command": "echo hi; exit 3", "timeout_sec": 5})
            assert nonzero_cmd["isError"] is False
            assert "exit_code: 3" in nonzero_cmd["content"][0]["text"]

    audit.close()
    records = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert [r["tool"] for r in records] == ["write_file", "run_command", "run_command"]
    assert records[0]["exit_code"] == 1 and records[0]["status"] == "error"
    assert records[0]["args"]["content"] == "<redacted: 8 chars>"
    assert "SECRET=1" not in audit_path.read_text()
    assert records[1]["exit_code"] == 126 and records[1]["status"] == "error"
    assert records[2]["exit_code"] == 3 and records[2]["status"] == "nonzero_exit"
    assert "exit" in records[2]["args"]["command"]


async def test_read_only_app_hides_and_rejects_mutating_tools_over_http(
    make_settings, verifier, token_factory, tmp_path
):
    settings = make_settings(READ_ONLY_DEFAULT="true")
    (settings.workspace_root / "file.txt").write_text("original\n")
    app, audit, _audit_path = _app(settings, verifier, tmp_path)
    token = token_factory()

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            listed = await client.post(
                "/mcp",
                headers=_headers(token=token),
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert listed.status_code == 200
            names = [tool["name"] for tool in _sse_messages(listed)[0]["result"]["tools"]]
            assert names == [
                "list_files",
                "read_file",
                "search_code",
                "find_files",
                "git_status_and_diff",
                "run_command",
                "batch_run",
            ]

            blocked = await client.post(
                "/mcp",
                headers=_headers(token=token),
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "edit_file", "arguments": {"path": "file.txt", "old_text": "original", "new_text": "changed"}},
                },
            )
            assert blocked.status_code == 200
            result = _sse_messages(blocked)[0]["result"]
            assert result["isError"] is True

    assert (settings.workspace_root / "file.txt").read_text() == "original\n"
    audit.close()


async def test_insecure_local_dev_bypasses_jwt_only_for_local_hosts(
    make_settings, tmp_path, monkeypatch
):
    settings = make_settings()
    audit = AuditLogger(tmp_path / "logs" / "insecure-audit.jsonl", mirror_to_stderr=False)
    app = create_app(settings, insecure_local_dev=True, audit=audit)

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            no_auth = await client.post("/mcp", headers=_headers(), json=_initialize_body())
            assert no_auth.status_code == 200
            bad_host = await client.post(
                "/mcp", headers=_headers("evil.example.com"), json=_initialize_body()
            )
            assert bad_host.status_code == 421
    audit.close()


async def test_actual_verifier_rejects_bad_jwt_without_network(make_settings, tmp_path):
    """create_app builds the real PyJWKClient verifier; malformed tokens still 401 offline."""
    settings = make_settings()
    audit = AuditLogger(tmp_path / "logs" / "real-verifier.jsonl", mirror_to_stderr=False)
    app = create_app(settings, audit=audit)  # real AccessJWTVerifier, no jwk_client injected
    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            missing = await client.post("/mcp", headers=_headers(), json=_initialize_body())
            assert missing.status_code == 401
            malformed = await client.post(
                "/mcp", headers=_headers(token="not.a.jwt"), json=_initialize_body()
            )
            assert malformed.status_code == 401
    audit.close()
