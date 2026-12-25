"""Focused tests for scripts/setup_cloudflare.py (no live Cloudflare access)."""

from __future__ import annotations

import copy
import importlib.util
import io
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "scripts" / "setup_cloudflare.py"


def _load_setup_module():
    spec = importlib.util.spec_from_file_location("setup_cloudflare_under_test", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


setup = _load_setup_module()

TEST_TOKEN = "cf-token-super-secret-do-not-print-1234567890"
ZONE_ID = "0123456789abcdef0123456789abcdef"
ACCOUNT_ID = "fedcba9876543210fedcba9876543210"
ROOT_ZONE = "meizuflux.com"
DOMAIN = "mcp.meizuflux.com"
EMAIL = "hello@meizuflux.com"
TEAM_DOMAIN = "https://meizuflux.cloudflareaccess.com"
TUNNEL_NAME = "local-gemini-mcp"


# ---------------------------------------------------------------------------
# Fake Cloudflare API backend (stateful httpx.MockTransport handler)
# ---------------------------------------------------------------------------


class FakeAPIError(Exception):
    def __init__(self, status: int, code: int, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


APP_WRITABLE_KEYS = {
    "name",
    "domain",
    "type",
    "destinations",
    "session_duration",
    "app_launcher_visible",
    "oauth_configuration",
    "policies",
}
APP_READ_ONLY_KEYS = {"id", "aud", "created_at", "updated_at", "account_id"}
POLICY_KEYS = {"id", "name", "decision", "include", "exclude", "require", "precedence"}


class FakeCloudflare:
    def __init__(self) -> None:
        self.zone = {
            "id": ZONE_ID,
            "name": ROOT_ZONE,
            "status": "active",
            "account": {"id": ACCOUNT_ID, "name": "Meizuflux"},
        }
        self.auth_domain = "meizuflux.cloudflareaccess.com"
        self.tunnels: list[dict[str, Any]] = []
        self.tunnel_configs: dict[str, dict[str, Any] | None] = {}
        self.dns_records: list[dict[str, Any]] = []
        self.reusable_policies: list[dict[str, Any]] = []
        self.legacy_policies: dict[str, dict[str, Any]] = {}
        self.apps: list[dict[str, Any]] = []
        self.requests: list[dict[str, Any]] = []
        self.deny: set[tuple[str, str]] = set()
        self.fail: dict[tuple[str, str], tuple[int, int, str]] = {}
        self.force_page_size: int | None = None
        self._counter = 0

    # -- helpers ---------------------------------------------------------
    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        if prefix == "tunnel":
            return f"{self._counter:08x}-1111-4111-8111-{self._counter:012x}"
        return f"{prefix}-{self._counter:04d}"

    def add_tunnel(self, name: str = TUNNEL_NAME, *, config_src: str = "cloudflare") -> dict[str, Any]:
        tunnel = {
            "id": self._next_id("tunnel"),
            "name": name,
            "config_src": config_src,
            "deleted_at": None,
            "status": "healthy",
        }
        self.tunnels.append(tunnel)
        return tunnel

    def add_reusable_policy(
        self,
        *,
        name: str,
        decision: str = "allow",
        include: list[dict[str, Any]] | None = None,
        require: list[Any] | None = None,
        exclude: list[Any] | None = None,
    ) -> dict[str, Any]:
        policy = {
            "id": self._next_id("policy"),
            "name": name,
            "decision": decision,
            "include": include if include is not None else [{"email": {"email": EMAIL}}],
            "exclude": exclude or [],
            "require": require or [],
            "reusable": True,
            "app_count": 0,
        }
        self.reusable_policies.append(policy)
        return policy

    def add_app(
        self,
        *,
        domain: str = DOMAIN,
        destinations: list[dict[str, Any]] | None = None,
        policy_refs: list[dict[str, Any]] | None = None,
        **overrides: Any,
    ) -> dict[str, Any]:
        self._counter += 1
        app = {
            "id": f"app-{self._counter:04d}",
            "aud": f"{self._counter:064x}",
            "name": f"Gemini MCP - {DOMAIN}",
            "domain": domain,
            "type": "self_hosted",
            "destinations": destinations
            if destinations is not None
            else [{"type": "public", "uri": DOMAIN}],
            "session_duration": "24h",
            "app_launcher_visible": False,
            "oauth_configuration": copy.deepcopy(setup.desired_oauth_configuration()),
            "policy_refs": [dict(ref) for ref in (policy_refs or [])],
        }
        app.update(overrides)
        self.apps.append(app)
        return app

    def _policy_map(self) -> dict[str, dict[str, Any]]:
        mapping = {p["id"]: p for p in self.reusable_policies}
        mapping.update(self.legacy_policies)
        return mapping

    def _serialize_policy_ref(self, ref: dict[str, Any]) -> dict[str, Any]:
        pid = ref["id"]
        policy = self._policy_map().get(pid)
        if policy is None:
            raise FakeAPIError(400, 1000, f"unknown policy id {pid}")
        out = dict(policy)
        out["precedence"] = ref.get("precedence")
        return out

    def _serialize_app(self, app: dict[str, Any]) -> dict[str, Any]:
        out = {k: copy.deepcopy(v) for k, v in app.items() if k != "policy_refs"}
        out["policies"] = [self._serialize_policy_ref(ref) for ref in app["policy_refs"]]
        return out

    def _store_policy_refs(self, refs: Any) -> list[dict[str, Any]]:
        if refs is None:
            return []
        if not isinstance(refs, list):
            raise FakeAPIError(400, 1000, "policies must be a list")
        stored: list[dict[str, Any]] = []
        for ref in refs:
            if not isinstance(ref, dict):
                raise FakeAPIError(400, 1000, "invalid policy reference")
            pid = ref.get("id")
            precedence = ref.get("precedence")
            if pid and (pid in self._policy_map()) and not ({"decision", "include"} & set(ref.keys())):
                stored.append({"id": pid, "precedence": precedence})
                continue
            is_inline = "decision" in ref and "include" in ref
            if not is_inline:
                raise FakeAPIError(400, 1000, f"unknown policy id {pid}")
            if pid and pid in self.legacy_policies:
                legacy = self.legacy_policies[pid]
                legacy.update({k: copy.deepcopy(v) for k, v in ref.items() if k in POLICY_KEYS})
            else:
                new_id = pid or self._next_id("legacy")
                self.legacy_policies[new_id] = {
                    **copy.deepcopy(ref),
                    "id": new_id,
                    "reusable": False,
                }
            stored.append({"id": pid or new_id, "precedence": precedence})
        return stored

    def _paginate(self, items: list[Any], params: dict[str, str]) -> tuple[list[Any], dict[str, int]]:
        page = max(1, int(params.get("page", 1)))
        per_page = max(1, int(params.get("per_page", 100)))
        if self.force_page_size:
            per_page = min(per_page, self.force_page_size)
        total = len(items)
        total_pages = (total + per_page - 1) // per_page if total else 0
        start = (page - 1) * per_page
        chunk = items[start : start + per_page]
        info = {
            "page": page,
            "per_page": per_page,
            "count": len(chunk),
            "total_count": total,
            "total_pages": total_pages,
        }
        return chunk, info

    def _ok(self, result: Any, info: dict[str, Any] | None = None) -> httpx.Response:
        body: dict[str, Any] = {"success": True, "errors": [], "messages": [], "result": result}
        if info is not None:
            body["result_info"] = info
        return httpx.Response(200, json=body)

    def _err(self, status: int, code: int, message: str) -> httpx.Response:
        return httpx.Response(
            status,
            json={
                "success": False,
                "errors": [{"code": code, "message": message}],
                "messages": [],
                "result": None,
            },
        )

    @property
    def mutating_requests(self) -> list[dict[str, Any]]:
        return [r for r in self.requests if r["method"] != "GET"]

    # -- HTTP handler ----------------------------------------------------
    def handler(self, request: httpx.Request) -> httpx.Response:
        prefix = "/client/v4"
        assert request.url.path.startswith(prefix + "/"), request.url.path
        path = request.url.path[len(prefix) :]
        method = request.method
        params = dict(request.url.params)
        body = json.loads(request.content) if request.content else None
        self.requests.append(
            {
                "method": method,
                "path": path,
                "params": params,
                "json": body,
                "authorization": request.headers.get("authorization"),
            }
        )
        try:
            return self._route(request, method, path, params, body)
        except FakeAPIError as exc:
            return self._err(exc.status, exc.code, exc.message)

    def _route(
        self,
        request: httpx.Request,
        method: str,
        path: str,
        params: dict[str, str],
        body: Any,
    ) -> httpx.Response:
        if request.headers.get("authorization") != f"Bearer {TEST_TOKEN}":
            return self._err(403, 10000, "Authentication error")
        for dm, dp in self.deny:
            if method == dm and path.startswith(dp):
                return self._err(403, 9109, "Invalid access token")
        for (fm, fp), (status, code, message) in self.fail.items():
            if method == fm and path.startswith(fp):
                return self._err(status, code, message)

        if method == "GET" and path == "/zones":
            return self._ok([self.zone])
        if method == "GET" and path == f"/accounts/{ACCOUNT_ID}/access/organizations":
            return self._ok({"auth_domain": self.auth_domain, "name": "Meizuflux"})

        if path == f"/accounts/{ACCOUNT_ID}/cfd_tunnel" and method == "GET":
            items = list(self.tunnels)
            if "name" in params:
                items = [t for t in items if t["name"] == params["name"]]
            if params.get("is_deleted") == "false":
                items = [t for t in items if not t.get("deleted_at")]
            chunk, info = self._paginate(items, params)
            return self._ok(copy.deepcopy(chunk), info)

        m = re.fullmatch(rf"/accounts/{ACCOUNT_ID}/cfd_tunnel/([^/]+)/configurations", path)
        if m:
            tid = m.group(1)
            if tid not in {t["id"] for t in self.tunnels}:
                raise FakeAPIError(404, 1033, "tunnel not found")
            if method == "GET":
                config = self.tunnel_configs.get(tid)
                result: dict[str, Any] = {"tunnel_id": tid, "account_id": ACCOUNT_ID, "version": 1}
                if config is not None:
                    result["config"] = copy.deepcopy(config)
                return self._ok(result)
            if method == "PUT":
                if not isinstance(body, dict) or "config" not in body:
                    raise FakeAPIError(400, 1000, "config is required")
                if "warp-routing" in body.get("config", {}):
                    raise FakeAPIError(400, 1000, "warp-routing is read-only")
                self.tunnel_configs[tid] = copy.deepcopy(body["config"])
                return self._ok({"tunnel_id": tid, "config": copy.deepcopy(body["config"])})

        if path == f"/zones/{ZONE_ID}/dns_records":
            if method == "GET":
                items = list(self.dns_records)
                if "name" in params:
                    items = [
                        r for r in items if r["name"].lower() == params["name"].lower().rstrip(".")
                    ]
                chunk, info = self._paginate(items, params)
                return self._ok(copy.deepcopy(chunk), info)
            if method == "POST":
                if not isinstance(body, dict) or body.get("type") != "CNAME":
                    raise FakeAPIError(400, 9005, "unsupported record")
                record = {
                    "id": self._next_id("dns"),
                    "type": body["type"],
                    "name": body["name"],
                    "content": body["content"],
                    "ttl": body.get("ttl", 1),
                    "proxied": bool(body.get("proxied")),
                }
                self.dns_records.append(record)
                return self._ok(copy.deepcopy(record))
        m = re.fullmatch(rf"/zones/{ZONE_ID}/dns_records/([^/]+)", path)
        if m and method == "PUT":
            rid = m.group(1)
            for index, record in enumerate(self.dns_records):
                if record["id"] == rid:
                    updated = {
                        "id": rid,
                        "type": body.get("type", record["type"]),
                        "name": body.get("name", record["name"]),
                        "content": body.get("content", record["content"]),
                        "ttl": body.get("ttl", record["ttl"]),
                        "proxied": body.get("proxied", record["proxied"]),
                    }
                    self.dns_records[index] = updated
                    return self._ok(copy.deepcopy(updated))
            raise FakeAPIError(404, 81044, "record not found")

        # ---- Access reusable policies ----
        if path == f"/accounts/{ACCOUNT_ID}/access/policies":
            if method == "GET":
                chunk, info = self._paginate(self.reusable_policies, params)
                return self._ok(copy.deepcopy(chunk), info)
            if method == "POST":
                if not isinstance(body, dict) or not {"name", "decision", "include"} <= set(body):
                    raise FakeAPIError(400, 12130, "invalid policy body")
                policy = {
                    "id": self._next_id("policy"),
                    "name": body["name"],
                    "decision": body["decision"],
                    "include": copy.deepcopy(body["include"]),
                    "exclude": copy.deepcopy(body.get("exclude") or []),
                    "require": copy.deepcopy(body.get("require") or []),
                    "reusable": True,
                    "app_count": 0,
                }
                self.reusable_policies.append(policy)
                return self._ok(copy.deepcopy(policy))
        m = re.fullmatch(rf"/accounts/{ACCOUNT_ID}/access/policies/([^/]+)", path)
        if m and method == "PUT":
            pid = m.group(1)
            for index, policy in enumerate(self.reusable_policies):
                if policy["id"] == pid:
                    updated = dict(policy)
                    for key in ("name", "decision", "include", "exclude", "require"):
                        if key in body:
                            updated[key] = copy.deepcopy(body[key])
                    self.reusable_policies[index] = updated
                    return self._ok(copy.deepcopy(updated))
            raise FakeAPIError(404, 12130, "policy not found")

        # ---- Access applications ----
        if path == f"/accounts/{ACCOUNT_ID}/access/apps":
            if method == "GET":
                serialized = [self._serialize_app(app) for app in self.apps]
                chunk, info = self._paginate(serialized, params)
                return self._ok(chunk, info)
            if method == "POST":
                if not isinstance(body, dict):
                    raise FakeAPIError(400, 1000, "invalid app body")
                bad = APP_READ_ONLY_KEYS & set(body.keys())
                if bad:
                    raise FakeAPIError(400, 1000, f"read-only field(s) sent: {sorted(bad)}")
                if body.get("type") != "self_hosted":
                    raise FakeAPIError(400, 12130, "unsupported application type")
                self._counter += 1
                app = {
                    "id": f"app-{self._counter:04d}",
                    "aud": f"{self._counter:064x}",
                    "name": body.get("name"),
                    "domain": body.get("domain"),
                    "type": body.get("type"),
                    "destinations": copy.deepcopy(body.get("destinations")),
                    "session_duration": body.get("session_duration", "24h"),
                    "app_launcher_visible": body.get("app_launcher_visible", True),
                    "oauth_configuration": copy.deepcopy(body.get("oauth_configuration") or {}),
                    "policy_refs": self._store_policy_refs(body.get("policies")),
                }
                self.apps.append(app)
                return self._ok(self._serialize_app(app))
        m = re.fullmatch(rf"/accounts/{ACCOUNT_ID}/access/apps/([^/]+)", path)
        if m:
            aid = m.group(1)
            app = next((a for a in self.apps if a["id"] == aid), None)
            if app is None:
                raise FakeAPIError(404, 12130, "application not found")
            if method == "GET":
                return self._ok(self._serialize_app(app))
            if method == "PUT":
                if not isinstance(body, dict):
                    raise FakeAPIError(400, 1000, "invalid app body")
                bad = APP_READ_ONLY_KEYS & set(body.keys())
                if bad:
                    raise FakeAPIError(400, 1000, f"read-only field(s) sent: {sorted(bad)}")
                for key in APP_WRITABLE_KEYS - {"policies"}:
                    if key in body:
                        app[key] = copy.deepcopy(body[key])
                if "policies" in body:
                    app["policy_refs"] = self._store_policy_refs(body["policies"])
                return self._ok(self._serialize_app(app))

        raise FakeAPIError(404, 7003, f"No route for {method} {path}")


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------


ENV_TEMPLATE = """\
# Header comment must be preserved.
DOMAIN=mcp.meizuflux.com
ROOT_ZONE=meizuflux.com
ALLOWED_EMAIL=hello@meizuflux.com

# Zero Trust team domain placeholder comment.
CF_TEAM_DOMAIN=https://<your-team>.cloudflareaccess.com

# Audience tag, filled automatically.
CF_ACCESS_AUD=

# Token is intentionally NOT in this file by default.
CLOUDFLARE_API_TOKEN={token}

TUNNEL_NAME=local-gemini-mcp
LOCAL_PORT=9000
WORKSPACE_ROOT=/tmp/workspace  # inline comment stays
"""


@pytest.fixture
def cloud() -> FakeCloudflare:
    return FakeCloudflare()


@pytest.fixture
def env_file(tmp_path: Path) -> Path:
    path = tmp_path / ".env"
    path.write_text(ENV_TEMPLATE.format(token=""), encoding="utf-8")
    return path


def make_env_file(tmp_path: Path, **overrides: str) -> Path:
    values = {
        "token": "",
        "team": "https://<your-team>.cloudflareaccess.com",
        "aud": "",
        "email": EMAIL,
    }
    values.update(overrides)
    text = (
        "# Header comment\n"
        "DOMAIN=mcp.meizuflux.com\n"
        "ROOT_ZONE=meizuflux.com\n"
        f"ALLOWED_EMAIL={values['email']}\n"
        f"CF_TEAM_DOMAIN={values['team']}\n"
        f"CF_ACCESS_AUD={values['aud']}\n"
        f"CLOUDFLARE_API_TOKEN={values['token']}\n"
        "TUNNEL_NAME=local-gemini-mcp\n"
        "LOCAL_PORT=9000\n"
        "OTHER=keep-me  # inline\n"
    )
    path = tmp_path / ".env"
    path.write_text(text, encoding="utf-8")
    return path


def make_runner(
    cloud: FakeCloudflare,
    *,
    list_rc: int = 0,
    create_rc: int = 0,
    create_creates: bool = True,
    list_extra: str = "",
):
    calls: list[dict[str, Any]] = []

    def runner(cmd, env, cwd):
        command = list(cmd)
        calls.append({"cmd": command, "env": dict(env), "cwd": Path(cwd)})
        if "list" in command:
            if list_rc != 0:
                return setup.CommandResult(list_rc, list_extra, "")
            lines = [
                "Listing Cloudflare Tunnels",
                "",
                "ID                                   Name                   Status    Created",
            ]
            for tunnel in cloud.tunnels:
                lines.append(
                    f"{tunnel['id']} {tunnel['name']} healthy 2026-01-15T10:30:00Z"
                )
            if not cloud.tunnels:
                lines.append("No tunnels found.")
            output = "\n".join(lines) + ("\n" + list_extra if list_extra else "")
            return setup.CommandResult(0, output, "")
        if "create" in command and len(command) >= 2 and command[-2] == "create":
            if create_rc != 0:
                return setup.CommandResult(create_rc, list_extra, "")
            if create_creates:
                cloud.add_tunnel(command[-1])
            return setup.CommandResult(0, f"Created tunnel {command[-1]}", "")
        raise AssertionError(f"unexpected command: {command}")

    runner.calls = calls  # type: ignore[attr-defined]
    return runner


def invoke(
    cloud: FakeCloudflare | None,
    env_file: Path,
    *args: str,
    environ: dict[str, str] | None = None,
    runner=None,
    which=None,
):
    out, err = io.StringIO(), io.StringIO()
    transport = httpx.MockTransport(cloud.handler) if cloud is not None else None
    rc = setup.main(
        ["--env-file", str(env_file), *args],
        environ={} if environ is None else environ,
        transport=transport,
        runner=runner,
        which=which if which is not None else (lambda _name: "/usr/bin/npx"),
        out=out,
        err=err,
    )
    return rc, out.getvalue(), err.getvalue()


def setup_complete_state(cloud: FakeCloudflare) -> dict[str, Any]:
    """Populate a cloud that already matches the desired end state."""

    tunnel = cloud.add_tunnel()
    cloud.tunnel_configs[tunnel["id"]] = {
        "ingress": [
            {"hostname": DOMAIN, "service": "http://127.0.0.1:9000"},
            {"service": "http_status:404"},
        ]
    }
    cloud.dns_records.append(
        {
            "id": "dns-existing",
            "type": "CNAME",
            "name": DOMAIN,
            "content": f"{tunnel['id']}.cfargotunnel.com",
            "ttl": 1,
            "proxied": True,
        }
    )
    policy = cloud.add_reusable_policy(name=f"Allow {EMAIL}")
    app = cloud.add_app(policy_refs=[{"id": policy["id"], "precedence": 1}])
    return {"tunnel": tunnel, "policy": policy, "app": app}


# ---------------------------------------------------------------------------
# CLI / config
# ---------------------------------------------------------------------------


def test_help_works() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--help"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    for flag in ("--dry-run", "--env-file", "--skip-tunnel-create"):
        assert flag in result.stdout
    assert "My Profile → API Tokens" in result.stdout
    assert "CF_ACCESS_AUD" in result.stdout


def test_load_config_precedence_defaults_and_redaction(tmp_path: Path, env_file: Path) -> None:
    env_file.write_text(
        "\n".join(
            [
                "DOMAIN=mcp.meizuflux.com",
                "ROOT_ZONE=meizuflux.com",
                "ALLOWED_EMAIL=file@meizuflux.com",
                "CF_TEAM_DOMAIN=https://team.cloudflareaccess.com/",
                "CLOUDFLARE_API_TOKEN=file-token",
                "LOCAL_PORT=9001",
            ]
        ),
        encoding="utf-8",
    )
    cfg = setup.load_config(
        env_file,
        environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN, "ALLOWED_EMAIL": "Hello@MeizuFlux.com"},
    )
    assert cfg.api_token == TEST_TOKEN  # real env wins over .env
    assert cfg.allowed_email == "Hello@MeizuFlux.com"
    assert cfg.team_domain == "https://team.cloudflareaccess.com"  # normalized, no trailing slash
    assert not cfg.team_domain_is_placeholder
    assert cfg.local_port == 9001
    assert cfg.service_url == "http://127.0.0.1:9001"
    assert cfg.mcp_url == f"https://{DOMAIN}/mcp"
    assert cfg.policy_name == "Allow Hello@MeizuFlux.com"
    assert TEST_TOKEN not in repr(cfg)

    # Missing file + empty environ -> defaults; placeholder team domain detected.
    defaults = setup.load_config(tmp_path / "missing.env", environ={})
    assert defaults.domain == DOMAIN
    assert defaults.root_zone == ROOT_ZONE
    assert defaults.allowed_email == EMAIL
    assert defaults.team_domain is None
    assert defaults.team_domain_is_placeholder
    assert defaults.tunnel_name == TUNNEL_NAME
    assert defaults.local_port == 9000
    assert defaults.api_token == ""

    placeholder = setup.load_config(
        env_file, environ={"CF_TEAM_DOMAIN": "https://<your-team>.cloudflareaccess.com"}
    )
    assert placeholder.team_domain is None
    assert placeholder.team_domain_is_placeholder


def test_load_config_validation_errors(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text("DOMAIN=https://mcp.meizuflux.com\n", encoding="utf-8")
    with pytest.raises(setup.ConfigError):
        setup.load_config(path, environ={})
    path.write_text("DOMAIN=other.example.com\nROOT_ZONE=meizuflux.com\n", encoding="utf-8")
    with pytest.raises(setup.ConfigError):
        setup.load_config(path, environ={})
    path.write_text("TUNNEL_NAME=--bad name\n", encoding="utf-8")
    with pytest.raises(setup.ConfigError):
        setup.load_config(path, environ={})


# ---------------------------------------------------------------------------
# Dry-run / offline plan
# ---------------------------------------------------------------------------


def test_offline_dry_run_prints_plan_and_makes_no_requests_or_file_writes(
    env_file: Path,
) -> None:
    before = env_file.read_bytes()

    def explode(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not run
        raise AssertionError("offline dry-run must not call the API")

    out, err = io.StringIO(), io.StringIO()
    rc = setup.main(
        ["--env-file", str(env_file), "--dry-run"],
        environ={},
        transport=httpx.MockTransport(explode),
        runner=lambda *a, **k: (_ for _ in ()).throw(AssertionError("wrangler must not run")),
        which=lambda _name: None,
        out=out,
        err=err,
    )
    stdout, stderr = out.getvalue(), err.getvalue()
    assert rc == 0, stderr
    assert env_file.read_bytes() == before
    assert "Offline plan" in stdout
    assert "npx --yes wrangler tunnel list" in stdout
    assert f"npx --yes wrangler tunnel create {TUNNEL_NAME}" in stdout
    assert "PUT /accounts/<account_id>/cfd_tunnel/<tunnel_id>/configurations" in stdout
    assert "http://127.0.0.1:9000" in stdout
    assert "CF_ACCESS_AUD" in stdout
    assert "My Profile → API Tokens" in stdout
    assert f"https://{DOMAIN}/mcp" in stdout


def test_dry_run_with_token_makes_no_mutating_requests_or_file_writes(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path)
    before = env_file.read_bytes()

    def no_wrangler(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("wrangler must not run during --dry-run")

    rc, stdout, stderr = invoke(
        cloud,
        env_file,
        "--dry-run",
        environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN},
        runner=no_wrangler,
        which=lambda _name: None,
    )
    assert rc == 0, stderr
    assert cloud.mutating_requests == []
    assert env_file.read_bytes() == before
    assert "[plan]" in stdout
    assert "would run: npx --yes wrangler tunnel list" in stdout
    assert f"would run: npx --yes wrangler tunnel create {TUNNEL_NAME}" in stdout
    assert "would create" in stdout
    assert "CF_ACCESS_AUD" in stdout
    assert TEST_TOKEN not in stdout + stderr
    # Read-only discovery did occur.
    paths = [(r["method"], r["path"]) for r in cloud.requests]
    assert ("GET", "/zones") in paths
    assert any(p.endswith("/access/organizations") for _, p in paths)


def test_dry_run_with_existing_resources_reads_and_plans_updates(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    state = setup_complete_state(cloud)
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN, aud="old-aud")
    before = env_file.read_bytes()

    rc, stdout, stderr = invoke(
        cloud,
        env_file,
        "--dry-run",
        environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN},
        runner=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no wrangler in dry-run")),
    )
    assert rc == 0, stderr
    assert cloud.mutating_requests == []
    assert env_file.read_bytes() == before
    assert "unchanged" in stdout  # ingress, DNS, policy, app all unchanged
    assert f"would update CF_ACCESS_AUD in .env (was 'old-aud' → {state['app']['aud']!r})" in stdout
    assert "dry-run" in stdout.lower()


# ---------------------------------------------------------------------------
# End-to-end idempotency
# ---------------------------------------------------------------------------


def test_full_setup_creates_everything_then_second_run_is_unchanged(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path)
    runner = make_runner(cloud)
    environ = {"CLOUDFLARE_API_TOKEN": TEST_TOKEN}

    rc, stdout, stderr = invoke(cloud, env_file, environ=environ, runner=runner)
    assert rc == 0, stderr + stdout
    assert TEST_TOKEN not in stdout + stderr
    assert [c["cmd"][2:] for c in runner.calls] == [
        ["wrangler", "tunnel", "list"],
        ["wrangler", "tunnel", "create", TUNNEL_NAME],
    ]
    assert runner.calls[0]["env"]["CLOUDFLARE_API_TOKEN"] == TEST_TOKEN
    assert runner.calls[0]["env"]["CLOUDFLARE_ACCOUNT_ID"] == ACCOUNT_ID
    assert TEST_TOKEN not in " ".join(" ".join(c["cmd"]) for c in runner.calls)

    # Tunnel remotely managed, ingress exact (no warp-routing sent).
    assert len(cloud.tunnels) == 1
    tunnel = cloud.tunnels[0]
    assert tunnel["name"] == TUNNEL_NAME
    assert tunnel["config_src"] == "cloudflare"
    assert cloud.tunnel_configs[tunnel["id"]] == {
        "ingress": [
            {"hostname": DOMAIN, "service": "http://127.0.0.1:9000"},
            {"service": "http_status:404"},
        ]
    }

    # DNS: proxied CNAME to the tunnel, TTL auto.
    assert len(cloud.dns_records) == 1
    record = cloud.dns_records[0]
    assert record["type"] == "CNAME"
    assert record["name"] == DOMAIN
    assert record["content"] == f"{tunnel['id']}.cfargotunnel.com"
    assert record["proxied"] is True
    assert record["ttl"] == 1

    # Access: one reusable policy, app with Managed OAuth and linked policy.
    assert len(cloud.reusable_policies) == 1
    policy = cloud.reusable_policies[0]
    assert policy["name"] == f"Allow {EMAIL}"
    assert policy["decision"] == "allow"
    assert policy["include"] == [{"email": {"email": EMAIL}}]
    assert len(cloud.apps) == 1
    app = cloud.apps[0]
    assert app["name"] == f"Gemini MCP - {DOMAIN}"
    assert app["domain"] == DOMAIN
    assert app["type"] == "self_hosted"
    assert app["destinations"] == [{"type": "public", "uri": DOMAIN}]
    assert app["session_duration"] == "24h"
    assert app["app_launcher_visible"] is False
    assert app["oauth_configuration"] == setup.desired_oauth_configuration()
    assert app["oauth_configuration"]["dynamic_client_registration"]["enabled"] is True
    assert set(app["oauth_configuration"]["dynamic_client_registration"]["allowed_uris"]) == {
        "https://oauth-redirect.googleusercontent.com/r/*",
        "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
        "https://oauth-redirect-test.googleusercontent.com/r/*",
        "https://oauth-redirect.googleusercontent.com/a/*",
        "https://oauth-redirect-sandbox.googleusercontent.com/a/*",
        "https://oauth-redirect-test.googleusercontent.com/a/*",
    }
    assert app["policy_refs"] == [{"id": policy["id"], "precedence": 1}]

    # App create payload only used writable fields accepted by create + update.
    app_post = next(r for r in cloud.requests if r["method"] == "POST" and r["path"].endswith("/access/apps"))
    assert set(app_post["json"].keys()) == {
        "name",
        "domain",
        "type",
        "destinations",
        "session_duration",
        "app_launcher_visible",
        "oauth_configuration",
        "policies",
    }
    tunnel_put = next(r for r in cloud.requests if r["method"] == "PUT" and r["path"].endswith("/configurations"))
    assert tunnel_put["json"] == {
        "config": {
            "ingress": [
                {"hostname": DOMAIN, "service": "http://127.0.0.1:9000"},
                {"service": "http_status:404"},
            ]
        }
    }

    # .env written atomically, comments preserved, token never written.
    env_text = env_file.read_text(encoding="utf-8")
    assert "# Header comment" in env_text
    assert "CF_TEAM_DOMAIN=https://meizuflux.cloudflareaccess.com" in env_text
    assert f"CF_ACCESS_AUD={app['aud']}" in env_text
    assert f"CLOUDFLARE_ACCOUNT_ID={ACCOUNT_ID}" in env_text
    assert "OTHER=keep-me  # inline" in env_text
    assert "CLOUDFLARE_API_TOKEN=\n" in env_text
    assert TEST_TOKEN not in env_text
    assert list(env_file.parent.glob(".env.*")) == []
    env_after_first = env_file.read_bytes()

    assert "created" in stdout
    assert f"https://{DOMAIN}/mcp" in stdout
    assert "bash scripts/dev.sh" in stdout
    assert "claude" not in stdout.lower()
    assert "Access policy" in stdout and "Access application" in stdout

    # Second run: nothing mutated, no Wrangler create, file untouched.
    cloud.requests.clear()
    runner.calls.clear()
    rc, stdout2, stderr2 = invoke(cloud, env_file, environ=environ, runner=runner)
    assert rc == 0, stderr2 + stdout2
    assert cloud.mutating_requests == []
    assert [c["cmd"][2:] for c in runner.calls] == [["wrangler", "tunnel", "list"]]
    assert env_file.read_bytes() == env_after_first
    assert "unchanged" in stdout2
    assert "created" not in stdout2

    # Third run with --skip-tunnel-create: no subprocess at all.
    cloud.requests.clear()
    runner.calls.clear()
    rc, stdout3, stderr3 = invoke(
        cloud, env_file, "--skip-tunnel-create", environ=environ, runner=runner
    )
    assert rc == 0, stderr3 + stdout3
    assert runner.calls == []
    assert cloud.mutating_requests == []


def test_update_existing_resources_then_unchanged(cloud: FakeCloudflare, tmp_path: Path) -> None:
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN)
    tunnel = cloud.add_tunnel()  # pre-created by the user (Wrangler list should skip create)
    cloud.tunnel_configs[tunnel["id"]] = {
        "ingress": [
            {"hostname": "old.example.com", "service": "http://127.0.0.1:1234"},
            {"service": "http_status:404"},
        ]
    }
    cloud.dns_records.append(
        {
            "id": "dns-1",
            "type": "CNAME",
            "name": DOMAIN,
            "content": "old.cfargotunnel.com",
            "ttl": 1,
            "proxied": False,
        }
    )
    old_policy = cloud.add_reusable_policy(
        name=f"Allow {EMAIL}",
        include=[{"email": {"email": "old@meizuflux.com"}}],
        require=[{"geo": {"country_code": "US"}}],
    )
    old_app = cloud.add_app(
        name="Old app name",
        session_duration="8h",
        app_launcher_visible=True,
        oauth_configuration={"enabled": False},
        policy_refs=[{"id": old_policy["id"], "precedence": 3}],
    )
    runner = make_runner(cloud)
    environ = {"CLOUDFLARE_API_TOKEN": TEST_TOKEN}

    rc, stdout, stderr = invoke(cloud, env_file, environ=environ, runner=runner)
    assert rc == 0, stderr + stdout
    assert [c["cmd"][2:] for c in runner.calls] == [["wrangler", "tunnel", "list"]]  # no create

    assert cloud.tunnel_configs[tunnel["id"]] == {
        "ingress": [
            {"hostname": DOMAIN, "service": "http://127.0.0.1:9000"},
            {"service": "http_status:404"},
        ]
    }
    assert cloud.dns_records[0]["content"] == f"{tunnel['id']}.cfargotunnel.com"
    assert cloud.dns_records[0]["proxied"] is True
    assert len(cloud.reusable_policies) == 1  # updated in place, not duplicated
    assert cloud.reusable_policies[0]["id"] == old_policy["id"]
    assert cloud.reusable_policies[0]["include"] == [{"email": {"email": EMAIL}}]
    assert cloud.reusable_policies[0]["require"] == []
    assert len(cloud.apps) == 1
    assert cloud.apps[0]["id"] == old_app["id"]
    assert cloud.apps[0]["name"] == f"Gemini MCP - {DOMAIN}"
    assert cloud.apps[0]["session_duration"] == "24h"
    assert cloud.apps[0]["oauth_configuration"] == setup.desired_oauth_configuration()
    assert cloud.apps[0]["policy_refs"] == [{"id": old_policy["id"], "precedence": 1}]
    assert "Tunnel ingress: updated" in stdout
    assert "DNS record: updated" in stdout
    assert "Access policy" in stdout and "updated" in stdout
    assert "Access application" in stdout and "updated" in stdout
    env_text = env_file.read_text(encoding="utf-8")
    assert f"CF_ACCESS_AUD={cloud.apps[0]['aud']}" in env_text

    cloud.requests.clear()
    runner.calls.clear()
    rc, stdout2, stderr2 = invoke(cloud, env_file, environ=environ, runner=runner)
    assert rc == 0, stderr2 + stdout2
    assert cloud.mutating_requests == []
    assert env_file.read_text(encoding="utf-8") == env_text


# ---------------------------------------------------------------------------
# Access policy matching / dedupe / preservation
# ---------------------------------------------------------------------------


def test_setup_reconciles_gemini_redirect_uris_for_managed_oauth_dcr(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    state = setup_complete_state(cloud)
    # Simulate an app created before the allowlist fix: DCR on, no allowed URIs.
    state["app"]["oauth_configuration"] = {
        "enabled": True,
        "dynamic_client_registration": {
            "enabled": True,
            "allow_any_on_localhost": True,
            "allow_any_on_loopback": True,
        },
    }
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN, aud=state["app"]["aud"])
    runner = make_runner(cloud)

    rc, stdout, stderr = invoke(
        cloud, env_file, environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN}, runner=runner
    )
    assert rc == 0, stderr + stdout
    app = cloud.apps[0]
    assert app["oauth_configuration"] == setup.desired_oauth_configuration()
    allowed = app["oauth_configuration"]["dynamic_client_registration"]["allowed_uris"]
    assert allowed == list(setup.GEMINI_REDIRECT_URIS)
    app_puts = [
        r
        for r in cloud.requests
        if r["method"] == "PUT" and r["path"].endswith(f"/access/apps/{app['id']}")
    ]
    assert len(app_puts) == 1
    assert app_puts[0]["json"]["oauth_configuration"] == setup.desired_oauth_configuration()

    # A second run sees all six URIs and makes no mutating calls.
    cloud.requests.clear()
    rc, stdout2, stderr2 = invoke(
        cloud, env_file, environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN}, runner=runner
    )
    assert rc == 0, stderr2 + stdout2
    assert cloud.mutating_requests == []
    assert "unchanged" in stdout2


def test_existing_extra_oauth_redirect_uris_are_preserved(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    state = setup_complete_state(cloud)
    extra_uri = "https://claude.ai/api/mcp/auth_callback"
    state["app"]["oauth_configuration"]["dynamic_client_registration"]["allowed_uris"].append(extra_uri)
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN, aud=state["app"]["aud"])
    runner = make_runner(cloud)

    # With all Gemini URIs + an extra client URI present, the app is unchanged.
    rc, stdout, stderr = invoke(
        cloud, env_file, environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN}, runner=runner
    )
    assert rc == 0, stderr + stdout
    assert cloud.mutating_requests == []
    assert extra_uri in cloud.apps[0]["oauth_configuration"]["dynamic_client_registration"]["allowed_uris"]

    # Force an app update; the unrelated redirect URI must survive the PUT.
    cloud.apps[0]["name"] = "Old name"
    cloud.requests.clear()
    rc, stdout2, stderr2 = invoke(
        cloud, env_file, environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN}, runner=runner
    )
    assert rc == 0, stderr2 + stdout2
    allowed = cloud.apps[0]["oauth_configuration"]["dynamic_client_registration"]["allowed_uris"]
    assert extra_uri in allowed
    assert all(uri in allowed for uri in setup.GEMINI_REDIRECT_URIS)
    assert cloud.apps[0]["name"] == f"Gemini MCP - {DOMAIN}"
    assert cloud.mutating_requests  # the forced update happened


def test_policy_matching_helpers() -> None:
    email = EMAIL
    exact = {
        "decision": "allow",
        "include": [{"email": {"email": "Hello@MeizuFlux.com"}}],
        "exclude": [],
        "require": [],
    }
    assert setup.policy_matches_email_allow(exact, email)
    assert setup.policy_is_exact_email_allow(exact, email)
    assert not setup.policy_is_broad_allow(exact)

    # everyones / other emails do not match the allowed email.
    everyone = {"decision": "allow", "include": [{"everyone": {}}]}
    assert not setup.policy_matches_email_allow(everyone, email)
    assert not setup.policy_is_exact_email_allow(everyone, email)
    assert setup.policy_is_broad_allow(everyone)

    other_email = {"decision": "allow", "include": [{"email": {"email": "other@meizuflux.com"}}]}
    assert not setup.policy_matches_email_allow(other_email, email)

    deny = {"decision": "deny", "include": [{"email": {"email": email}}]}
    assert not setup.policy_matches_email_allow(deny, email)
    assert not setup.policy_is_exact_email_allow(deny, email)

    # matches email but broader (extra include rule / everyone) -> not exact.
    broader = {
        "decision": "allow",
        "include": [{"email": {"email": email}}, {"everyone": {}}],
    }
    assert setup.policy_matches_email_allow(broader, email)
    assert not setup.policy_is_exact_email_allow(broader, email)

    extra_restriction = {
        "decision": "allow",
        "include": [{"email": {"email": email}}],
        "require": [{"geo": {"country_code": "US"}}],
    }
    assert setup.policy_matches_email_allow(extra_restriction, email)
    assert not setup.policy_is_exact_email_allow(extra_restriction, email)


def test_policy_dedupe_and_preserve_other_policies(cloud: FakeCloudflare, tmp_path: Path) -> None:
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN)
    tunnel = cloud.add_tunnel()
    cloud.tunnel_configs[tunnel["id"]] = {
        "ingress": [
            {"hostname": DOMAIN, "service": "http://127.0.0.1:9000"},
            {"service": "http_status:404"},
        ]
    }
    cloud.dns_records.append(
        {
            "id": "dns-1",
            "type": "CNAME",
            "name": DOMAIN,
            "content": f"{tunnel['id']}.cfargotunnel.com",
            "ttl": 1,
            "proxied": True,
        }
    )
    canonical = cloud.add_reusable_policy(name=f"Allow {EMAIL}")
    duplicate = cloud.add_reusable_policy(
        name="Team allow (duplicate)",
        include=[{"email": {"email": "HELLO@meizuflux.com"}}],
    )
    everyone = cloud.add_reusable_policy(name="Everyone", include=[{"everyone": {}}])
    deny = cloud.add_reusable_policy(
        name="Block contractors", decision="deny", include=[{"everyone": {}}]
    )
    cloud.add_app(
        policy_refs=[
            {"id": duplicate["id"], "precedence": 1},
            {"id": everyone["id"], "precedence": 2},
            {"id": deny["id"], "precedence": 3},
            {"id": canonical["id"], "precedence": 4},
        ]
    )
    runner = make_runner(cloud)
    environ = {"CLOUDFLARE_API_TOKEN": TEST_TOKEN}

    rc, stdout, stderr = invoke(cloud, env_file, environ=environ, runner=runner)
    assert rc == 0, stderr + stdout
    app = cloud.apps[0]
    assert app["policy_refs"] == [
        {"id": canonical["id"], "precedence": 1},
        {"id": everyone["id"], "precedence": 2},
        {"id": deny["id"], "precedence": 3},
    ]
    # No policy objects deleted or newly created; duplicate policy still exists, just detached.
    assert len(cloud.reusable_policies) == 4
    assert not any(r["method"] == "DELETE" for r in cloud.requests)
    assert "Removing extra matching policy" in stderr
    assert "Broad allow policy detected" in stderr
    assert "Everyone" in stderr and "everyone" in stderr
    assert "keeps existing policies not managed by this script" in stderr
    assert "Block contractors" in stderr

    cloud.requests.clear()
    rc, stdout2, stderr2 = invoke(cloud, env_file, environ=environ, runner=runner)
    assert rc == 0, stderr2 + stdout2
    assert cloud.mutating_requests == []  # stable on repeated runs
    assert "Removing extra matching policy" not in stderr2  # duplicate no longer attached
    assert "Broad allow policy detected" in stderr2  # still reported every run


def test_existing_exact_policy_reused_case_insensitively_and_app_matched_by_destination(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN)
    tunnel = cloud.add_tunnel()
    cloud.tunnel_configs[tunnel["id"]] = {
        "ingress": [
            {"hostname": DOMAIN, "service": "http://127.0.0.1:9000"},
            {"service": "http_status:404"},
        ]
    }
    cloud.dns_records.append(
        {
            "id": "dns-1",
            "type": "CNAME",
            "name": DOMAIN,
            "content": f"{tunnel['id']}.cfargotunnel.com",
            "ttl": 1,
            "proxied": True,
        }
    )
    existing_policy = cloud.add_reusable_policy(
        name="My existing email allow",
        include=[{"email": {"email": "HELLO@MeizuFlux.com"}}],
    )
    # App matched through destinations (domain points elsewhere); metadata otherwise desired.
    cloud.add_app(
        domain="other.example.com",
        policy_refs=[{"id": existing_policy["id"], "precedence": 1}],
    )

    rc, stdout, stderr = invoke(
        cloud, env_file, environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN}, runner=make_runner(cloud)
    )
    assert rc == 0, stderr + stdout
    # The app was matched through its destinations and is normalised to the desired app body;
    # its existing exact allow policy (case-insensitive email) is reused, not duplicated.
    assert [r["method"] for r in cloud.mutating_requests] == ["PUT"]
    assert cloud.mutating_requests[0]["path"].endswith(f"/access/apps/{cloud.apps[0]['id']}")
    assert len(cloud.reusable_policies) == 1  # reused, no canonical duplicate created
    assert len(cloud.apps) == 1
    assert cloud.apps[0]["domain"] == DOMAIN
    assert cloud.apps[0]["destinations"] == [{"type": "public", "uri": DOMAIN}]
    assert cloud.apps[0]["policy_refs"] == [{"id": existing_policy["id"], "precedence": 1}]
    assert "Access policy" in stdout and "unchanged" in stdout
    app = cloud.apps[0]
    assert f"CF_ACCESS_AUD={app['aud']}" in env_file.read_text(encoding="utf-8")

    cloud.requests.clear()
    rc, stdout2, stderr2 = invoke(
        cloud, env_file, environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN}, runner=make_runner(cloud)
    )
    assert rc == 0, stderr2 + stdout2
    assert cloud.mutating_requests == []


def test_existing_policy_updated_when_attached_canonical_policy_is_not_exact(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN)
    state = setup_complete_state(cloud)
    # Attach a second (non-exact) matching policy; canonical exact should win and other detached.
    broad = cloud.add_reusable_policy(
        name="Broad email", include=[{"email": {"email": EMAIL}}, {"email_domain": {"domain": "meizuflux.com"}}]
    )
    cloud.apps[0]["policy_refs"] = [
        {"id": broad["id"], "precedence": 1},
        {"id": state["policy"]["id"], "precedence": 2},
    ]
    rc, stdout, stderr = invoke(
        cloud, env_file, environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN}, runner=make_runner(cloud)
    )
    assert rc == 0, stderr + stdout
    assert cloud.apps[0]["policy_refs"] == [{"id": state["policy"]["id"], "precedence": 1}]
    assert len(cloud.reusable_policies) == 2  # broad policy still exists in account
    assert "Removing extra matching policy" in stderr


def test_pagination_finds_apps_and_policies_on_later_pages(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN)
    state = setup_complete_state(cloud)
    cloud.force_page_size = 1
    # Put unrelated entries before the matching ones so the match is on page 2.
    cloud.add_reusable_policy(name="Unrelated", include=[{"everyone": {}}])
    cloud.reusable_policies.insert(0, cloud.reusable_policies.pop())
    some_other_app = cloud.add_app(domain="unrelated.example.com", policy_refs=[])
    cloud.apps.insert(0, cloud.apps.pop())  # unrelated app becomes page 1, matching app page 2
    assert cloud.apps[0]["id"] == some_other_app["id"]
    assert cloud.apps[1]["id"] == state["app"]["id"]

    rc, stdout, stderr = invoke(
        cloud,
        env_file,
        "--skip-tunnel-create",
        environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN},
        runner=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no wrangler with --skip-tunnel-create")),
    )
    assert rc == 0, stderr + stdout
    assert cloud.mutating_requests == []
    assert len(cloud.apps) == 2
    assert len(cloud.reusable_policies) == 2
    pages = [
        int(r["params"].get("page", 1))
        for r in cloud.requests
        if r["method"] == "GET" and r["path"].endswith("/access/apps")
    ]
    assert pages[:2] == [1, 2]
    assert "Access application" in stdout and "unchanged" in stdout


# ---------------------------------------------------------------------------
# Errors: 403 permissions, 400 validation, token redaction
# ---------------------------------------------------------------------------


def test_403_on_zone_lookup_prints_exact_permission_and_click_path(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path, token=TEST_TOKEN)
    cloud.deny.add(("GET", "/zones"))
    runner = make_runner(cloud)

    rc, stdout, stderr = invoke(cloud, env_file, runner=runner)
    assert rc == 1
    combined = stdout + stderr
    assert TEST_TOKEN not in combined
    assert "HTTP 403" in stderr
    assert "GET /zones" in stderr
    assert "Missing permission for this operation: Zone:Read" in stderr
    assert "Zone → Zone → Read" in stderr
    assert "My Profile → API Tokens" in stderr
    assert "Create Custom Token" in stderr
    assert "Zone Resources:    Include → Specific zone → meizuflux.com" in stderr
    assert "Account Resources: Include → Specific account" in stderr
    for expected in (
        "Zone:Read",
        "DNS:Edit",
        "Cloudflare Tunnel",
        "Access: Apps and Policies",
        "Access: Organizations, Identity Providers, and Groups:Read",
    ):
        assert expected in stderr
    assert "[9109] Invalid access token" in stderr
    assert runner.calls == []
    assert cloud.mutating_requests == []


def test_403_on_access_apps_shows_access_permission(cloud: FakeCloudflare, tmp_path: Path) -> None:
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN, token=TEST_TOKEN)
    setup_complete_state(cloud)
    cloud.deny.add(("GET", f"/accounts/{ACCOUNT_ID}/access/apps"))
    runner = make_runner(cloud)

    rc, stdout, stderr = invoke(cloud, env_file, runner=runner)
    assert rc == 1
    assert TEST_TOKEN not in stdout + stderr
    assert "Missing permission for this operation: Account Access: Apps and Policies:Edit" in stderr
    assert "Account → Access: Apps and Policies → Edit" in stderr
    assert "Access: Apps and Policies Write" in stderr
    assert "GET /accounts/" in stderr and "/access/apps" in stderr
    assert cloud.mutating_requests == []
    assert "created" not in stdout


def test_403_on_organizations_shows_manual_team_domain_hint_and_stops_before_tunnel(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path, token=TEST_TOKEN)
    cloud.deny.add(("GET", f"/accounts/{ACCOUNT_ID}/access/organizations"))
    runner = make_runner(cloud)

    rc, stdout, stderr = invoke(cloud, env_file, runner=runner)
    assert rc == 1
    assert TEST_TOKEN not in stdout + stderr
    assert (
        "Missing permission for this operation: Access: Organizations, Identity Providers, and Groups:Read"
        in stderr
    )
    assert "Team name and domain" in stderr
    assert "Zero Trust" in stderr
    assert runner.calls == []  # failed before tunnel step
    assert cloud.mutating_requests == []
    assert "Tunnel (Wrangler)" not in stdout


def test_400_validation_error_prints_codes_messages_and_path_without_token(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN, token=TEST_TOKEN)
    setup_complete_state(cloud)
    cloud.dns_records.clear()
    cloud.fail[("POST", f"/zones/{ZONE_ID}/dns_records")] = (
        400,
        9005,
        "Content for A record is invalid. Must be a valid IPv4 address.",
    )
    runner = make_runner(cloud)

    rc, stdout, stderr = invoke(cloud, env_file, runner=runner)
    assert rc == 1
    assert TEST_TOKEN not in stdout + stderr
    assert "HTTP 400" in stderr
    assert "[9005]" in stderr
    assert "Content for A record is invalid." in stderr
    assert f"POST /zones/{ZONE_ID}/dns_records" in stderr
    assert "request/schema error" in stderr
    assert "Missing permission for this operation" not in stderr
    assert cloud.dns_records == []
    # Env file must not have been modified by the failed run.
    assert "CF_ACCESS_AUD=\n" in env_file.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# DNS conflicts
# ---------------------------------------------------------------------------


def test_dns_conflict_aborts_without_deleting_or_mutating(cloud: FakeCloudflare, tmp_path: Path) -> None:
    env_file = make_env_file(tmp_path, token=TEST_TOKEN)
    cloud.add_tunnel()
    conflict_a = {
        "id": "dns-a-1",
        "type": "A",
        "name": DOMAIN,
        "content": "203.0.113.10",
        "ttl": 300,
        "proxied": True,
    }
    conflict_aaaa = {
        "id": "dns-aaaa-1",
        "type": "AAAA",
        "name": DOMAIN,
        "content": "2001:db8::1",
        "ttl": 300,
        "proxied": False,
    }
    cloud.dns_records.extend([copy.deepcopy(conflict_a), copy.deepcopy(conflict_aaaa)])
    runner = make_runner(cloud)

    rc, stdout, stderr = invoke(cloud, env_file, runner=runner)
    assert rc == 1
    assert TEST_TOKEN not in stdout + stderr
    assert "DNS conflict at mcp.meizuflux.com" in stderr
    assert "dns-a-1" in stderr and "A     mcp.meizuflux.com → 203.0.113.10" in stderr
    assert "dns-aaaa-1" in stderr and "AAAA" in stderr
    assert "DNS → Records" in stderr
    assert "never deletes" in stderr
    assert cloud.dns_records == [conflict_a, conflict_aaaa]
    assert cloud.mutating_requests == []
    assert not any(r["method"] == "DELETE" for r in cloud.requests)
    assert runner.calls == []  # pre-flight stops before tunnel step
    assert "CF_ACCESS_AUD=\n" in env_file.read_text(encoding="utf-8")


def test_dns_other_records_and_cname_reconcile(cloud: FakeCloudflare, tmp_path: Path) -> None:
    # A TXT record at the same name is still a conflicting non-CNAME record.
    assert setup.find_dns_conflicts(
        [
            {"type": "TXT", "name": DOMAIN, "content": "v=spf1"},
            {"type": "CNAME", "name": DOMAIN, "content": "x.cfargotunnel.com"},
            {"type": "A", "name": f"other.{DOMAIN}", "content": "1.2.3.4"},
        ],
        DOMAIN,
    ) == [{"type": "TXT", "name": DOMAIN, "content": "v=spf1"}]


# ---------------------------------------------------------------------------
# Wrangler behavior / tool failures
# ---------------------------------------------------------------------------


def test_output_lists_tunnel_parses_table_exact_names_json_and_ansi() -> None:
    tid = "f70ff985-a4ef-4643-bbbc-4a0ed4fc8415"
    table_prefix = (
        "Listing Cloudflare Tunnels\n\n"
        "ID                                   Name       Status    Created\n"
        f"{tid} my-app-2   healthy   2026-01-15T10:30:00Z\n"
    )
    assert not setup.output_lists_tunnel(table_prefix, "my-app")
    colored = f"\x1b[1m{tid}\x1b[0m \x1b[32mmy-app\x1b[0m healthy 2026-01-15T10:30:00Z\n"
    assert setup.output_lists_tunnel(table_prefix + colored, "my-app")
    assert setup.output_lists_tunnel('[{"id": "x", "name": "my-app"}]', "my-app")
    assert not setup.output_lists_tunnel('[{"id": "x", "name": "my-app-2"}]', "my-app")
    assert not setup.output_lists_tunnel("No tunnels found.", "my-app")
    assert not setup.output_lists_tunnel("", "my-app")


def test_missing_npx_fails_with_actionable_hint(cloud: FakeCloudflare, tmp_path: Path) -> None:
    env_file = make_env_file(tmp_path, token=TEST_TOKEN)
    rc, stdout, stderr = invoke(cloud, env_file, which=lambda _name: None)
    assert rc == 1
    assert "`npx` was not found on PATH" in stderr
    assert "Node.js" in stderr
    assert "brew install node" in stderr
    assert "--skip-tunnel-create" in stderr
    assert "Cloudflare Tunnel → Edit" in stderr
    assert cloud.mutating_requests == []
    assert not any(r["method"] == "POST" for r in cloud.requests)


def test_wrangler_failure_redacts_token_and_shows_auth_hint(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path, token=TEST_TOKEN)
    runner = make_runner(
        cloud,
        list_rc=1,
        list_extra=f"Authorization: Bearer {TEST_TOKEN}\nnot logged in / api token {TEST_TOKEN}",
    )
    rc, stdout, stderr = invoke(cloud, env_file, runner=runner)
    assert rc == 1
    assert TEST_TOKEN not in stdout + stderr
    assert "[REDACTED]" in stderr
    assert "Wrangler failed" in stderr
    assert "Cloudflare Tunnel → Edit" in stderr
    assert "wrangler login" in stderr
    assert cloud.mutating_requests == []


def test_wrangler_create_failure_and_missing_tunnel_after_create(
    cloud: FakeCloudflare, tmp_path: Path
) -> None:
    env_file = make_env_file(tmp_path, token=TEST_TOKEN)
    runner = make_runner(cloud, create_rc=1, list_extra="creation denied")
    rc, stdout, stderr = invoke(cloud, env_file, runner=runner)
    assert rc == 1
    assert "create Cloudflare Tunnel" in stderr
    assert "exited with code 1" in stderr
    assert cloud.mutating_requests == []

    # Wrangler reports success but the tunnel never shows up in the API lookup.
    cloud2 = FakeCloudflare()
    runner2 = make_runner(cloud2, create_creates=False)
    rc2, stdout2, stderr2 = invoke(cloud2, env_file, runner=runner2)
    assert rc2 == 1
    assert "was not found via GET /accounts/" in stderr2
    assert "cfd_tunnel?name=local-gemini-mcp&is_deleted=false" in stderr2
    assert cloud2.mutating_requests == []


def test_skip_tunnel_create_requires_existing_tunnel(cloud: FakeCloudflare, tmp_path: Path) -> None:
    env_file = make_env_file(tmp_path, token=TEST_TOKEN)
    rc, stdout, stderr = invoke(cloud, env_file, "--skip-tunnel-create")
    assert rc == 1
    assert "was not found in Cloudflare account" in stderr
    assert "--skip-tunnel-create prevented creating it" in stderr
    assert "npx --yes wrangler tunnel create local-gemini-mcp" in stderr
    assert cloud.mutating_requests == []


def test_locally_managed_tunnel_is_rejected(cloud: FakeCloudflare, tmp_path: Path) -> None:
    env_file = make_env_file(tmp_path, team=TEAM_DOMAIN, token=TEST_TOKEN)
    cloud.add_tunnel(config_src="local")
    rc, stdout, stderr = invoke(cloud, env_file, "--skip-tunnel-create")
    assert rc == 1
    assert "locally managed (config_src=local)" in stderr
    assert cloud.mutating_requests == []


# ---------------------------------------------------------------------------
# .env handling
# ---------------------------------------------------------------------------


def test_update_env_file_preserves_comments_formatting_and_is_atomic(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text(
        "\n".join(
            [
                "# top comment",
                "DOMAIN=mcp.meizuflux.com",
                'CF_TEAM_DOMAIN="https://<your-team>.cloudflareaccess.com"  # placeholder note',
                "# CF_ACCESS_AUD=commented-out-should-stay",
                "CF_ACCESS_AUD=",
                "export CF_ACCESS_AUD=",
                'OTHER="keep me"  # inline comment',
                "EMPTY_LINE_AFTER=1",
                "",
            ]
        ),
        encoding="utf-8",
    )
    changed = setup.update_env_file(
        path,
        {
            "CF_TEAM_DOMAIN": "https://team.cloudflareaccess.com",
            "CF_ACCESS_AUD": "aud-abc123",
            "NEW_KEY": "value with spaces",
        },
    )
    assert changed is True
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    assert "# top comment" in lines
    assert "DOMAIN=mcp.meizuflux.com" in lines
    assert "CF_TEAM_DOMAIN=https://team.cloudflareaccess.com  # placeholder note" in lines
    assert "# CF_ACCESS_AUD=commented-out-should-stay" in lines
    assert "CF_ACCESS_AUD=aud-abc123" in lines
    assert "export CF_ACCESS_AUD=aud-abc123" in lines
    assert 'OTHER="keep me"  # inline comment' in lines
    assert 'NEW_KEY="value with spaces"' in lines
    assert text.endswith("\n")
    assert list(tmp_path.glob(".env.*")) == []  # atomic temp file cleaned up

    snapshot = path.read_bytes()
    assert (
        setup.update_env_file(
            path,
            {
                "CF_TEAM_DOMAIN": "https://team.cloudflareaccess.com",
                "CF_ACCESS_AUD": "aud-abc123",
                "NEW_KEY": "value with spaces",
            },
        )
        is False
    )
    assert path.read_bytes() == snapshot


def test_update_env_file_preserves_crlf_and_rejects_missing_file(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_bytes(b"DOMAIN=mcp.meizuflux.com\r\nCF_ACCESS_AUD=\r\n# keep\r\n")
    assert setup.update_env_file(path, {"CF_ACCESS_AUD": "aud-1"}) is True
    data = path.read_bytes()
    assert b"CF_ACCESS_AUD=aud-1\r\n" in data
    assert b"# keep\r\n" in data
    assert b"\n" not in data.replace(b"\r\n", b"")

    with pytest.raises(setup.SetupError, match="Env file not found"):
        setup.update_env_file(tmp_path / "nope.env", {"CF_ACCESS_AUD": "aud"})


def test_missing_env_file_fails_clearly_before_any_api_call(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.env"

    def explode(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not run
        raise AssertionError("API must not be called when the env file is missing")

    out, err = io.StringIO(), io.StringIO()
    rc = setup.main(
        ["--env-file", str(missing)],
        environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN},
        transport=httpx.MockTransport(explode),
        runner=lambda *a, **k: (_ for _ in ()).throw(AssertionError("wrangler must not run")),
        out=out,
        err=err,
    )
    assert rc == 2
    assert "Env file not found" in err.getvalue()
    assert "cp .env.example .env" in err.getvalue()
    assert TEST_TOKEN not in out.getvalue() + err.getvalue()


def test_missing_token_production_run_fails_with_permission_guidance(tmp_path: Path) -> None:
    env_file = make_env_file(tmp_path)
    rc, stdout, stderr = invoke(None, env_file, environ={})
    assert rc == 2
    assert "CLOUDFLARE_API_TOKEN is not set" in stderr
    assert "My Profile → API Tokens" in stderr
    assert "Zone:Read" in stderr
    assert "CF_ACCESS_AUD" not in env_file.read_text(encoding="utf-8").split("CF_ACCESS_AUD=")[1].splitlines()[0]


def test_env_file_placeholder_replaced_after_discovery(env_file: Path, cloud: FakeCloudflare) -> None:
    runner = make_runner(cloud)
    rc, stdout, stderr = invoke(
        cloud, env_file, environ={"CLOUDFLARE_API_TOKEN": TEST_TOKEN}, runner=runner
    )
    assert rc == 0, stderr + stdout
    text = env_file.read_text(encoding="utf-8")
    assert "<your-team>" not in text
    assert "CF_TEAM_DOMAIN=https://meizuflux.cloudflareaccess.com" in text
    assert "# Zero Trust team domain placeholder comment." in text
    assert re.search(r"^CF_ACCESS_AUD=[0-9a-f]{64}$", text, re.M)
    assert f"CLOUDFLARE_ACCOUNT_ID={ACCOUNT_ID}" in text
    # Real environment token takes precedence over .env (which has empty token).
    assert "CLOUDFLARE_API_TOKEN=\n" in text
    assert cloud.requests[0]["authorization"] == f"Bearer {TEST_TOKEN}"


def test_team_domain_normalization_helpers() -> None:
    assert setup.normalize_team_domain("team.cloudflareaccess.com") == "https://team.cloudflareaccess.com"
    assert (
        setup.normalize_team_domain("https://team.cloudflareaccess.com/")
        == "https://team.cloudflareaccess.com"
    )
    for placeholder in ("", "https://<your-team>.cloudflareaccess.com", "https://your-team.cloudflareaccess.com"):
        assert setup.is_placeholder_team_domain(placeholder)
        with pytest.raises(setup.ConfigError):
            setup.normalize_team_domain(placeholder)
    with pytest.raises(setup.ConfigError):
        setup.normalize_team_domain("https://team.cloudflareaccess.com/path")


def test_ingress_matching_normalization() -> None:
    desired = [
        {"hostname": DOMAIN, "service": "http://127.0.0.1:9000"},
        {"service": "http_status:404"},
    ]
    assert setup.ingress_matches(desired, desired)
    # Cloudflare may echo default empty fields / top-level warp routing.
    assert setup.ingress_matches(
        [
            {"hostname": "MCP.Meizuflux.com", "service": "http://127.0.0.1:9000", "originRequest": {}},
            {"service": "http_status:404", "path": ""},
        ],
        desired,
    )
    assert not setup.ingress_matches(
        [
            {"hostname": DOMAIN, "service": "http://127.0.0.1:9001"},
            {"service": "http_status:404"},
        ],
        desired,
    )
    assert not setup.ingress_matches(
        [
            {"hostname": DOMAIN, "service": "http://127.0.0.1:9000", "originRequest": {"noTLSVerify": True}},
            {"service": "http_status:404"},
        ],
        desired,
    )
    assert not setup.ingress_matches(
        [
            {"hostname": DOMAIN, "service": "http://127.0.0.1:9000"},
            {"hostname": "other.example.com", "service": "http://127.0.0.1:1234"},
            {"service": "http_status:404"},
        ],
        desired,
    )
    assert not setup.ingress_matches(None, desired)
