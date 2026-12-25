"""Tests for the bootstrap pre-flight helper and shell wrapper basics."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import _bootstrap_config as bootstrap_config  # noqa: E402


def _env_file(tmp_path: Path, workspace: str = "/absolute/path/to/your/repo", token: str = "") -> Path:
    path = tmp_path / ".env"
    path.write_text(
        "\n".join(
            [
                "# comment must survive",
                f"CLOUDFLARE_API_TOKEN={token}",
                f"WORKSPACE_ROOT={workspace}",
                "CF_TEAM_DOMAIN=\"https://<your-team>.cloudflareaccess.com\"",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return path


def test_bootstrap_help_works():
    result = subprocess.run(
        ["/bin/bash", str(SCRIPTS_DIR / "bootstrap.sh"), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "scripts/bootstrap.sh" in result.stdout or "bootstrap.sh [--setup-only]" in result.stdout
    assert "CLOUDFLARE_API_TOKEN" in result.stdout


def test_bootstrap_helper_requires_token(monkeypatch, tmp_path):
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    monkeypatch.delenv("WORKSPACE_ROOT", raising=False)
    env_file = _env_file(tmp_path)
    assert bootstrap_config.main([str(env_file), str(tmp_path), str(tmp_path)]) == 3
    # Token in .env is accepted too.
    env_file = _env_file(tmp_path, token="file-token")
    assert bootstrap_config.main([str(env_file), str(tmp_path), str(tmp_path)]) == 0
    assert dotenv_values(env_file)["WORKSPACE_ROOT"] == str(tmp_path.resolve())


def test_bootstrap_helper_environment_token_wins_over_blank_dotenv(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "exported-token")
    monkeypatch.delenv("WORKSPACE_ROOT", raising=False)
    env_file = _env_file(tmp_path, token="")
    assert bootstrap_config.main([str(env_file), str(tmp_path), str(tmp_path)]) == 0
    assert dotenv_values(env_file)["WORKSPACE_ROOT"] == str(tmp_path.resolve())


def test_bootstrap_helper_rejects_missing_or_invalid_workspace(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "exported-token")
    monkeypatch.delenv("WORKSPACE_ROOT", raising=False)
    env_file = _env_file(tmp_path)

    assert bootstrap_config.main([str(env_file), "", str(tmp_path)]) == 4  # placeholder
    assert bootstrap_config.main([str(env_file), "/", str(tmp_path)]) == 4  # filesystem root
    assert bootstrap_config.main([str(env_file), str(tmp_path / "missing"), str(tmp_path)]) == 4
    a_file = tmp_path / "not_a_dir.txt"
    a_file.write_text("x")
    assert bootstrap_config.main([str(env_file), str(a_file), str(tmp_path)]) == 4


def test_bootstrap_helper_resolves_relative_workspace_and_persists_quoted_path(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "exported-token")
    monkeypatch.delenv("WORKSPACE_ROOT", raising=False)
    caller = tmp_path / "caller"
    caller.mkdir()
    workspace = caller / "repo with spaces & chars"
    workspace.mkdir()
    env_file = _env_file(tmp_path)

    rc = bootstrap_config.main([str(env_file), "repo with spaces & chars", str(caller)])
    assert rc == 0
    assert capsys.readouterr().out.strip() == str(workspace.resolve())
    parsed = dotenv_values(env_file)
    assert parsed["WORKSPACE_ROOT"] == str(workspace.resolve())
    text = env_file.read_text(encoding="utf-8")
    assert "# comment must survive" in text
    assert 'CF_TEAM_DOMAIN="https://<your-team>.cloudflareaccess.com"' in text
    # Token is never written by the helper.
    assert parsed["CLOUDFLARE_API_TOKEN"] == ""
