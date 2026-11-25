"""Tests for Nuclei network-protocol template execution."""

import json
from types import SimpleNamespace

from app.scanners import nuclei
from app.scanners.base import ScanResult
from tests.helpers import DummyContext


def test_network_templates_build_command_and_parse(data_dir, monkeypatch):
    captured = {}

    def fake_run_tool(command, timeout=0):
        captured["command"] = list(command)
        target_file = command[command.index("-l") + 1]
        captured["targets"] = open(target_file, encoding="utf-8").read()
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "template-id": "smb-check",
                    "info": {
                        "name": "SMB check",
                        "severity": "high",
                        "tags": ["network", "smb"],
                        "classification": {"cve-id": ["CVE-2026-0001"]},
                    },
                    "matched-at": "10.0.0.5:445",
                }
            ) + "\n",
        )

    monkeypatch.setattr(nuclei, "tool_path", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr(nuclei, "setting_or_default", lambda key, default="": "true")
    monkeypatch.setattr(nuclei, "run_tool", fake_run_tool)
    ctx = DummyContext({"nuclei": True, "nuclei_network": True})
    result = ScanResult()
    nuclei.run_nuclei_network(result, ["10.0.0.5:445", "10.0.0.6:22"], ctx)
    assert "-pt" in captured["command"]
    assert captured["command"][captured["command"].index("-pt") + 1] == "tcp"
    assert "10.0.0.5:445" in captured["targets"]
    assert result.findings[0].severity == "high"
    assert result.findings[0].cve == "CVE-2026-0001"


def test_tool_error_redacts_credentials():
    from app.scanners.tools import redact_tool_args

    rendered = redact_tool_args(
        ["gvm-cli", "--gmp-password", "super-secret", "socket"]
    )
    assert "super-secret" not in rendered
    assert "<redacted>" in rendered
    rendered = redact_tool_args(["nuclei", "-itoken", "oast-secret"])
    assert "oast-secret" not in rendered


def test_oast_args_disabled_by_default(monkeypatch):
    ctx = DummyContext({})
    assert nuclei._oast_args(ctx) == ["-no-interactsh"]


def test_oast_args_use_configured_collaborator(monkeypatch):
    monkeypatch.setattr(nuclei, "interactsh_server", lambda: "https://oast.example")
    monkeypatch.setattr(nuclei, "interactsh_token", lambda: "secret")
    ctx = DummyContext({"oast": True})
    assert nuclei._oast_args(ctx) == []
    config_path, config_args = nuclei._runtime_config(ctx)
    try:
        assert config_args == ["-config", config_path]
        content = open(config_path, encoding="utf-8").read()
        assert "interactsh-token: \"secret\"" in content
        assert "secret" not in " ".join(config_args)
    finally:
        import os

        os.unlink(config_path)
