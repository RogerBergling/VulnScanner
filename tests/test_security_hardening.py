from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from app.envfile import validate_env_entry
from app.scanners.tools import _validate_tool_path


def test_gvm_tool_path_rejects_shells(tmp_path: Path) -> None:
    assert _validate_tool_path("gvm-cli", "/bin/sh") is None
    assert _validate_tool_path("gvm-cli", "/bin/bash") is None
    fake = tmp_path / "gvm-cli"
    fake.write_text("#!/bin/sh\n")
    assert _validate_tool_path("gvm-cli", str(fake)) == str(fake)


@pytest.mark.parametrize("value", ["/tmp/vs;id", "/tmp/$(id)", "/tmp/vs`id`", "/tmp/vs path"])
def test_env_entries_reject_shell_metacharacters(value: str) -> None:
    with pytest.raises(ValueError):
        validate_env_entry("VS_DATA_DIR", value)
