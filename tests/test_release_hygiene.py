"""Repository hygiene and release metadata checks."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_release_metadata_files_exist():
    for name in [
        "LICENSE", ".gitignore", ".dockerignore", ".gitattributes",
        "pyproject.toml", "requirements.txt", "requirements-dev.txt",
        "README.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md",
    ]:
        path = ROOT / name
        assert path.is_file(), f"missing release file: {name}"
        assert path.read_text(encoding="utf-8").strip(), f"empty release file: {name}"
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert license_text.startswith("MIT License")


def test_launchers_and_configs_are_valid_utf8():
    files = [
        ".env.example", ".gitignore", ".dockerignore", ".gitattributes",
        "requirements.txt", "requirements-dev.txt", "README.md",
        "start.sh", "启动网关.sh", "启动网关.bat", "启动网关.command",
        "打包分发.sh", "打包分发.bat", "诊断修复.sh", "诊断修复.bat",
        "浏览器辅助.bat", "打开个人工作台.bat", "使用说明.txt",
        "admin-web/index.html", "admin-web/modes.html", "admin-web/security.html",
        "admin-web/compat.html", "user-web/index.html",
    ]
    for name in files:
        path = ROOT / name
        assert path.is_file(), f"missing launcher/config: {name}"
        raw = path.read_bytes()
        raw.decode("utf-8")  # raises UnicodeDecodeError on corrupted launchers
        assert "\ufffd" not in raw.decode("utf-8"), f"replacement character in {name}"


def test_sensitive_files_are_excluded_from_container_context():
    lines = {
        line.strip()
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    required = {
        "admin_key.txt", "admin_auditor_key.txt", "master_key.txt",
        "model_key*.txt", "github_token*.txt", "*.pem", "license_tool/",
        "*.db", "*.db-wal", ".env", "docs/", "tests/",
    }
    assert required <= lines, f"missing .dockerignore rules: {sorted(required - lines)}"


def test_defaults_and_public_version():
    from gateway.config import Settings
    from gateway.mcp.server import SERVER_INFO
    from gateway import __version__

    assert Settings.model_fields["gateway_host"].default == "127.0.0.1"
    assert __version__ == "0.3.1-alpha"
    assert SERVER_INFO["version"] == __version__
    assert re.fullmatch(r"\d+\.\d+\.\d+-alpha", __version__)
