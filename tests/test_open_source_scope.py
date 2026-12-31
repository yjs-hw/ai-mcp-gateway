"""MIT 开源版安全边界回归：无商业授权/机器码绑定/运行期自毁，完整性仅启动告警。

替代旧的 tests/test_license_protection.py（D3 清理）。这些断言锁定：
- gateway/security/license.py 与 machine_id.py 不再存在，也没有私有签发函数或内嵌公钥；
- 请求路径（auth / policy / scheduler）不再做 scattered 采样，也没有运行期自毁；
- integrity 只保留只读启动自检；db_crypt 不再提供 XOR 或伪 connect_args 接口。
"""
from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _imported_modules(source: str) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def test_commercial_licensing_and_machine_binding_modules_are_gone():
    assert importlib.util.find_spec("gateway.security.license") is None
    assert importlib.util.find_spec("gateway.security.machine_id") is None
    assert not (ROOT / "gateway" / "security" / "license.py").exists()
    assert not (ROOT / "gateway" / "security" / "machine_id.py").exists()


def test_security_package_no_longer_exports_licensing_helpers():
    import gateway.security as security

    for name in ("verify_license", "get_machine_id", "scattered_check"):
        assert not hasattr(security, name), name
    # 完整性自检仍在，但只是启动期告警入口
    assert callable(security.verify_integrity)


def test_gateway_source_has_no_commercial_licensing_or_self_kill_remnants():
    forbidden = (
        "build_signed_payload",
        "PUBLIC_KEY_PEM",
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "GATEWAY_LICENSE_PATH",
        "GATEWAY_RELEASE_MODE",
        "license.dat",
        "verify_license",
        "machine_id",
        "scattered_check",
        "scattered",
        "os._exit",
    )
    hits: list[str] = []
    for path in sorted((ROOT / "gateway").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        lowered = text.lower()
        for token in forbidden:
            needle = token.lower()
            if needle in lowered:
                hits.append(f"{path.relative_to(ROOT)}: {token}")
    assert hits == []


def test_main_startup_has_no_license_gate_or_machine_id():
    source = _read("gateway/main.py")
    assert "unlicensed" not in source
    assert "_LICENSE_" not in source
    # 启动时仍做一次只读完整性自检（仅告警）
    imported = _imported_modules(source)
    assert "gateway.security.integrity" in imported
    assert "gateway.security.license" not in imported
    assert "gateway.security.machine_id" not in imported


def test_request_path_has_no_scattered_integrity_checks():
    for rel in (
        "gateway/security/auth.py",
        "gateway/security/policy_engine.py",
        "gateway/scheduler/scheduler.py",
    ):
        source = _read(rel)
        assert "scattered_check" not in source, rel
        assert "gateway.security.integrity" not in source, rel


def test_integrity_is_advisory_only():
    from gateway.security import integrity

    source = _read("gateway/security/integrity.py")
    funcs = {
        node.name
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.FunctionDef)
    }
    assert "verify_integrity" in funcs
    assert "scattered_check" not in funcs
    assert "_on_integrity_failure" not in funcs
    assert not {"os", "random", "time"} & _imported_modules(source)
    for token in (
        "os._exit",
        "scattered_check",
        "random.",
        "sleep(",
        "_counter",
        "SAMPLE_EVERY_N",
        "RANDOM_SAMPLE",
    ):
        assert token not in source, token
    doc = integrity.__doc__ or ""
    assert "DRM" in doc
    assert "不是安全边界" in doc
    assert "gateway/security/license.py" not in integrity.CORE_FILES
    assert "gateway/security/machine_id.py" not in integrity.CORE_FILES


def test_db_crypt_has_no_xor_or_fake_connect_args():
    from gateway.security import db_crypt

    for name in (
        "_xor_bytes",
        "xor_obfuscate_file",
        "xor_deobfuscate_file",
        "maybe_apply_xor_to_database_url",
        "build_sqlcipher_connect_args",
        "XOR_KEY_ENV",
    ):
        assert not hasattr(db_crypt, name), name
    doc = db_crypt.__doc__ or ""
    assert "SQLCipher" in doc
    assert "PRAGMA key" in doc
    assert "sqlite+pysqlcipher" in doc
    assert "connect_args" in doc
    assert "XOR" in doc


def test_health_endpoint_is_ok_without_any_license_file(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from gateway.main import app

    # 旧商业版在 release 模式 + 缺 license.dat 时会启动失败 / 返回 503 unlicensed
    monkeypatch.setenv("GATEWAY_RELEASE_MODE", "1")
    monkeypatch.setenv("GATEWAY_LICENSE_PATH", str(tmp_path / "missing-license.dat"))
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "machine_id" not in body
    assert "unlicensed" not in body
