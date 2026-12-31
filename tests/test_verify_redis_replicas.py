"""Unit tests for helpers used by scripts/verify_redis_replicas.py."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_redis_replicas.py"


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("verify_redis_replicas", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_error_fields_parses_gateway_error_shape(mod):
    assert mod._error_fields(
        {"error": {"code": "rate_limited", "message": "触发全局限流"}}
    ) == ("rate_limited", "触发全局限流")
    assert mod._error_fields({"error": "not-a-dict"}) == ("", "")
    assert mod._error_fields(None) == ("", "")
    assert mod._error_fields({"detail": "unrelated"}) == ("", "")


def test_sanitize_text_redacts_keys_urls_and_bearers(mod):
    admin_key = "gw-redis-ci-" + "a" * 32
    tenant_key = "sk-" + "b" * 32
    raw = (
        f"admin={admin_key} tenant={tenant_key} "
        "db=postgresql+psycopg://postgres:super-secret@127.0.0.1:5432/gw "
        "redis=redis://:redis-pass@127.0.0.1:6379/0 "
        "Authorization: Bearer abcdef1234567890"
    )
    cleaned = mod._sanitize_text(raw, [admin_key, tenant_key])
    assert admin_key not in cleaned
    assert tenant_key not in cleaned
    assert "super-secret" not in cleaned
    assert "redis-pass" not in cleaned
    assert "abcdef1234567890" not in cleaned
    assert "[redacted]" in cleaned
    assert "127.0.0.1:5432/gw" in cleaned


def test_redis_version_and_database_backend_helpers(mod):
    assert mod._redis_major("7.2.5") == 7
    assert mod._redis_major("7") == 7
    assert mod._redis_major("unknown") == 0
    assert mod._redis_major("") == 0
    assert mod._database_backend("postgresql+psycopg://u:p@db/gw") == "postgresql"
    assert mod._database_backend("sqlite:///tmp/test.db") == "sqlite"


def test_child_env_is_deterministic_and_strips_ambient_secrets(mod, tmp_path, monkeypatch):
    monkeypatch.setenv("GLOBAL_RATE_LIMIT", "999")
    monkeypatch.setenv("GATEWAY_DEV_BYPASS", "1")
    monkeypatch.setenv("GATEWAY_MASTER_KEY", "ambient-master-secret")
    monkeypatch.setenv("ADMIN_MASTER_KEY", "ambient-admin-secret")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-ambient-provider-key")

    env = mod._child_env(
        tmp_path,
        database_url="postgresql+psycopg://user:pass@db:5432/gw",
        redis_url="redis://127.0.0.1:6379/0",
        port=61234,
        rate_limit=6,
        window_ms=60000,
    )

    assert env["DATABASE_URL"].startswith("postgresql+psycopg://")
    assert env["REDIS_URL"] == "redis://127.0.0.1:6379/0"
    assert env["GATEWAY_PORT"] == "61234"
    assert env["PORT"] == "61234"
    assert env["GLOBAL_RATE_LIMIT"] == "6"
    assert env["DIST_WINDOW_MS"] == "60000"
    assert env["DISTRIBUTED_RATELIMIT_ENABLED"] == "True"
    assert env["SSRF_ALLOW_HOSTS"] == "127.0.0.1"
    assert env["CACHE_ENABLED"] == "False"
    assert env["HEALTH_PROBE_ENABLED"] == "False"
    assert env["GATEWAY_MASTER_KEY_FILE"] == str(tmp_path / "master_key.txt")
    assert env["ADMIN_KEY_FILE"] == str(tmp_path / "admin_key.txt")
    assert env["ADMIN_AUDITOR_KEY_FILE"] == str(tmp_path / "admin_auditor_key.txt")
    assert env["NO_PROXY"] == "127.0.0.1,localhost,::1"
    for blocked in (
        "GATEWAY_DEV_BYPASS",
        "GATEWAY_MASTER_KEY",
        "ADMIN_MASTER_KEY",
        "OPENAI_API_KEY",
        "HTTP_PROXY",
    ):
        assert blocked not in env


def test_local_mock_upstream_serves_reply_and_rejects_bad_requests(mod):
    mock = mod.LocalMockUpstream()
    mock.start()
    try:
        body = json.dumps(
            {
                "model": "ci-test-model",
                "messages": [{"role": "user", "content": "ping"}],
            }
        ).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {mod.UPSTREAM_API_KEY}",
            "Content-Type": "application/json",
        }

        status, raw = mod._http_request(
            "POST",
            mock.base_url + "/chat/completions",
            headers=headers,
            body=body,
            timeout=5.0,
        )
        assert status == 200
        parsed = json.loads(raw.decode("utf-8"))
        assert mod._assistant_text(parsed) == mod.UPSTREAM_REPLY
        assert parsed["usage"]["total_tokens"] == 6
        assert mock.chat_calls == 1
        assert mock.models == ["ci-test-model"]

        bad_auth, _ = mod._http_request(
            "POST",
            mock.base_url + "/chat/completions",
            headers={"Authorization": "Bearer wrong", "Content-Type": "application/json"},
            body=body,
            timeout=5.0,
        )
        assert bad_auth == 401
        bad_path, _ = mod._http_request(
            "POST",
            mock.base_url + "/embeddings",
            headers=headers,
            body=body,
            timeout=5.0,
        )
        assert bad_path == 404
        # Neither rejected request may be counted as an admitted upstream call.
        assert mock.chat_calls == 1
        assert mock.models == ["ci-test-model"]
    finally:
        mock.stop()
