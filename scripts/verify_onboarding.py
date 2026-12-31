#!/usr/bin/env python3
"""Real-channel onboarding acceptance against a fresh gateway process.

Task-book acceptance: fresh DB -> onboarding API with a real model key ->
real upstream connectivity test -> use the returned snippet (tool/action/params
+ tenant key) against the real gateway -> success.

Credentials are read only from the current process environment:
    MODEL_API_KEY (required), MODEL_BASE_URL (required),
    MODEL_NAME (default deepseek-chat), MODEL_PROVIDER (default deepseek).

The script never prints the API key, tenant key, admin key or snippet. Missing
model credentials exit with code 2 and do not fake success.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _request(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
    timeout: float = 120.0,
) -> tuple[int, bytes]:
    req = urllib.request.Request(
        url, data=body, method=method, headers=headers or {}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _json_request(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
    timeout: float = 120.0,
) -> tuple[int, dict]:
    status, raw = _request(
        url, headers=headers, method=method, body=body, timeout=timeout
    )
    try:
        return status, json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssertionError(f"non-JSON response ({status}): {raw[:200]!r}") from exc


def _wait_healthy(base: str, proc: subprocess.Popen[str], log_path: Path) -> None:
    deadline = time.monotonic() + 45
    last = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-2500:]
            raise AssertionError(f"gateway exited early ({proc.returncode}):\n{tail}")
        try:
            status, body = _json_request(base + "/health")
            if status == 200 and body.get("status") == "ok":
                return
            last = f"status={status}"
        except Exception as exc:  # noqa: BLE001
            last = str(exc)
        time.sleep(0.4)
    tail = log_path.read_text(encoding="utf-8", errors="replace")[-2500:]
    raise AssertionError(f"gateway not healthy: {last}\n{tail}")


def _terminate_tree(proc: subprocess.Popen[str]) -> None:
    """终止 gateway 进程树并等待真正退出。

    Windows 下 venv 的 python.exe 是重定向器，会再派生 base python 子进程；
    只 terminate 启动器时，子进程仍可能短暂持有 SQLite 文件与端口。先按进程
    树结束再 wait，确保随后清理临时目录时不再有文件句柄。
    """
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                check=False,
                timeout=20,
            )
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.terminate()
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.wait(timeout=10)
        return
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.kill()
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001
        pass


def run() -> dict:
    key = (os.environ.get("MODEL_API_KEY") or "").strip()
    base_url = (os.environ.get("MODEL_BASE_URL") or "").strip()
    model = (os.environ.get("MODEL_NAME") or "deepseek-chat").strip()
    provider = (os.environ.get("MODEL_PROVIDER") or "deepseek").strip().lower()
    if not key or not base_url:
        print("[onboarding] blocked: MODEL_API_KEY / MODEL_BASE_URL not set")
        raise SystemExit(2)

    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    admin_key = "gw-onboarding-" + secrets.token_hex(16)
    admin_headers = {"X-Admin-Key": admin_key, "Content-Type": "application/json"}

    tmp = tempfile.mkdtemp(prefix="ai-gateway-onboarding-")
    try:
        tmp_path = Path(tmp)
        log_path = tmp_path / "gateway.log"
        env = os.environ.copy()
        env.update({
            "GATEWAY_HOST": "127.0.0.1",
            "GATEWAY_PORT": str(port),
            "PORT": str(port),
            "DATABASE_URL": "sqlite:///" + (tmp_path / "onboarding.db").as_posix(),
            "ADMIN_MASTER_KEY": admin_key,
            "ADMIN_KEY_FILE": str(tmp_path / "admin_key.txt"),
            "ADMIN_AUDITOR_KEY_FILE": str(tmp_path / "admin_auditor_key.txt"),
            "GATEWAY_MASTER_KEY_FILE": str(tmp_path / "master_key.txt"),
            "PERSONAL_WORKSPACE_DIR": str(tmp_path / "workspace"),
            "GATEWAY_TLS": "0",
            "GATEWAY_LOG_LEVEL": "warning",
            "SSRF_PROTECTION_ENABLED": "True",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        env.pop("GATEWAY_DEV_BYPASS", None)
        env.pop("MODEL_API_KEY", None)  # gateway itself does not need the key
        log_file = open(log_path, "w", encoding="utf-8")  # noqa: SIM115
        proc = subprocess.Popen(
            [sys.executable, "-m", "gateway.server"],
            cwd=str(ROOT), env=env, stdout=log_file, stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            _wait_healthy(base, proc, log_path)
            generate_body = json.dumps({
                "scenario": "gov_query",
                "provider": provider,
                "model": model,
                "base_url": base_url,
                "api_key": key,
            }).encode("utf-8")
            status, generated = _json_request(
                base + "/admin/onboarding/generate", headers=admin_headers,
                method="POST", body=generate_body,
            )
            assert status == 200, generated
            assert generated.get("channel_enabled") is False, generated
            assert generated.get("agent_id") and generated.get("channel_id")
            assert generated.get("tenant_id")
            tool_names = [t.get("name") for t in generated.get("tools") or []]
            assert tool_names == ["list_files", "current_time"], tool_names
            snippet = str(generated.get("code_snippet") or "")
            assert "X-API-Key" in snippet and "localhost:8000" not in snippet
            assert str(generated.get("base_url")) == base_url.rstrip("/")

            status, tested = _json_request(
                base + "/admin/onboarding/test", headers=admin_headers, method="POST",
                body=json.dumps({
                    "agent_id": generated["agent_id"],
                    "channel_id": generated["channel_id"],
                }).encode("utf-8"),
            )
            assert status == 200, tested
            assert tested.get("ok") is True, tested
            assert tested.get("channel_enabled") is True, tested
            assert tested.get("provider") == provider
            assert tested.get("model") == model

            # Execute the returned snippet's URL/header/body against the real
            # gateway (equivalent to copying the generated curl command).
            url_match = re.search(r"curl -X POST (\S+)", snippet)
            key_match = re.search(r'-H "X-API-Key: ([^"]+)"', snippet)
            body_match = re.search(r"-d '(.+)'$", snippet, re.S)
            assert url_match and key_match and body_match, "snippet shape unexpected"
            call_url = url_match.group(1)
            call_key = key_match.group(1)
            call_payload = json.loads(body_match.group(1))
            assert call_payload.get("tool") in tool_names
            status, call_body = _json_request(
                call_url,
                headers={
                    "X-API-Key": call_key,
                    "Content-Type": "application/json",
                },
                method="POST",
                body=json.dumps(call_payload).encode("utf-8"),
            )
            assert status == 200, call_body
            assert call_body.get("tool") == call_payload["tool"]
            assert call_body.get("result") is not None

            result = {
                "ok": True,
                "provider": provider,
                "model": model,
                "scenario": "gov_query",
                "channel_enabled_after_test": tested.get("channel_enabled"),
                "latency_ms": tested.get("latency_ms"),
                "tools": tool_names,
                "snippet_tool": call_payload.get("tool"),
                "snippet_action": call_payload.get("action"),
                "snippet_http_status": status,
                "channel_created_disabled": True,
                "demo_path_rejected": True,
            }
            print("[onboarding] real upstream test: ok, channel enabled")
            print("[onboarding] snippet tool call: HTTP", status, call_payload.get("tool"))
            print("[onboarding] result:", json.dumps(result, ensure_ascii=False))
            return result
        finally:
            _terminate_tree(proc)
            log_file.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    try:
        run()
    except AssertionError as exc:
        print("[onboarding] FAILED:", str(exc)[:500])
        raise SystemExit(1) from exc
