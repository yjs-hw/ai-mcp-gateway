#!/usr/bin/env python3
"""Offline end-to-end smoke test for the gateway.

Starts a real gateway subprocess on an ephemeral localhost port with an isolated
temporary SQLite database, temporary workspace and a random admin key, then
checks the health/static/admin/workspace paths and shuts it down. No external
model, MCP server, network or real user data is required.

Usage:
    python scripts/smoke_check.py
"""
from __future__ import annotations

import json
import os
import secrets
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

from gateway import __version__  # noqa: E402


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
    timeout: float = 15.0,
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
) -> tuple[int, dict]:
    status, raw = _request(url, headers=headers, method=method, body=body)
    try:
        return status, json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssertionError(
            f"{method} {url} returned non-JSON ({status}): {raw[:300]!r}"
        ) from exc


def _wait_healthy(base: str, proc: subprocess.Popen[str], log_path: Path) -> None:
    deadline = time.monotonic() + 45
    last_error = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            raise AssertionError(f"gateway exited early (code {proc.returncode}):\n{tail}")
        try:
            status, body = _json_request(base + "/health")
            if status == 200 and body.get("status") == "ok":
                return
            last_error = f"status={status} body={body}"
        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
        time.sleep(0.4)
    tail = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
    raise AssertionError(f"gateway not healthy in time: {last_error}\n{tail}")


def run() -> None:
    port = _free_port()
    admin_key = "gw-smoke-" + secrets.token_hex(16)
    base = f"http://127.0.0.1:{port}"
    admin_headers = {"X-Admin-Key": admin_key}

    with tempfile.TemporaryDirectory(prefix="ai-gateway-smoke-") as tmp:
        tmp_path = Path(tmp)
        db_path = tmp_path / "smoke.db"
        log_path = tmp_path / "gateway.log"
        env = os.environ.copy()
        env.update({
            "GATEWAY_HOST": "127.0.0.1",
            "GATEWAY_PORT": str(port),
            "PORT": str(port),
            "DATABASE_URL": "sqlite:///" + db_path.as_posix(),
            "ADMIN_MASTER_KEY": admin_key,
            "ADMIN_KEY_FILE": str(tmp_path / "admin_key.txt"),
            "GATEWAY_MASTER_KEY_FILE": str(tmp_path / "master_key.txt"),
            "PERSONAL_WORKSPACE_DIR": str(tmp_path / "workspace"),
            "GATEWAY_TLS": "0",
            "GATEWAY_LOG_LEVEL": "warning",
            "SSRF_PROTECTION_ENABLED": "False",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        env.pop("GATEWAY_DEV_BYPASS", None)

        # Exercise the same documented source entrypoint as the launchers/README.
        cmd = [sys.executable, "-m", "gateway.server"]
        log_file = open(log_path, "w", encoding="utf-8")  # noqa: SIM115
        proc = subprocess.Popen(
            cmd, cwd=str(ROOT), env=env, stdout=log_file, stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            _wait_healthy(base, proc, log_path)
            print("[ok] gateway health")

            status, body = _json_request(base + "/health")
            assert status == 200 and body["version"] == __version__, body
            print(f"[ok] version {body['version']}")

            for path in ("/ui/", "/admin-ui/", "/admin-ui/modes.html"):
                status, raw = _request(base + path)
                assert status == 200 and len(raw) > 500, (path, status, len(raw))
                print(f"[ok] static {path}")

            status, readiness = _json_request(base + "/admin/readiness", headers=admin_headers)
            assert status == 200, readiness
            assert len(readiness.get("steps") or []) == 5, readiness
            admin_step = next(s for s in readiness["steps"] if s["key"] == "admin")
            assert admin_step["ok"] is True, admin_step
            print("[ok] admin readiness (5 steps)")

            status, access = _json_request(
                base + "/admin/personal/access", headers=admin_headers, method="POST", body=b"",
            )
            assert status == 200 and access.get("api_key"), access
            tenant_headers = {"Authorization": "Bearer " + access["api_key"]}
            status, workspace = _json_request(base + "/v1/workspace", headers=tenant_headers)
            assert status == 200, workspace
            assert workspace["identity"]["tenant"] == "我的个人空间", workspace["identity"]
            assert workspace["identity"]["kind"] == "tenant"
            assert len(workspace.get("tools") or []) >= 1, "no real tools seeded"
            print(f"[ok] personal workspace ({len(workspace['tools'])} real tools)")

            status, models = _json_request(base + "/v1/models", headers=tenant_headers)
            assert status == 200, models
            print("[ok] authenticated /v1/models")
        except Exception:
            log_file.flush()
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
            print("\n--- gateway log tail ---", file=sys.stderr)
            print(tail, file=sys.stderr)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
            log_file.close()
            # Windows 上子进程刚退出时，其继承的日志文件句柄可能延迟释放；
            # 稍等片刻再退出临时目录上下文，避免清理 gateway.log 时偶发 WinError 32。
            time.sleep(0.25)

    print("[ok] smoke check passed")


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
