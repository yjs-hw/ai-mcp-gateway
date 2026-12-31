#!/usr/bin/env python3
"""Cross-process Redis rate-limit check using two real gateway processes.

What this check proves
----------------------
Two independent ``python -m uvicorn gateway.main:app`` processes share the same
``DATABASE_URL`` and ``REDIS_URL``. Both are configured with the same
``GLOBAL_RATE_LIMIT=N`` and a long distributed window. A tenant and a model
channel are created through process A's admin API. The channel points at a
loopback OpenAI-compatible *mock* listener started by this script.

Requests then alternate between process A and process B:

* the first N requests return HTTP 200 (auth, local rate-limit buckets, Redis
  global limiter, model routing and the loopback mock upstream call all work);
* the next requests to **both** A and B return HTTP 429 with
  ``error.code == "rate_limited"`` and the global-limiter message;
* Redis ``ZCARD gwrl:global`` equals N after the admitted requests and stays N
  after the rejected requests;
* the loopback mock upstream saw exactly N calls, so rejected requests never
  reached the upstream step.

If each process had only an in-memory counter, or two separate Redis servers,
the first N requests (split across A and B) would leave each process below the
limit and the follow-up requests would not be rejected by both processes.

Evidence scope
--------------
This is gateway / Redis rate-limit evidence. The loopback listener is a
controlled test fixture, **not** a real model, so this is not model-quality
evidence and requires no model API key or external network.

Required environment:
    DATABASE_URL   shared database URL (PostgreSQL in CI; a disposable shared
                   SQLite file is accepted for local dry runs)
    REDIS_URL      shared Redis URL (official Redis 7 in CI)

Optional environment:
    VERIFY_REDIS_REPLICA_LIMIT  global requests/second limit (default: 6)
    VERIFY_REDIS_WINDOW_MS      distributed sliding window in ms (default: 60000)
    VERIFY_REDIS_MIN_MAJOR      fail when Redis major version is lower
                                (CI sets 7; local Memurai dry runs may omit it)

Usage:
    python scripts/verify_redis_replicas.py
"""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway import __version__ as GATEWAY_VERSION  # noqa: E402

GLOBAL_LIMIT_KEY = "gwrl:global"
DEFAULT_RATE_LIMIT = 6
DEFAULT_WINDOW_MS = 60_000
UPSTREAM_API_KEY = "ci-local-mock-upstream-key"  # test fixture value, not a credential
UPSTREAM_REPLY = "ci-local-mock-upstream-ok"
GLOBAL_LIMIT_MESSAGE = "触发全局限流"
UPSTREAM_PATH = "/v1/chat/completions"

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_PROXY_KEYS = {
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "SOCKS_PROXY",
    "NO_PROXY",
}
_BLOCKED_CHILD_ENV_PREFIXES = (
    "GATEWAY_",
    "ADMIN_",
    "LIVE_VERIFY_",
    "MODEL_",
    "OLLAMA_",
    "SSRF_",
    "OPENAI_",
    "ANTHROPIC_",
    "DEEPSEEK_",
    "DASHSCOPE_",
    "MOONSHOT_",
    "ZHIPU",
    "QWEN_",
    "HF_",
    "SECURITY_",
    "SEMANTIC_",
    "CACHE_",
    "QUOTA_",
    "STREAM_",
    "CLASSIFIED_",
    "PROMPT_",
    "HEALTH_",
    "TOOL_",
    "AGENT_",
    "SESSION_",
    "AUDIT_",
    "MAX_COST_",
    "OAUTH_",
    "TLS_",
    "OTEL_",
    "DIST_",
    "DISTRIBUTED_",
    "EMBEDDING_",
)
_BLOCKED_CHILD_ENV_EXACT = {
    "DATABASE_URL",
    "REDIS_URL",
    "PORT",
    "TARGET_PROFILE",
    "PERSONAL_WORKSPACE_DIR",
    "GATEWAY_PROFILE",
    "GATEWAY_DEV_BYPASS",
    "GATEWAY_RELEASE_MODE",
    "GATEWAY_MASTER_KEY",
    "GATEWAY_MASTER_KEYS",
    "ADMIN_MASTER_KEY",
    "ADMIN_AUDITOR_KEY",
    "DEFAULT_RATE_LIMIT",
    "SIGNATURE_REQUIRED",
    "DESENSITIZE_ENABLED",
    "MAX_RETRIES",
    "UPSTREAM_TIMEOUT",
    "FINGERPRINT_ENABLED",
    "FINGERPRINT_SAME_COUNT",
    "STRICT_MODEL_RESOLUTION",
    "ROUTING_AUTO_ENABLED",
    "CASCADE_ENABLED",
    "DISABLE_ACCESS_LOG",
}

_CONN_URL_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?(?:\+[a-z0-9_]+)?|redis|rediss)://)([^@\s/]+)@"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_KEY_RE = re.compile(r"\b(?:gwmk|gw-aud|gw|sk|app)-[A-Za-z0-9_-]{8,}\b")


def _sanitize_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Redact explicit secrets, connection credentials and bearer tokens."""
    result = str(text or "")
    for secret in sorted(
        (item for item in extra_secrets if item and len(item) >= 6),
        key=len,
        reverse=True,
    ):
        result = result.replace(secret, "[redacted]")
    result = _CONN_URL_RE.sub(r"\1[redacted]@", result)
    result = _BEARER_RE.sub(r"\1[redacted]", result)
    result = _KEY_RE.sub("[redacted-key]", result)
    return result


def _require_env(name: str) -> str:
    value = (os.environ.get(name) or "").strip()
    if not value:
        raise SystemExit(f"[redis-replicas] {name} is required (use disposable services)")
    return value


def _env_int(name: str, default: int, *, minimum: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"[redis-replicas] {name} must be an integer") from None
    if value < minimum:
        raise SystemExit(f"[redis-replicas] {name} must be >= {minimum}")
    return value


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 15.0,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read()


def _json_body(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _error_fields(body: Any) -> tuple[str, str]:
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            return str(error.get("code") or ""), str(error.get("message") or "")
    return "", ""


def _redis_major(version: str) -> int:
    head = str(version or "").split(".", 1)[0].strip()
    return int(head) if head.isdigit() else 0


def _database_backend(database_url: str) -> str:
    scheme = database_url.split("://", 1)[0]
    return scheme.split("+", 1)[0] or "unknown"


def _write_secret_file(path: Path, value: str) -> None:
    path.write_text(value + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _child_env(
    work_dir: Path,
    *,
    database_url: str,
    redis_url: str,
    port: int,
    rate_limit: int,
    window_ms: int,
) -> dict[str, str]:
    """Build a deterministic child environment with no ambient credentials."""
    env = os.environ.copy()
    for key in list(env):
        upper = key.upper()
        if (
            upper in _BLOCKED_CHILD_ENV_EXACT
            or upper in _PROXY_KEYS
            or upper.endswith(("_API_KEY", "_MASTER_KEY", "_SECRET", "_PASSWORD"))
            or upper.startswith(_BLOCKED_CHILD_ENV_PREFIXES)
        ):
            env.pop(key, None)
    env.update(
        {
            "DATABASE_URL": database_url,
            "REDIS_URL": redis_url,
            "GATEWAY_HOST": "127.0.0.1",
            "GATEWAY_PORT": str(port),
            "PORT": str(port),
            "GATEWAY_TLS": "0",
            "GATEWAY_LOG_LEVEL": "warning",
            "GATEWAY_MASTER_KEY_FILE": str(work_dir / "master_key.txt"),
            "ADMIN_KEY_FILE": str(work_dir / "admin_key.txt"),
            "ADMIN_AUDITOR_KEY_FILE": str(work_dir / "admin_auditor_key.txt"),
            "PERSONAL_WORKSPACE_DIR": str(work_dir / "workspace"),
            "SSRF_PROTECTION_ENABLED": "True",
            "SSRF_ALLOW_HOSTS": "127.0.0.1",
            "CACHE_ENABLED": "False",
            "SEMANTIC_CACHE_ENABLED": "False",
            "SEMANTIC_CACHE_EMBED_URL": "",
            "HEALTH_PROBE_ENABLED": "False",
            "DESENSITIZE_ENABLED": "False",
            "SIGNATURE_REQUIRED": "False",
            "CLASSIFIED_MODE": "False",
            "QUOTA_ENFORCED": "True",
            "PROMPT_INJECT_ENABLED": "True",
            "PROMPT_INJECT_POLICY": "block",
            "STRICT_MODEL_RESOLUTION": "True",
            "ROUTING_AUTO_ENABLED": "True",
            "CASCADE_ENABLED": "True",
            "DISTRIBUTED_RATELIMIT_ENABLED": "True",
            "GLOBAL_RATE_LIMIT": str(rate_limit),
            "DIST_WINDOW_MS": str(window_ms),
            "MAX_RETRIES": "0",
            "UPSTREAM_TIMEOUT": "20",
            "TARGET_PROFILE": "smb",
            "AUDIT_CHAIN_ANCHOR_URL": "",
            "REQUIRE_ENCRYPTED_DB": "False",
            "PYTHONPATH": str(ROOT),
            "PYTHONIOENCODING": "utf-8",
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "NO_PROXY": "127.0.0.1,localhost,::1",
            "no_proxy": "127.0.0.1,localhost,::1",
        }
    )
    return env


class LocalMockUpstream:
    """Loopback OpenAI-compatible mock used only to make admitted requests 200.

    This is deliberately a test fixture, not a model. It exists so the check
    can distinguish "admitted at the rate-limit layer" (HTTP 200 through the
    gateway) from "rejected" (HTTP 429) without any external network or key.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._chat_calls = 0
        self._models: list[str] = []
        self._started = False
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_handler(self))
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="ci-local-mock-upstream",
            daemon=True,
        )

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    @property
    def chat_calls(self) -> int:
        with self._lock:
            return self._chat_calls

    @property
    def models(self) -> list[str]:
        with self._lock:
            return list(self._models)

    def start(self) -> None:
        if not self._started:
            self._thread.start()
            self._started = True

    def stop(self) -> None:
        if not self._started:
            self._server.server_close()
            return
        self._started = False
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def _record(self, model: str) -> int:
        with self._lock:
            self._chat_calls += 1
            self._models.append(model)
            return self._chat_calls


def _make_mock_handler(owner: LocalMockUpstream) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            # 先读完请求体，再处理 404/401；否则服务端在未读 body 时关闭连接，
            # Windows 会发 RST，客户端可能拿不到真实的 401/404 响应。
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b""
            if urlsplit(self.path).path != UPSTREAM_PATH:
                self._send_json(404, {"error": {"message": "mock path not found"}})
                return
            if self.headers.get("Authorization") != f"Bearer {UPSTREAM_API_KEY}":
                self._send_json(401, {"error": {"message": "mock auth mismatch"}})
                return
            payload = _json_body(raw)
            if not isinstance(payload, dict):
                self._send_json(400, {"error": {"message": "mock expected JSON object"}})
                return
            model = str(payload.get("model") or "")
            call_no = owner._record(model)
            self._send_json(
                200,
                {
                    "id": f"chatcmpl-ci-local-{call_no}",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": UPSTREAM_REPLY},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 3,
                        "completion_tokens": 3,
                        "total_tokens": 6,
                    },
                },
            )

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
            return

    return Handler


class GatewayReplica:
    """One real ``uvicorn gateway.main:app`` subprocess on a localhost port."""

    def __init__(self, name: str, port: int, log_path: Path) -> None:
        self.name = name
        self.port = port
        self.base = f"http://127.0.0.1:{port}"
        self.log_path = log_path
        self.proc: subprocess.Popen[bytes] | None = None
        self.version = ""
        self.healthy = False
        self._log_file: Any = None

    def start(
        self,
        env: dict[str, str],
        *,
        extra_secrets: Iterable[str] = (),
        timeout: float = 75.0,
    ) -> None:
        self._log_file = open(self.log_path, "wb", buffering=0)  # noqa: SIM115
        popen_kwargs: dict[str, Any] = {
            "cwd": str(ROOT),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": self._log_file,
            "stderr": subprocess.STDOUT,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            popen_kwargs["start_new_session"] = True
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "gateway.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--log-level",
                "warning",
                "--no-access-log",
            ],
            **popen_kwargs,
        )
        self._wait_healthy(extra_secrets=extra_secrets, timeout=timeout)

    def _wait_healthy(
        self,
        *,
        extra_secrets: Iterable[str] = (),
        timeout: float = 75.0,
    ) -> None:
        deadline = time.monotonic() + timeout
        last_note = "no response yet"
        while time.monotonic() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                tail = self.log_tail(extra_secrets)
                raise AssertionError(
                    f"gateway {self.name} exited early (code {self.proc.returncode}): {tail}"
                )
            try:
                status, raw = _http_request("GET", self.base + "/health", timeout=3.0)
                body = _json_body(raw)
                if (
                    status == 200
                    and isinstance(body, dict)
                    and body.get("status") == "ok"
                ):
                    self.version = str(body.get("version") or "")
                    self.healthy = True
                    return
                last_note = f"status={status}"
            except Exception as exc:  # noqa: BLE001 - startup polling
                last_note = (
                    f"{type(exc).__name__}: {_sanitize_text(str(exc), extra_secrets)}"
                )
            time.sleep(0.35)
        tail = self.log_tail(extra_secrets)
        raise AssertionError(
            f"gateway {self.name} was not healthy within {timeout:.0f}s "
            f"({last_note}): {tail}"
        )

    def log_tail(self, extra_secrets: Iterable[str] = ()) -> str:
        try:
            raw = self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return _sanitize_text(raw[-2500:], extra_secrets)

    def stop(self) -> None:
        self.healthy = False
        try:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=10)
        finally:
            if self._log_file is not None:
                try:
                    self._log_file.close()
                except OSError:
                    pass
                self._log_file = None


def _admin_create(
    replica: GatewayReplica,
    admin_key: str,
    path: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    status, raw = _http_request(
        "POST",
        replica.base + path,
        headers={"X-Admin-Key": admin_key, "Content-Type": "application/json"},
        body=body,
        timeout=30.0,
    )
    parsed = _json_body(raw)
    if status != 200 or not isinstance(parsed, dict):
        raise AssertionError(
            f"admin POST {path} failed: status={status} body={raw[:200]!r}"
        )
    return parsed


def _best_effort_delete(
    replicas: Iterable[GatewayReplica], admin_key: str, path: str
) -> bool:
    for replica in replicas:
        if not replica.healthy:
            continue
        try:
            status, _ = _http_request(
                "DELETE",
                replica.base + path,
                headers={"X-Admin-Key": admin_key},
                timeout=10.0,
            )
            if status == 200:
                return True
        except Exception:  # noqa: BLE001 - cleanup must not mask the primary result
            continue
    return False


def _send_chat(
    replica: GatewayReplica,
    tenant_key: str,
    model: str,
    prompt: str,
    *,
    timeout: float = 30.0,
) -> dict[str, Any]:
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 8,
        "temperature": 0.0,
        "stream": False,
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    try:
        status, raw = _http_request(
            "POST",
            replica.base + UPSTREAM_PATH,
            headers={
                "Authorization": f"Bearer {tenant_key}",
                "Content-Type": "application/json",
            },
            body=body,
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001 - reported as a failed request
        return {
            "replica": replica.name,
            "status": 0,
            "code": "",
            "message": "",
            "detail": f"{type(exc).__name__}: {_sanitize_text(str(exc), [tenant_key])}",
        }
    parsed = _json_body(raw)
    code, message = _error_fields(parsed)
    detail = ""
    if status != 200 and status != 429:
        detail = _sanitize_text(raw[:300].decode("utf-8", "replace"), [tenant_key])
    return {
        "replica": replica.name,
        "status": status,
        "code": code,
        "message": message,
        "detail": detail,
        "upstream_ok": (
            status == 200
            and isinstance(parsed, dict)
            and _assistant_text(parsed) == UPSTREAM_REPLY
        ),
    }


def _assistant_text(body: dict[str, Any]) -> str:
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        return ""
    first = choices[0]
    if not isinstance(first, dict):
        return ""
    message = first.get("message")
    if not isinstance(message, dict):
        return ""
    return str(message.get("content") or "")


def _outcome_label(outcome: dict[str, Any]) -> str:
    if outcome.get("message"):
        return f"{outcome['replica']}:{outcome['status']}({outcome['code']}:{outcome['message']})"
    return f"{outcome['replica']}:{outcome['status']}"


def run() -> dict[str, Any]:
    from redis import Redis

    database_url = _require_env("DATABASE_URL")
    redis_url = _require_env("REDIS_URL")
    limit = _env_int("VERIFY_REDIS_REPLICA_LIMIT", DEFAULT_RATE_LIMIT, minimum=2)
    window_ms = _env_int("VERIFY_REDIS_WINDOW_MS", DEFAULT_WINDOW_MS, minimum=1000)
    min_major = _env_int("VERIFY_REDIS_MIN_MAJOR", 0, minimum=0)
    db_backend = _database_backend(database_url)
    if db_backend not in ("postgresql", "sqlite"):
        raise SystemExit(
            "[redis-replicas] DATABASE_URL must be PostgreSQL (CI) or SQLite (local dry run)"
        )

    redis_client = Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=5,
        socket_timeout=5,
    )
    mock = LocalMockUpstream()
    replicas: list[GatewayReplica] = []
    secrets_to_redact: list[str] = []
    tenant_key = ""
    tenant_id = ""
    channel_id = ""
    admin_key = ""
    try:
        try:
            redis_client.ping()
            server_info = redis_client.info("server")
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(
                "Redis preflight failed: "
                f"{type(exc).__name__}: {_sanitize_text(str(exc), secrets_to_redact)}"
            ) from None
        redis_version = str(server_info.get("redis_version") or "unknown")
        major = _redis_major(redis_version)
        if major < min_major:
            raise AssertionError(
                f"expected Redis major >= {min_major}, got {redis_version!r}"
            )
        redis_client.delete(GLOBAL_LIMIT_KEY)
        with tempfile.TemporaryDirectory(prefix="gw-redis-replicas-") as tmp:
            tmp_path = Path(tmp)
            admin_key = "gw-redis-ci-" + secrets.token_hex(16)
            auditor_key = "gw-aud-redis-ci-" + secrets.token_hex(16)
            master_key = "gwmk-" + secrets.token_hex(24)
            secrets_to_redact.extend([admin_key, auditor_key, master_key])
            _write_secret_file(tmp_path / "admin_key.txt", admin_key)
            _write_secret_file(tmp_path / "admin_auditor_key.txt", auditor_key)
            _write_secret_file(tmp_path / "master_key.txt", master_key)
            (tmp_path / "workspace").mkdir(parents=True, exist_ok=True)

            port_a = _free_port()
            port_b = _free_port()
            while port_b == port_a:
                port_b = _free_port()
            replica_a = GatewayReplica("A", port_a, tmp_path / "gateway-a.log")
            replica_b = GatewayReplica("B", port_b, tmp_path / "gateway-b.log")
            replicas = [replica_a, replica_b]
            env_a = _child_env(
                tmp_path,
                database_url=database_url,
                redis_url=redis_url,
                port=port_a,
                rate_limit=limit,
                window_ms=window_ms,
            )
            env_b = _child_env(
                tmp_path,
                database_url=database_url,
                redis_url=redis_url,
                port=port_b,
                rate_limit=limit,
                window_ms=window_ms,
            )
            try:
                mock.start()
                # Start A first so seed/schema setup completes before B starts.
                replica_a.start(env_a, extra_secrets=secrets_to_redact)
                replica_b.start(env_b, extra_secrets=secrets_to_redact)
                if replica_a.proc is None or replica_b.proc is None:
                    raise AssertionError("gateway process handles were not created")
                if replica_a.proc.pid == replica_b.proc.pid:
                    raise AssertionError("gateway replicas unexpectedly share one PID")
                print(
                    f"[redis-replicas] healthy: A={replica_a.base} B={replica_b.base} "
                    f"pids={replica_a.proc.pid}/{replica_b.proc.pid} "
                    f"version={replica_a.version}"
                )

                nonce = secrets.token_hex(4)
                model = f"ci-redis-mock-{nonce}"
                created = _admin_create(
                    replica_a,
                    admin_key,
                    "/admin/tenants",
                    {
                        "name": f"ci-redis-replicas-{nonce}",
                        "rate_limit": 6000,
                        "quota_limit": 1_000_000,
                        "desensitize_enabled": False,
                    },
                )
                tenant_id = str(created.get("id") or "")
                tenant_key = str(created.get("api_key") or "")
                if not tenant_id or not tenant_key.startswith("sk-"):
                    raise AssertionError("admin tenant create did not return id/api_key")
                secrets_to_redact.append(tenant_key)

                channel = _admin_create(
                    replica_a,
                    admin_key,
                    "/admin/channels",
                    {
                        "name": f"ci-redis-mock-channel-{nonce}",
                        "provider": "openai",
                        "model": model,
                        "aliases": "",
                        "capabilities": "chat",
                        "base_url": mock.base_url,
                        "api_key": UPSTREAM_API_KEY,
                        "weight": 1,
                        "cost_input": 0.0,
                        "cost_output": 0.0,
                        "precision_score": 80.0,
                    },
                )
                channel_id = str(channel.get("id") or "")
                if not channel_id:
                    raise AssertionError("admin channel create did not return id")

                # Prove both processes can authenticate the same tenant key.
                allowed_outcomes: list[dict[str, Any]] = []
                for index in range(limit):
                    replica = replica_a if index % 2 == 0 else replica_b
                    outcome = _send_chat(
                        replica,
                        tenant_key,
                        model,
                        f"ci redis replica rate-limit probe {nonce} #{index + 1}",
                    )
                    allowed_outcomes.append(outcome)
                    if not outcome.get("upstream_ok"):
                        raise AssertionError(
                            f"admitted request {index + 1} via {replica.name} did not return "
                            f"the loopback mock reply: status={outcome['status']} "
                            f"code={outcome['code']!r} detail={outcome['detail']!r}"
                        )

                mock_calls_after_allowed = mock.chat_calls
                upstream_models = mock.models
                zcard_after_allowed = int(redis_client.zcard(GLOBAL_LIMIT_KEY))
                ttl_after_allowed = int(redis_client.ttl(GLOBAL_LIMIT_KEY))
                if mock_calls_after_allowed != limit:
                    raise AssertionError(
                        f"loopback mock upstream saw {mock_calls_after_allowed} calls, expected {limit}"
                    )
                if len(upstream_models) != limit or any(m != model for m in upstream_models):
                    raise AssertionError(
                        f"loopback mock upstream models unexpected: {upstream_models!r}"
                    )
                if zcard_after_allowed != limit:
                    raise AssertionError(
                        f"Redis {GLOBAL_LIMIT_KEY} cardinality after admitted requests is "
                        f"{zcard_after_allowed}, expected {limit}"
                    )

                blocked_outcomes: list[dict[str, Any]] = []
                for index in range(2):
                    for replica in (replica_a, replica_b):
                        outcome = _send_chat(
                            replica,
                            tenant_key,
                            model,
                            f"ci redis replica global-limit probe {nonce} "
                            f"blocked #{index + 1} {replica.name}",
                        )
                        blocked_outcomes.append(outcome)
                        if (
                            outcome["status"] != 429
                            or outcome["code"] != "rate_limited"
                            or outcome["message"] != GLOBAL_LIMIT_MESSAGE
                        ):
                            raise AssertionError(
                                f"expected global 429 from {replica.name}, got "
                                f"status={outcome['status']} code={outcome['code']!r} "
                                f"message={outcome['message']!r} detail={outcome['detail']!r}"
                            )

                mock_calls_after_blocked = mock.chat_calls
                zcard_after_blocked = int(redis_client.zcard(GLOBAL_LIMIT_KEY))
                if mock_calls_after_blocked != limit:
                    raise AssertionError(
                        f"loopback mock upstream saw {mock_calls_after_blocked} calls after "
                        f"rejected requests, expected {limit}"
                    )
                if zcard_after_blocked != limit:
                    raise AssertionError(
                        f"Redis {GLOBAL_LIMIT_KEY} cardinality after rejected requests is "
                        f"{zcard_after_blocked}, expected {limit}"
                    )
                if {outcome["replica"] for outcome in blocked_outcomes} != {"A", "B"}:
                    raise AssertionError("rejected requests were not observed on both processes")
                if any(replica.proc is None or replica.proc.poll() is not None for replica in replicas):
                    raise AssertionError("a gateway process exited before the check finished")

                print(
                    f"[redis-replicas] Redis {redis_version} ({db_backend} shared DB); "
                    f"global limit={limit} window={window_ms}ms"
                )
                print(
                    f"[redis-replicas] admitted ({len(allowed_outcomes)}): "
                    + " ".join(_outcome_label(item) for item in allowed_outcomes)
                )
                print(
                    f"[redis-replicas] loopback mock upstream calls after admitted: "
                    f"{mock_calls_after_allowed} (test fixture, not model evidence)"
                )
                print(
                    f"[redis-replicas] Redis ZCARD {GLOBAL_LIMIT_KEY} after admitted: "
                    f"{zcard_after_allowed} (ttl={ttl_after_allowed}s)"
                )
                print(
                    f"[redis-replicas] rejected ({len(blocked_outcomes)}): "
                    + " ".join(_outcome_label(item) for item in blocked_outcomes)
                )
                print(
                    f"[redis-replicas] Redis ZCARD {GLOBAL_LIMIT_KEY} after rejected: "
                    f"{zcard_after_blocked}; loopback mock upstream calls: "
                    f"{mock_calls_after_blocked}"
                )
                summary = {
                    "gateway_version": GATEWAY_VERSION,
                    "replicas": {"A": replica_a.base, "B": replica_b.base},
                    "replica_pids": {
                        "A": replica_a.proc.pid,
                        "B": replica_b.proc.pid,
                    },
                    "database_backend": db_backend,
                    "redis_version": redis_version,
                    "redis_key": GLOBAL_LIMIT_KEY,
                    "global_limit": limit,
                    "window_ms": window_ms,
                    "admitted": [
                        {"replica": o["replica"], "status": o["status"]}
                        for o in allowed_outcomes
                    ],
                    "rejected": [
                        {
                            "replica": o["replica"],
                            "status": o["status"],
                            "code": o["code"],
                            "message": o["message"],
                        }
                        for o in blocked_outcomes
                    ],
                    "redis_zcard_after_admitted": zcard_after_allowed,
                    "redis_zcard_after_rejected": zcard_after_blocked,
                    "redis_ttl_after_admitted_s": ttl_after_allowed,
                    "loopback_mock_upstream_calls": mock_calls_after_blocked,
                    "loopback_mock_upstream_is_model_evidence": False,
                    "evidence_kind": (
                        "two real gateway processes + shared Redis global limiter + "
                        "real HTTP 429 on both processes; loopback mock upstream only"
                    ),
                }
                print(
                    "[redis-replicas] evidence: "
                    + json.dumps(summary, ensure_ascii=False)
                )
                print(
                    "[redis-replicas] PASS: first "
                    f"{limit} requests admitted across A/B, then global 429 from both A and B"
                )
                return summary
            finally:
                # Clean up this run's own rows while at least one replica may still serve.
                if channel_id:
                    _best_effort_delete(
                        replicas, admin_key, f"/admin/channels/{channel_id}"
                    )
                if tenant_id:
                    _best_effort_delete(replicas, admin_key, f"/admin/tenants/{tenant_id}")
                for replica in reversed(replicas):
                    replica.stop()
                mock.stop()
                try:
                    redis_client.delete(GLOBAL_LIMIT_KEY)
                except Exception:  # noqa: BLE001 - cleanup best effort
                    pass
    finally:
        try:
            redis_client.close()
        except Exception:  # noqa: BLE001
            pass


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    try:
        run()
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        print(f"[redis-replicas] FAIL: {_sanitize_text(str(exc))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
