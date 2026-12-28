#!/usr/bin/env python3
"""Shared helpers for the L1 live verification script.

This module deliberately contains no mocked provider, DNS or MCP behaviour.
It only provides plumbing: redaction, real HTTP/SSE calls, real gateway
subprocesses, real local TCP listeners and a real stdio JSON-RPC client.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
FIXTURE_FILE = SCRIPTS_DIR / "live_verify_fixtures" / "tamper_mcp.py"

_URL_RE = re.compile(r"(?i)\b(?:https?|file)://[^\s\"'<>]+")
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)
_WIN_PATH_RE = re.compile(r"(?i)(?<![\w])[A-Z]:[\\/][^\s\"'<>]+")
_UNC_PATH_RE = re.compile(r"\\\\[^\s\"'<>]+")
_POSIX_PATH_RE = re.compile(r"(?<![\w.])/(?:tmp|var|home|Users|root|opt|workspace|private)/[^\s\"'<>]+")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_KEY_RE = re.compile(r"\b(?:sk|gwmk|gw|app|cf)-[A-Za-z0-9_-]{12,}\b")
_API_KEY_FIELD_RE = re.compile(r'(?i)("?api[_-]?key"?\s*[:=]\s*"?)([A-Za-z0-9._-]{8,})')
_CIPHERTEXT_RE = re.compile(r"enc:v2:")


def utf8_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_hex(value: str | bytes) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def read_gateway_version() -> str:
    try:
        text = (ROOT / "gateway" / "__init__.py").read_text(encoding="utf-8")
    except OSError:
        return "unknown"
    match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    return match.group(1) if match else "unknown"


def _read_git_dir_commit() -> str:
    git_dir = ROOT / ".git"
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    if re.fullmatch(r"[0-9a-f]{40}", head):
        return head
    if head.startswith("ref:"):
        ref = head.split(":", 1)[1].strip()
        ref_path = git_dir / ref
        try:
            value = ref_path.read_text(encoding="utf-8").strip()
            if re.fullmatch(r"[0-9a-f]{40}", value):
                return value
        except OSError:
            pass
        try:
            for line in (git_dir / "packed-refs").read_text(encoding="utf-8").splitlines():
                parts = line.strip().split()
                if len(parts) == 2 and parts[1] == ref and re.fullmatch(r"[0-9a-f]{40}", parts[0]):
                    return parts[0]
        except OSError:
            pass
    return ""


def resolve_commit() -> tuple[str, str]:
    """Return (commit, source). Never runs git commands that could need config."""
    env_commit = (
        os.environ.get("LIVE_VERIFY_COMMIT") or os.environ.get("GATEWAY_COMMIT") or ""
    ).strip()
    if env_commit:
        return env_commit, "env"
    git = shutil.which("git")
    if git:
        try:
            result = subprocess.run(
                [git, "rev-parse", "HEAD"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            candidate = (result.stdout or "").strip()
            if result.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", candidate):
                return candidate, "git"
        except (OSError, subprocess.SubprocessError):
            pass
    from_git_dir = _read_git_dir_commit()
    if from_git_dir:
        return from_git_dir, "git_dir"
    return "unknown", "unavailable"


def integrity_baseline_status() -> dict:
    """Read-only check of gateway/security/baseline.json against current files."""
    baseline_path = ROOT / "gateway" / "security" / "baseline.json"
    if not baseline_path.exists():
        return {"exists": False, "matches": None, "files": 0, "mismatched_files": 0}
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"exists": True, "matches": None, "files": 0, "mismatched_files": 0}
    if not isinstance(baseline, dict):
        return {"exists": True, "matches": None, "files": 0, "mismatched_files": 0}
    mismatched = 0
    for rel, expected in baseline.items():
        if not isinstance(rel, str) or not isinstance(expected, str):
            continue
        path = ROOT / rel
        try:
            actual = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "<missing>"
        except OSError:
            actual = "<unreadable>"
        if actual != expected:
            mismatched += 1
    return {
        "exists": True,
        "matches": mismatched == 0,
        "files": len(baseline),
        "mismatched_files": mismatched,
    }


class Redactor:
    """Removes known secrets and sensitive shapes from report/console strings."""

    def __init__(self) -> None:
        self._secrets: set[str] = set()
        self._short_secrets: set[str] = set()
        self._lock = threading.Lock()

    def add(self, value: Any) -> None:
        if not isinstance(value, str):
            return
        value = value.strip()
        if not value:
            return
        with self._lock:
            if len(value) >= 8:
                self._secrets.add(value)
            else:
                self._short_secrets.add(value)

    def add_url(self, url: Any) -> None:
        if not isinstance(url, str) or not url.strip():
            return
        value = url.strip()
        self.add(value)
        try:
            parsed = urlparse(value)
            if parsed.password:
                self.add(parsed.password)
        except ValueError:
            pass

    @property
    def secret_count(self) -> int:
        with self._lock:
            return len(self._secrets)

    def redact_text(self, text: str) -> str:
        if not isinstance(text, str) or not text:
            return text
        out = text
        with self._lock:
            secrets = sorted(self._secrets, key=len, reverse=True)
        for secret in secrets:
            if secret in out:
                out = out.replace(secret, "<secret:redacted>")
        out = _URL_RE.sub("<url:redacted>", out)
        out = _IPV4_RE.sub("<ip:redacted>", out)
        out = _WIN_PATH_RE.sub("<path:redacted>", out)
        out = _UNC_PATH_RE.sub("<path:redacted>", out)
        out = _POSIX_PATH_RE.sub("<path:redacted>", out)
        out = _BEARER_RE.sub(lambda m: m.group(1) + "<token:redacted>", out)
        out = _KEY_RE.sub("<secret:redacted>", out)
        out = _API_KEY_FIELD_RE.sub(lambda m: m.group(1) + "<secret:redacted>", out)
        return out

    def redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, dict):
            return {key: self.redact_obj(value) for key, value in obj.items()}
        if isinstance(obj, list):
            return [self.redact_obj(value) for value in obj]
        if isinstance(obj, tuple):
            return [self.redact_obj(value) for value in obj]
        return obj

    def scan_text(self, text: str) -> list[str]:
        """Return issue categories only; never return matched secret values."""
        issues: set[str] = set()
        with self._lock:
            secrets = list(self._secrets)
        if any(secret in text for secret in secrets):
            issues.add("known_secret")
        if _URL_RE.search(text):
            issues.add("url")
        if _IPV4_RE.search(text):
            issues.add("ipv4")
        if _CIPHERTEXT_RE.search(text):
            issues.add("ciphertext")
        if _BEARER_RE.search(text):
            issues.add("bearer")
        if _KEY_RE.search(text):
            issues.add("key_like")
        if _WIN_PATH_RE.search(text) or _UNC_PATH_RE.search(text):
            issues.add("windows_path")
        return sorted(issues)


def _classes_of_ip(words: list[str]) -> list[str]:
    out: set[str] = set()
    for word in words:
        try:
            ip = ipaddress.ip_address(word)
        except ValueError:
            continue
        if ip.is_loopback:
            out.add("loopback")
        elif ip.is_link_local:
            out.add("link-local")
        elif ip.is_private:
            out.add("private")
        elif ip.is_unspecified:
            out.add("unspecified")
        elif ip.is_multicast:
            out.add("multicast")
        elif ip.is_reserved:
            out.add("reserved")
        else:
            out.add("public")
    return sorted(out)


def address_classes(address: str) -> list[str]:
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return []
    return _classes_of_ip([address])


def resolve_host_classes(host: str, timeout: float = 8.0) -> tuple[list[str], str]:
    """Resolve a host with the real OS resolver. Returns (classes, error_kind)."""
    host = (host or "").strip().strip("[]")
    if not host:
        return [], "no_host"
    try:
        ipaddress.ip_address(host)
        return _classes_of_ip([host]), ""
    except ValueError:
        pass
    result: dict[str, Any] = {}

    def _lookup() -> None:
        try:
            infos = socket.getaddrinfo(host, None)
            result["addresses"] = sorted({str(info[4][0]) for info in infos})
        except socket.gaierror:
            result["error"] = "dns_resolution_failed"
        except OSError:
            result["error"] = "dns_resolution_failed"

    worker = threading.Thread(target=_lookup, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        return [], "dns_timeout"
    if result.get("error"):
        return [], str(result["error"])
    classes = _classes_of_ip(list(result.get("addresses") or []))
    if not classes:
        return [], "dns_no_result"
    return classes, ""


def target_class(classes: list[str]) -> str:
    for candidate in (
        "loopback",
        "link-local",
        "private",
        "unspecified",
        "multicast",
        "reserved",
        "public",
    ):
        if candidate in classes:
            return candidate
    return "unknown"


def url_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").strip()
    except ValueError:
        return ""


def url_host_classes(url: str, timeout: float = 8.0) -> tuple[list[str], str]:
    return resolve_host_classes(url_host(url), timeout=timeout)


def scrubbed_child_env() -> dict[str, str]:
    """Environment for child processes: no live-verify credentials or provider keys."""
    env: dict[str, str] = {}
    blocked_prefixes = ("GATEWAY_", "LIVE_VERIFY_", "MODEL_", "OLLAMA_", "SSRF_", "UVX_", "NPX_")
    blocked_exact = {
        "DATABASE_URL",
        "REDIS_URL",
        "PORT",
        "ADMIN_MASTER_KEY",
        "ADMIN_AUDITOR_KEY",
        "ADMIN_KEY_FILE",
        "PERSONAL_WORKSPACE_DIR",
        "GATEWAY_DEV_BYPASS",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "DEEPSEEK_API_KEY",
        "DASHSCOPE_API_KEY",
        "MOONSHOT_API_KEY",
        "ZHIPUAI_API_KEY",
        "QWEN_API_KEY",
        "HF_TOKEN",
    }
    for key, value in os.environ.items():
        upper = key.upper()
        if upper in blocked_exact or upper.startswith(blocked_prefixes):
            continue
        if upper.endswith(("_API_KEY", "_MASTER_KEY", "_SECRET", "_PASSWORD")):
            continue
        env[key] = value
    return env


def merge_no_proxy(env: dict[str, str]) -> None:
    existing = env.get("NO_PROXY") or env.get("no_proxy") or ""
    parts = [item.strip() for item in existing.split(",") if item.strip()]
    for host in ("127.0.0.1", "localhost", "::1"):
        if host not in parts:
            parts.append(host)
    value = ",".join(parts)
    env["NO_PROXY"] = value
    env["no_proxy"] = value


def resolve_command(raw: str) -> Optional[str]:
    value = (raw or "").strip().strip('"')
    if not value:
        return None
    found = shutil.which(value)
    if found:
        return found
    candidate = Path(value)
    if candidate.is_file():
        return str(candidate)
    return None


def command_label(resolved: Optional[str], fallback: str) -> str:
    if not resolved:
        return fallback
    name = Path(resolved).name
    return name or fallback


@dataclass
class HttpResult:
    status: int
    headers: dict[str, str]
    text: str
    json: Any
    elapsed_ms: float
    error_kind: str = ""

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


def http_call(
    method: str,
    url: str,
    *,
    headers: Optional[dict[str, str]] = None,
    json_body: Any = None,
    content: Optional[bytes] = None,
    timeout: float = 60.0,
    trust_env: bool = False,
) -> HttpResult:
    """Perform one real HTTP request. Never raises for network/HTTP errors."""
    start = time.perf_counter()
    kwargs: dict[str, Any] = {}
    if content is not None:
        kwargs["content"] = content
    elif json_body is not None:
        kwargs["json"] = json_body
    try:
        timeout_obj = httpx.Timeout(timeout, connect=min(10.0, timeout))
        with httpx.Client(
            trust_env=trust_env, follow_redirects=False, timeout=timeout_obj
        ) as client:
            response = client.request(method, url, headers=dict(headers or {}), **kwargs)
            elapsed = (time.perf_counter() - start) * 1000
            text = response.text
            parsed: Any = None
            try:
                parsed = response.json()
            except (ValueError, json.JSONDecodeError):
                parsed = None
            return HttpResult(
                status=response.status_code,
                headers={key.lower(): value for key, value in response.headers.items()},
                text=text,
                json=parsed,
                elapsed_ms=elapsed,
            )
    except httpx.TimeoutException:
        return HttpResult(0, {}, "", None, (time.perf_counter() - start) * 1000, "timeout")
    except httpx.HTTPError:
        return HttpResult(0, {}, "", None, (time.perf_counter() - start) * 1000, "http_error")
    except (ValueError, OSError):
        return HttpResult(0, {}, "", None, (time.perf_counter() - start) * 1000, "request_error")


@dataclass
class SseOutcome:
    status: int
    headers: dict[str, str]
    chunk_count: int
    usage: Optional[dict]
    ttft_ms: Optional[float]
    elapsed_ms: float
    done_marker: bool
    content_chars: int
    finish_reason: str
    error_kind: str

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


def sse_chat(
    url: str,
    *,
    headers: Optional[dict[str, str]] = None,
    json_body: Any = None,
    timeout: float = 180.0,
) -> SseOutcome:
    """Call a real SSE endpoint through httpx and measure first-data latency."""
    start = time.perf_counter()
    chunk_count = 0
    ttft_ms: Optional[float] = None
    usage: Optional[dict] = None
    done_marker = False
    content_chars = 0
    finish_reason = ""
    error_kind = ""
    status = 0
    resp_headers: dict[str, str] = {}
    try:
        timeout_obj = httpx.Timeout(timeout, connect=min(10.0, timeout))
        with httpx.Client(
            trust_env=False, follow_redirects=False, timeout=timeout_obj
        ) as client:
            with client.stream("POST", url, headers=dict(headers or {}), json=json_body) as response:
                status = response.status_code
                resp_headers = {key.lower(): value for key, value in response.headers.items()}
                if status != 200:
                    try:
                        response.read()
                    except httpx.HTTPError:
                        pass
                    return SseOutcome(
                        status, resp_headers, 0, None, None,
                        (time.perf_counter() - start) * 1000, False, 0, "", "http_error",
                    )
                for line in response.iter_lines():
                    if not line:
                        continue
                    if not line.startswith("data:"):
                        continue
                    payload = line[5:].strip()
                    if payload == "[DONE]":
                        done_marker = True
                        continue
                    try:
                        chunk = json.loads(payload)
                    except (ValueError, json.JSONDecodeError):
                        continue
                    if not isinstance(chunk, dict):
                        continue
                    if ttft_ms is None:
                        ttft_ms = (time.perf_counter() - start) * 1000
                    chunk_count += 1
                    raw_usage = chunk.get("usage")
                    if isinstance(raw_usage, dict) and (
                        raw_usage.get("prompt_tokens") is not None
                        or raw_usage.get("completion_tokens") is not None
                    ):
                        usage = raw_usage
                    choices = chunk.get("choices") or []
                    if choices and isinstance(choices[0], dict):
                        choice = choices[0]
                        if choice.get("finish_reason"):
                            finish_reason = str(choice.get("finish_reason"))
                        delta = choice.get("delta") or {}
                        if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                            content_chars += len(delta["content"])
    except httpx.TimeoutException:
        error_kind = "timeout"
    except httpx.HTTPError:
        error_kind = "stream_error"
    except (ValueError, OSError):
        error_kind = "stream_error"
    return SseOutcome(
        status=status,
        headers=resp_headers,
        chunk_count=chunk_count,
        usage=usage,
        ttft_ms=ttft_ms,
        elapsed_ms=(time.perf_counter() - start) * 1000,
        done_marker=done_marker,
        content_chars=content_chars,
        finish_reason=finish_reason,
        error_kind=error_kind,
    )


def free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def terminate_process_tree(proc: subprocess.Popen, timeout: float = 10.0) -> None:
    """Stop a subprocess and any children it spawned (npx -> node, gateway -> MCP)."""
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


class GatewayStartError(RuntimeError):
    def __init__(self, kind: str, detail: str = "") -> None:
        super().__init__(f"{kind}: {detail}" if detail else kind)
        self.kind = kind
        self.detail = detail


@dataclass
class GatewayEnv:
    root: Path
    db_path: Path
    master_key_file: Path
    admin_key_file: Path
    workspace: Path
    logs_dir: Path
    admin_key: str

    @property
    def history_file(self) -> Path:
        return self.master_key_file.with_name(self.master_key_file.stem + "_history.txt")


class GatewayInstance:
    """A real `python -m gateway.server` subprocess with isolated files and keys."""

    def __init__(
        self,
        *,
        env: GatewayEnv,
        name: str,
        redactor: Redactor,
        allow_hosts: str = "",
        redis_url: str = "",
        extra_env: Optional[dict[str, str]] = None,
        start_timeout: float = 75.0,
    ) -> None:
        self.env = env
        self.name = name
        self.redactor = redactor
        self.allow_hosts = allow_hosts
        self.redis_url = redis_url
        self.extra_env = dict(extra_env or {})
        self.start_timeout = start_timeout
        self.proc: Optional[subprocess.Popen] = None
        self.port = 0
        self.base = ""
        self.version = ""
        self.log_path: Optional[Path] = None
        self._log_file: Any = None
        self._starts = 0
        self.health: dict[str, Any] = {}

    @property
    def admin_headers(self) -> dict[str, str]:
        return {"X-Admin-Key": self.env.admin_key}

    def _build_env(self) -> dict[str, str]:
        env = scrubbed_child_env()
        merge_no_proxy(env)
        env.update({
            "GATEWAY_HOST": "127.0.0.1",
            "GATEWAY_PORT": str(self.port),
            "PORT": str(self.port),
            "GATEWAY_TLS": "0",
            "GATEWAY_LOG_LEVEL": "warning",
            "GATEWAY_MASTER_KEY_FILE": str(self.env.master_key_file),
            "ADMIN_MASTER_KEY": self.env.admin_key,
            "ADMIN_KEY_FILE": str(self.env.admin_key_file),
            "DATABASE_URL": "sqlite:///" + self.env.db_path.as_posix(),
            "PERSONAL_WORKSPACE_DIR": str(self.env.workspace),
            "REDIS_URL": self.redis_url,
            # Explicit safety/governance settings so a local .env cannot weaken L1.
            "SSRF_PROTECTION_ENABLED": "True",
            "SSRF_ALLOW_HOSTS": self.allow_hosts,
            "QUOTA_ENFORCED": "True",
            "CACHE_ENABLED": "True",
            "CACHE_TTL": "300",
            "SEMANTIC_CACHE_ENABLED": "False",
            "SEMANTIC_CACHE_EMBED_URL": "",
            "DESENSITIZE_ENABLED": "True",
            "SIGNATURE_REQUIRED": "False",
            "PROMPT_INJECT_ENABLED": "True",
            "PROMPT_INJECT_POLICY": "block",
            "TOOL_GOVERNANCE_ENABLED": "True",
            "TOOL_CONFIRM_TTL": "300",
            "DESC_PIN_ENABLED": "True",
            "SECURITY_BIDIRECTIONAL_ENABLED": "True",
            "SECURITY_OUTPUT_POLICY_ENABLED": "True",
            "SECURITY_TOOL_MONITOR_ENABLED": "True",
            "SECURITY_AUDIT_CHAIN_ENABLED": "True",
            "STREAM_INCLUDE_USAGE": "True",
            "STREAM_USAGE_ESTIMATE": "True",
            "STREAM_FALLBACK_ENABLED": "True",
            "HEALTH_PROBE_ENABLED": "False",
            "HEALTH_PROBE_TIMEOUT": "8",
            "STRICT_MODEL_RESOLUTION": "True",
            "ROUTING_AUTO_ENABLED": "True",
            "CASCADE_ENABLED": "True",
            "MAX_RETRIES": "2",
            "UPSTREAM_TIMEOUT": "120",
            "DISTRIBUTED_RATELIMIT_ENABLED": "True",
            "GLOBAL_RATE_LIMIT": "0",
            "DIST_WINDOW_MS": "1000",
            "SESSION_BUDGET_ENABLED": "True",
            "AUDIT_CHAIN_ANCHOR_URL": "",
            "TARGET_PROFILE": "smb",
            "AGENT_LOOP_ENABLED": "True",
            "TOOL_RECOMMEND_ENABLED": "True",
            "CLASSIFIED_MODE": "False",
            "REQUIRE_ENCRYPTED_DB": "False",
            "PYTHONPATH": str(ROOT),
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        env.update(self.extra_env)
        return env

    def start(self) -> dict[str, Any]:
        self._starts += 1
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        assert self.log_path is None or self._log_file is None
        log_path = self.env.logs_dir / f"{self.name}-{self._starts}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_file = open(log_path, "wb")
        self.log_path = log_path
        popen_kwargs: dict[str, Any] = {
            "cwd": str(ROOT),
            "env": self._build_env(),
            "stdin": subprocess.DEVNULL,
            "stdout": self._log_file,
            "stderr": subprocess.STDOUT,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            popen_kwargs["start_new_session"] = True
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "gateway.server"],
            **popen_kwargs,
        )
        deadline = time.monotonic() + self.start_timeout
        last_note = ""
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                tail = self._tail()
                self.stop()
                raise GatewayStartError(
                    "gateway_exited_before_healthy",
                    f"exit_code={self.proc.returncode if self.proc else 'unknown'} {tail}",
                )
            result = http_call("GET", self.base + "/health", timeout=3.0)
            if result.status == 200 and isinstance(result.json, dict) and result.json.get("status") == "ok":
                self.health = result.json
                self.version = str(result.json.get("version") or "")
                return result.json
            last_note = f"status={result.status} error={result.error_kind or 'none'}"
            time.sleep(0.35)
        tail = self._tail()
        self.stop()
        raise GatewayStartError("gateway_health_timeout", f"{last_note} {tail}")

    def _tail(self) -> str:
        if not self.log_path:
            return ""
        try:
            raw = self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return self.redactor.redact_text(raw[-1200:])

    def stop(self) -> None:
        proc = self.proc
        if proc is not None:
            terminate_process_tree(proc)
            self.proc = None
        if self._log_file is not None:
            try:
                self._log_file.close()
            except OSError:
                pass
            self._log_file = None

    def read_log_tail(self) -> str:
        return self._tail()


class _ListenerHandler(BaseHTTPRequestHandler):
    server_version = "live-verify-listener/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _handle(self) -> None:
        owner: ControlledHTTPServer = self.server.lv_owner
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 0:
            try:
                self.rfile.read(min(length, 2_000_000))
            except OSError:
                pass
        owner.record_hit(self.command, self.path)
        if owner.redirect_to:
            self.send_response(302)
            self.send_header("Location", owner.redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps(owner.chat_payload, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()


class ControlledHTTPServer:
    """A real local HTTP listener used to observe SSRF connection attempts."""

    def __init__(
        self,
        *,
        chat_json: bool = True,
        redirect_to: str = "",
        label: str = "listener",
    ) -> None:
        self.label = label
        self.redirect_to = redirect_to
        self.chat_payload = {
            "id": "chatcmpl-live-verify-control",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "allowlist-control-listener",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "allowlist-control-ok"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
        }
        self._lock = threading.Lock()
        self._hits: list[dict[str, Any]] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _ListenerHandler)
        self._server.daemon_threads = True
        self._server.lv_owner = self
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"lv-{label}",
            daemon=True,
        )
        self._started = False

    def start(self) -> "ControlledHTTPServer":
        if not self._started:
            self._thread.start()
            self._started = True
        return self

    def record_hit(self, method: str, path: str) -> None:
        with self._lock:
            self._hits.append({"method": method, "path": path[:200], "at": time.time()})

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    @property
    def hits(self) -> int:
        with self._lock:
            return len(self._hits)

    @property
    def hit_methods(self) -> list[str]:
        with self._lock:
            return [item["method"] for item in self._hits]

    def stop(self) -> None:
        if self._started:
            try:
                self._server.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                self._server.server_close()
            except Exception:  # noqa: BLE001
                pass
            self._started = False


class StdioMcpError(RuntimeError):
    def __init__(self, kind: str, detail: str = "", code: Any = None) -> None:
        super().__init__(f"{kind}: {detail}" if detail else kind)
        self.kind = kind
        self.detail = detail
        self.code = code


class StdioMcpSession:
    """Minimal real MCP stdio client (newline-delimited JSON-RPC 2.0)."""

    def __init__(
        self,
        command: str,
        args: Optional[list[str]] = None,
        *,
        env: Optional[dict[str, str]] = None,
        cwd: Optional[str] = None,
        timeout: float = 180.0,
        stderr_path: Optional[Path] = None,
    ) -> None:
        self.command = command
        self.args = [str(item) for item in (args or [])]
        self.env = dict(env or {})
        self.cwd = cwd
        self.timeout = timeout
        self.stderr_path = stderr_path
        self.proc: Optional[subprocess.Popen] = None
        self._stderr_file: Any = None
        self._queue: "queue.Queue[Any]" = queue.Queue()
        self._next_id = 0
        self._reader: Optional[threading.Thread] = None
        self.protocol_version = ""
        self.server_info: dict[str, Any] = {}

    def start(self) -> "StdioMcpSession":
        if self.stderr_path is not None:
            self.stderr_path.parent.mkdir(parents=True, exist_ok=True)
            self._stderr_file = open(self.stderr_path, "wb")
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": self._stderr_file if self._stderr_file is not None else subprocess.DEVNULL,
            "env": self.env,
            "cwd": self.cwd,
            "bufsize": 0,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            popen_kwargs["start_new_session"] = True
        try:
            self.proc = subprocess.Popen([self.command, *self.args], **popen_kwargs)
        except FileNotFoundError as exc:
            self.close()
            raise StdioMcpError("command_not_found", str(Path(self.command).name)) from exc
        except OSError as exc:
            self.close()
            raise StdioMcpError("spawn_failed", type(exc).__name__) from exc
        self._reader = threading.Thread(target=self._read_loop, name="lv-mcp-stdio", daemon=True)
        self._reader.start()
        return self

    def _read_loop(self) -> None:
        proc = self.proc
        if proc is None or proc.stdout is None:
            self._queue.put(None)
            return
        try:
            while True:
                raw = proc.stdout.readline()
                if not raw:
                    break
                text = raw.decode("utf-8", "replace").strip()
                if not text:
                    continue
                try:
                    message = json.loads(text)
                except (ValueError, json.JSONDecodeError):
                    continue
                self._queue.put(message)
        except (OSError, ValueError):
            pass
        finally:
            self._queue.put(None)

    def _send(self, payload: dict[str, Any]) -> None:
        proc = self.proc
        if proc is None or proc.stdin is None:
            raise StdioMcpError("not_started")
        data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            proc.stdin.write(data)
            proc.stdin.flush()
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError) as exc:
            raise StdioMcpError("write_failed", type(exc).__name__) from exc

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def request(
        self,
        method: str,
        params: Optional[dict[str, Any]] = None,
        *,
        request_id: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        self._next_id += 1
        rid = self._next_id if request_id is None else request_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        deadline = time.monotonic() + float(timeout or self.timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise StdioMcpError("timeout", method)
            try:
                message = self._queue.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                if self.proc is not None and self.proc.poll() is not None:
                    raise StdioMcpError(
                        "process_exited", f"exit_code={self.proc.returncode}"
                    ) from None
                continue
            if message is None:
                code = self.proc.returncode if self.proc is not None else None
                raise StdioMcpError("process_exited", f"exit_code={code}")
            items = message if isinstance(message, list) else [message]
            for item in items:
                if not isinstance(item, dict) or item.get("id") != rid:
                    continue
                if "error" in item:
                    error = item.get("error")
                    if isinstance(error, dict):
                        detail = str(error.get("message") or "")
                        code = error.get("code")
                    else:
                        detail = str(error)
                        code = None
                    raise StdioMcpError("rpc_error", detail[:300], code)
                result = item.get("result")
                return result if result is not None else {}

    def initialize(self) -> dict[str, Any]:
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "ai-gateway-live-verify", "version": "1.0"},
            },
            request_id=1,
        )
        if not isinstance(result, dict):
            raise StdioMcpError("bad_initialize_response")
        self.protocol_version = str(result.get("protocolVersion") or "")
        info = result.get("serverInfo")
        self.server_info = info if isinstance(info, dict) else {}
        self.notify("notifications/initialized")
        return result

    def list_tools(self) -> list[dict[str, Any]]:
        result = self.request("tools/list", {})
        tools = result.get("tools") if isinstance(result, dict) else None
        return [tool for tool in (tools or []) if isinstance(tool, dict) and tool.get("name")]

    def call_tool(self, name: str, arguments: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        result = self.request(
            "tools/call", {"name": name, "arguments": dict(arguments or {})}
        )
        return result if isinstance(result, dict) else {"result": result}

    def close(self) -> None:
        proc = self.proc
        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except (OSError, ValueError):
                pass
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                terminate_process_tree(proc)
            except OSError:
                pass
            if proc.poll() is None:
                terminate_process_tree(proc)
            self.proc = None
        if self._reader is not None:
            self._reader.join(timeout=0.5)
        if self._stderr_file is not None:
            try:
                self._stderr_file.close()
            except OSError:
                pass
            self._stderr_file = None

    def __enter__(self) -> "StdioMcpSession":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
