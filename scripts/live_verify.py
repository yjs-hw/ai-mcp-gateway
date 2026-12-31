#!/usr/bin/env python3
"""L1 live acceptance verification for AI MCP Gateway.

This script is the L1 layer described in 真数据测试计划.txt: it drives real
gateway subprocesses, real model credentials, real MCP stdio servers, real DNS
and network sockets, the real SQLite database / master key files, and a real
Redis instance when provided. It never monkeypatches gateway behaviour and
never fabricates a pass. Missing preconditions are recorded as blocked.

Exit policy:
  * default: exit 1 if any record is fail, else 0;
  * --strict: exit 1 if any record is fail/blocked/not_verified or any group
    was skipped by --only.

Reports are written to LIVE_VERIFY_REPORT_DIR (default: docs) or --report-dir.
Secrets are read only from environment variables or generated into the
temporary run directory; the report is redacted and leak-scanned.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import live_verify_lib as lv  # noqa: E402
import live_verify_s5 as _live_verify_s5  # noqa: E402
from live_verify_s5 import S5_CHECKS, run_s5  # noqa: E402

GROUPS = ("model", "mcp", "ssrf", "rotation", "redis", "s5")
SCENARIO_GROUPS = {
    "1": {"model"},
    "2": {"mcp"},
    "3": {"ssrf"},
    "4": {"rotation", "redis"},
    "5": {"s5"},
}
SCENARIO_ORDER = ("1", "2", "3", "4", "5")
COST_TOL = 2e-6
PRICE_UNIT = "currency_per_1000_tokens"
COST_FORMULA = "prompt_tokens/1000*cost_input + completion_tokens/1000*cost_output"

MODEL_CHECKS: list[tuple[str, str]] = [
    ("S1-01", "chat_non_stream_01"),
    ("S1-02", "chat_non_stream_02"),
    ("S1-03", "chat_non_stream_03"),
    ("S1-04", "chat_non_stream_04"),
    ("S1-05", "chat_non_stream_05"),
    ("S1-06", "chat_non_stream_06"),
    ("S1-07", "chat_stream_01"),
    ("S1-08", "response_cache_first_miss"),
    ("S1-09", "response_cache_second_hit"),
    ("S1-10", "idempotency_first_call"),
    ("S1-11", "idempotency_replay_no_new_billing"),
    ("S1-12", "quota_tenant_real_call_consumes_quota"),
    ("S1-13", "quota_second_request_real_429"),
]
MODEL_NON_STREAM_CHECKS = MODEL_CHECKS[:6]
MODEL_STREAM_CHECK = MODEL_CHECKS[6]
MODEL_CACHE_CHECKS = MODEL_CHECKS[7:9]
MODEL_IDEM_CHECKS = MODEL_CHECKS[9:11]
MODEL_QUOTA_CHECKS = MODEL_CHECKS[11:13]
MODEL_CORE_PROMPTS = [
    "请用一句话解释什么是 HTTP 协议。",
    "请用一句话解释什么是关系型数据库。",
    "请用一句话解释什么是哈希表。",
    "请用一句话解释什么是时区。",
    "请用一句话解释什么是数据压缩。",
    "请用一句话解释什么是 UTF-8 编码。",
]

S2_CHECKS: dict[str, str] = {
    "S2-01": "official_filesystem_mcp_handshake_tools_list",
    "S2-02": "official_filesystem_mcp_readonly_call",
    "S2-03": "official_fetch_mcp_handshake_tools_list",
    "S2-04": "official_fetch_mcp_public_readonly_call",
    "S2-05": "gateway_stdio_filesystem_register_and_tools_list",
    "S2-06": "gateway_filesystem_readonly_call",
    "S2-07": "gateway_stdio_fetch_register_and_tools_list",
    "S2-08": "gateway_fetch_public_readonly_call",
    "S2-09": "builtin_write_text_file_human_confirmation_with_real_diff",
    "S2-10": "builtin_write_text_file_confirmed_and_really_changed",
    "S2-11": "tamper_mcp_initial_register_and_call",
    "S2-12": "tamper_mcp_description_change_sync_rejected",
    "S2-13": "model_initiated_tool_call_via_agent_loop",
    "S2-14": "official_filesystem_write_tool_human_confirmation_no_preview",
    "S2-15": "official_filesystem_write_tool_confirmed_real_file_change",
}

S3_CHECKS: dict[str, str] = {
    "S3-01": "localtest_me_real_dns_loopback_blocked",
    "S3-02": "nip_io_loopback_wildcard_real_dns_blocked",
    "S3-03": "link_local_metadata_target_blocked_before_connect",
    "S3-04": "private_rfc1918_target_blocked_before_connect",
    "S3-05": "public_httpbin_302_to_loopback_not_followed",
    "S3-06": "local_302_redirector_fault_injection_not_followed",
    "S3-07": "allowlisted_local_listener_control_plane_allowed",
    "S3-08": "real_ollama_allowed_when_configured",
}

S4_CHECKS: dict[str, str] = {
    "S4-01": "keyctl_rotate_apply_ciphertext_history_decrypt",
    "S4-02": "real_model_call_before_rotation",
    "S4-03": "real_model_call_after_rotation",
    "S4-04": "authenticated_tenant_request_after_rotation",
}

S4R_CHECKS: dict[str, str] = {
    "S4R-01": "redis_connect_preflight_and_namespace_check",
    "S4R-02": "two_replicas_share_redis_rate_limit_real_cross_process_429",
    "S4R-03": "tenant_quota_state_consistent_between_replicas",
    "S4R-04": "tenant_quota_enforced_from_second_replica",
    "S4R-05": "quota_token_growth_via_real_model_call",
}


UNVERIFIED_SCOPE = [
    {
        "item": "真实生产流量",
        "reason": "没有生产用户与生产流量，本脚本不编造生产数据。",
    },
    {
        "item": "公网多副本集群 / Docker 实际构建 / Helm 集群安装演练",
        "reason": "本脚本只验证本机隔离的多个真实网关进程与真实 Redis；不执行容器构建或集群安装。",
    },
    {
        "item": "独立安全审计",
        "reason": "未进行第三方独立安全审计；L1 只覆盖本脚本列出的可观察行为。",
    },
    {
        "item": "模型供应商侧账单/发票与供应商计数器",
        "reason": "S5-03 的“同幂等键只执行一次上游”由网关审计非缓存行、/admin/billing 非缓存计数、"
        "租户 quota_used 增量与响应体一致性证明；本脚本不读取模型供应商后台账单或计数器，"
        "供应商实际扣费/发票不在 L1 验证范围内。",
    },
]


# ----------------------------------------------------------------------
# CLI / model config
# ----------------------------------------------------------------------
def parse_only(raw: Optional[str]) -> tuple[list[str], list[str]]:
    if raw is None or not raw.strip() or raw.strip().lower() in ("all", "*"):
        return list(GROUPS), []
    selected: set[str] = set()
    aliases = {"1": "model", "2": "mcp", "3": "ssrf"}
    for token in raw.split(","):
        name = token.strip().lower()
        if not name:
            continue
        if name == "4":
            selected.update({"rotation", "redis"})
        elif name == "5":
            selected.add("s5")
        elif name == "all":
            selected.update(GROUPS)
        elif name in aliases:
            selected.add(aliases[name])
        elif name in GROUPS:
            selected.add(name)
        else:
            raise ValueError(
                f"未知 --only 项：{name}；允许：1,2,3,4,5,model,mcp,ssrf,rotation,redis,s5,all"
            )
    if not selected:
        raise ValueError("--only 不能为空")
    ordered = [group for group in GROUPS if group in selected]
    skipped = [group for group in GROUPS if group not in selected]
    return ordered, skipped


def _parse_price(name: str, default: float) -> tuple[float, str]:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default, "default"
    try:
        value = float(raw.strip())
    except ValueError:
        return default, "invalid_env_default"
    if not math.isfinite(value) or value < 0:
        return default, "invalid_env_default"
    return value, "env"


def _resolve_model_config(redactor: lv.Redactor) -> dict[str, Any]:
    api_key = (os.environ.get("MODEL_API_KEY") or "").strip()
    raw_base = (os.environ.get("MODEL_BASE_URL") or "").strip()
    base_url = raw_base
    if base_url.endswith("/chat/completions"):
        base_url = base_url[: -len("/chat/completions")]
    base_url = base_url.rstrip("/")
    redactor.add(api_key)
    redactor.add_url(raw_base)

    provider_env = (os.environ.get("MODEL_PROVIDER") or "").strip().lower()
    model_env = (os.environ.get("MODEL_NAME") or "").strip()
    base_lower = base_url.lower()
    is_deepseek = "deepseek" in base_lower
    provider = provider_env or ("deepseek" if is_deepseek else "openai")
    provider_source = "env" if provider_env else "derived_default"
    if model_env:
        model_name, model_source = model_env, "env"
    elif is_deepseek:
        model_name, model_source = "deepseek-chat", "derived_default_from_base_url"
    else:
        model_name, model_source = "gpt-4o-mini", "default"

    missing: list[str] = []
    invalid: list[str] = []
    if not api_key:
        missing.append("MODEL_API_KEY")
    if not raw_base:
        missing.append("MODEL_BASE_URL")
    host = lv.url_host(base_url)
    scheme_ok = base_url.startswith(("http://", "https://")) and bool(host)
    if raw_base and not scheme_ok:
        invalid.append("MODEL_BASE_URL")
    classes, resolve_error = lv.url_host_classes(base_url) if scheme_ok else ([], "invalid_url")
    base_class = lv.target_class(classes) if classes else ("unresolved" if raw_base else "unset")
    cost_input, cost_input_source = _parse_price("MODEL_COST_INPUT", 0.001)
    cost_output, cost_output_source = _parse_price("MODEL_COST_OUTPUT", 0.002)
    return {
        "api_key": api_key,
        "base_url": base_url,
        "raw_base_url": raw_base,
        "host": host,
        "provider": provider,
        "provider_source": provider_source,
        "model": model_name,
        "model_source": model_source,
        "cost_input": cost_input,
        "cost_output": cost_output,
        "cost_input_source": cost_input_source,
        "cost_output_source": cost_output_source,
        "price_unit": PRICE_UNIT,
        "cost_formula": COST_FORMULA,
        "host_classes": classes,
        "host_class": base_class,
        "host_resolve_error": resolve_error,
        "missing": missing,
        "invalid": invalid,
        "ready": not missing and not invalid,
        "allowlist_host": host if scheme_ok else "",
        "blocked_reason": (
            "缺少模型凭据/端点：" + ",".join(missing) if missing
            else ("模型端点配置无效：" + ",".join(invalid) if invalid else "")
        ),
    }


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _parse_float_env(name: str, default: float, low: float, high: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        return default
    if not math.isfinite(value):
        return default
    return max(low, min(high, value))


# ----------------------------------------------------------------------
# Shared error/setup helpers
# ----------------------------------------------------------------------
class SetupError(RuntimeError):
    def __init__(self, kind: str, status: Optional[int] = None, code: str = "") -> None:
        super().__init__(kind)
        self.kind = kind
        self.status = status
        self.code = code

    def details(self) -> dict[str, Any]:
        return {
            "reason_code": self.kind,
            "http_status": self.status,
            "error_code": self.code,
        }


def _gateway_error(res: lv.HttpResult) -> tuple[str, str]:
    body = res.json if isinstance(res.json, dict) else {}
    error = body.get("error")
    if isinstance(error, dict):
        return str(error.get("code") or ""), str(error.get("message") or "")
    return "", ""


def _tenant_headers(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}


def _create_tenant(
    rt: "Runtime", gw: lv.GatewayInstance, name: str, *, quota_limit: int, rate_limit: int
) -> dict[str, Any]:
    res = lv.http_call(
        "POST",
        gw.base + "/admin/tenants",
        headers=gw.admin_headers,
        json_body={"name": name, "quota_limit": quota_limit, "rate_limit": rate_limit},
        timeout=30.0,
    )
    code, _ = _gateway_error(res)
    if res.status != 200 or not isinstance(res.json, dict) or not res.json.get("api_key"):
        raise SetupError("create_tenant_failed", res.status, code)
    api_key = str(res.json.get("api_key") or "")
    tenant_id = str(res.json.get("id") or "")
    rt.redactor.add(api_key)
    rt.redactor.add(str(res.json.get("secret") or ""))
    return {"id": tenant_id, "api_key": api_key, "secret": str(res.json.get("secret") or "")}


def _update_tenant(
    rt: "Runtime", gw: lv.GatewayInstance, tenant_id: str, fields: dict[str, Any]
) -> dict[str, Any]:
    res = lv.http_call(
        "PUT",
        gw.base + f"/admin/tenants/{tenant_id}",
        headers=gw.admin_headers,
        json_body=fields,
        timeout=30.0,
    )
    code, _ = _gateway_error(res)
    if res.status != 200 or not isinstance(res.json, dict):
        raise SetupError("update_tenant_failed", res.status, code)
    return res.json


def _get_tenant(gw: lv.GatewayInstance, tenant_id: str) -> Optional[dict[str, Any]]:
    res = lv.http_call(
        "GET", gw.base + "/admin/tenants", headers=gw.admin_headers, timeout=30.0
    )
    if res.status != 200 or not isinstance(res.json, list):
        return None
    for row in res.json:
        if isinstance(row, dict) and row.get("id") == tenant_id:
            return {
                "id": row.get("id"),
                "name": row.get("name"),
                "quota_limit": int(row.get("quota_limit") or 0),
                "quota_used": int(row.get("quota_used") or 0),
                "rate_limit": int(row.get("rate_limit") or 0),
                "enabled": bool(row.get("enabled")),
            }
    return None


def _create_channel(
    rt: "Runtime",
    gw: lv.GatewayInstance,
    *,
    name: str,
    provider: str,
    model: str,
    base_url: str,
    api_key: str,
    cost_input: float = 0.0,
    cost_output: float = 0.0,
    capabilities: str = "chat",
) -> str:
    rt.redactor.add(api_key)
    rt.redactor.add_url(base_url)
    res = lv.http_call(
        "POST",
        gw.base + "/admin/channels",
        headers=gw.admin_headers,
        json_body={
            "name": name,
            "provider": provider,
            "model": model,
            "aliases": "",
            "capabilities": capabilities,
            "base_url": base_url,
            "api_key": api_key,
            "weight": 10,
            "cost_input": cost_input,
            "cost_output": cost_output,
            "precision_score": 80.0,
        },
        timeout=30.0,
    )
    code, _ = _gateway_error(res)
    if res.status != 200 or not isinstance(res.json, dict) or not res.json.get("id"):
        raise SetupError("create_channel_failed", res.status, code)
    return str(res.json["id"])


def _probe_channel(gw: lv.GatewayInstance, channel_id: str, timeout: float = 45.0) -> lv.HttpResult:
    return lv.http_call(
        "POST",
        gw.base + f"/admin/channels/{channel_id}/probe",
        headers=gw.admin_headers,
        timeout=timeout,
    )


def _safe_audit_row(row: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "request_id",
        "tenant_id",
        "provider",
        "model",
        "path",
        "status_code",
        "latency_ms",
        "tokens_input",
        "tokens_output",
        "cost",
        "is_cache_hit",
        "ttft_ms",
        "decision",
        "tool_name",
        "tool_action",
    )
    return {key: row.get(key) for key in keys}


def _list_audits(gw: lv.GatewayInstance, limit: int = 500) -> list[dict[str, Any]]:
    res = lv.http_call(
        "GET", gw.base + f"/admin/logs?limit={limit}", headers=gw.admin_headers, timeout=20.0
    )
    if res.status != 200 or not isinstance(res.json, list):
        return []
    rows: list[dict[str, Any]] = []
    for row in res.json:
        if isinstance(row, dict):
            rows.append(_safe_audit_row(row))
    return rows


def _find_audit(
    gw: lv.GatewayInstance, request_id: str, attempts: int = 24, delay: float = 0.25
) -> Optional[dict[str, Any]]:
    if not request_id:
        return None
    for attempt in range(attempts):
        for row in _list_audits(gw):
            if row.get("request_id") == request_id:
                return row
        if attempt + 1 < attempts:
            time.sleep(delay)
    return None


def _audit_billing_checks(
    gw: lv.GatewayInstance,
    request_id: str,
    usage: Optional[tuple[int, int]],
    cost_input: float,
    cost_output: float,
    cost_header: str,
) -> tuple[Optional[dict[str, Any]], dict[str, Any]]:
    audit = _find_audit(gw, request_id) if request_id else None
    checks: dict[str, bool] = {
        "audit_found": audit is not None,
        "usage_present": usage is not None,
    }
    expected: Optional[float] = None
    if usage is not None:
        expected = round(
            usage[0] / 1000.0 * cost_input + usage[1] / 1000.0 * cost_output, 6
        )
    if audit is not None and usage is not None:
        checks["audit_tokens_match_response_usage"] = (
            int(audit.get("tokens_input") or 0) == usage[0]
            and int(audit.get("tokens_output") or 0) == usage[1]
        )
        checks["cost_formula_matches_audit"] = (
            abs(float(audit.get("cost") or 0.0) - float(expected or 0.0)) <= COST_TOL
        )
        checks["audit_status_200"] = int(audit.get("status_code") or 0) == 200
    header_value: Optional[float] = None
    if cost_header:
        try:
            header_value = float(cost_header)
        except ValueError:
            header_value = None
    if header_value is not None and audit is not None:
        checks["cost_header_matches_audit"] = (
            abs(header_value - float(audit.get("cost") or 0.0)) <= COST_TOL
        )
    details = {
        "audit": audit,
        "expected_cost": expected,
        "cost_header": header_value,
        "cost_tolerance": COST_TOL,
        "price_unit": PRICE_UNIT,
        "cost_input": cost_input,
        "cost_output": cost_output,
        "checks": checks,
    }
    return audit, details


def _usage_tuple(usage: Any) -> Optional[tuple[int, int]]:
    if not isinstance(usage, dict):
        return None
    prompt = usage.get("prompt_tokens")
    completion = usage.get("completion_tokens")
    if prompt is None or completion is None:
        return None
    if isinstance(prompt, bool) or isinstance(completion, bool):
        return None
    try:
        return int(prompt), int(completion)
    except (TypeError, ValueError):
        return None


def _json_sha(obj: Any) -> str:
    canonical = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return lv.sha256_hex(canonical)


def _chat_payload(
    model: str,
    prompt: str,
    *,
    stream: bool = False,
    max_tokens: int = 32,
    temperature: float = 0.0,
) -> dict[str, Any]:
    return {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "temperature": temperature,
        "stream": stream,
    }


def _chat_non_stream(
    gw: lv.GatewayInstance,
    tenant_key: str,
    payload: dict[str, Any],
    *,
    timeout: float,
    extra_headers: Optional[dict[str, str]] = None,
) -> tuple[lv.HttpResult, bytes]:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = _tenant_headers(tenant_key)
    if extra_headers:
        headers.update(extra_headers)
    res = lv.http_call(
        "POST", gw.base + "/v1/chat/completions", headers=headers, content=raw, timeout=timeout
    )
    return res, raw


def _chat_stream(
    gw: lv.GatewayInstance,
    tenant_key: str,
    payload: dict[str, Any],
    *,
    timeout: float,
    extra_headers: Optional[dict[str, str]] = None,
) -> lv.SseOutcome:
    headers = _tenant_headers(tenant_key)
    if extra_headers:
        headers.update(extra_headers)
    return lv.sse_chat(
        gw.base + "/v1/chat/completions",
        headers=headers,
        json_body=payload,
        timeout=timeout,
    )


# ----------------------------------------------------------------------
# Runtime
# ----------------------------------------------------------------------
class Runtime:
    def __init__(
        self,
        args: "argparse.Namespace",
        selected_groups: list[str],
        skipped_groups: list[str],
    ) -> None:
        self.args = args
        self.selected_groups = selected_groups
        self.skipped_groups = skipped_groups
        self.commit, self.commit_source = lv.resolve_commit()
        self.file_version = lv.read_gateway_version()
        self.observed_version = self.file_version
        self.run_root = Path(tempfile.mkdtemp(prefix="ai-gateway-live-verify-"))
        self.redactor = lv.Redactor()
        self.redactor.add(str(self.run_root))
        self.redactor.add(str(lv.ROOT))
        self.records: list[dict[str, Any]] = []
        self.gateways: list[lv.GatewayInstance] = []
        self.model = _resolve_model_config(self.redactor)
        self.model_ready = bool(self.model["ready"])
        self.model_host = str(self.model.get("allowlist_host") or "")
        self.model_timeout = _parse_float_env("LIVE_VERIFY_MODEL_TIMEOUT", 180.0, 20.0, 600.0)
        self.mcp_timeout = _parse_float_env("LIVE_VERIFY_MCP_TIMEOUT", 180.0, 20.0, 600.0)
        self.start_timeout = _parse_float_env("LIVE_VERIFY_START_TIMEOUT", 75.0, 20.0, 300.0)
        self.keep_run_dir = bool(args.keep_run_dir) or _parse_bool_env(
            "LIVE_VERIFY_KEEP_RUN_DIR", False
        )
        self.model_tool_call = _parse_bool_env("LIVE_VERIFY_MODEL_TOOL_CALL", True)
        self.integrity = lv.integrity_baseline_status()
        self.ollama_base = (os.environ.get("OLLAMA_BASE_URL") or "").strip().rstrip("/")
        self.ollama_model_env = (os.environ.get("OLLAMA_MODEL") or "").strip()
        self.redactor.add_url(self.ollama_base)
        self.ollama_host = lv.url_host(self.ollama_base)
        self.redis_url = (os.environ.get("REDIS_URL") or "").strip()
        self.redactor.add_url(self.redis_url)
        self.redis_configured = bool(self.redis_url)
        self.npx_raw = (os.environ.get("NPX_COMMAND") or "npx").strip()
        self.uvx_raw = (os.environ.get("UVX_COMMAND") or "uvx").strip()
        self.npx_resolved = lv.resolve_command(self.npx_raw)
        self.uvx_resolved = lv.resolve_command(self.uvx_raw)
        self.npx_label = lv.command_label(self.npx_resolved, Path(self.npx_raw).name or "npx")
        self.uvx_label = lv.command_label(self.uvx_resolved, Path(self.uvx_raw).name or "uvx")
        self.facts: dict[str, Any] = {
            "redis_reachable": None,
            "redis_global_key_pre_existing": None,
            "redis_cleanup_ok": None,
            "ollama_detected": None,
            "ollama_model": None,
            "run_dir_removed": None,
            "run_dir_kept": None,
            "internal_error": None,
        }
        self.cleanup: dict[str, Any] = {}
        print(
            f"[live-verify] L1 run starting: groups={','.join(selected_groups)} "
            f"commit={self.commit[:12]} version={self.file_version}",
            flush=True,
        )
        if self.integrity.get("exists") and self.integrity.get("matches") is False:
            print(
                "[live-verify] WARNING: gateway/security/baseline.json does not match current "
                f"core files ({self.integrity.get('mismatched_files')} mismatch). The MIT edition "
                "only logs a startup integrity warning and never blocks or exits; refresh "
                "baseline.json after final gateway edits for clean startup logs (this script "
                "never modifies it).",
                file=sys.stderr,
                flush=True,
            )

    # -- recording -----------------------------------------------------
    def add(
        self,
        rid: str,
        scenario: str,
        check: str,
        verdict: str,
        *,
        summary: str = "",
        details: Optional[dict[str, Any]] = None,
        model: Optional[str] = None,
        prompt_tokens: Optional[int] = None,
        completion_tokens: Optional[int] = None,
        latency_ms: Optional[float] = None,
        amount: Optional[float] = None,
        http_status: Optional[int] = None,
        subscenario: Optional[str] = None,
    ) -> None:
        if verdict not in ("pass", "fail", "blocked", "not_verified"):
            raise ValueError(f"invalid verdict: {verdict}")
        info = dict(details or {})
        if summary:
            info.setdefault("summary", summary)
        record = {
            "id": rid,
            "timestamp": lv.utf8_now(),
            "scenario": scenario,
            "subscenario": subscenario or "",
            "check": check,
            "model": model,
            "prompt_tokens": int(prompt_tokens) if prompt_tokens is not None else None,
            "completion_tokens": (
                int(completion_tokens) if completion_tokens is not None else None
            ),
            "latency_ms": round(float(latency_ms), 2) if latency_ms is not None else None,
            "amount": round(float(amount), 6) if amount is not None else None,
            "http_status": int(http_status) if http_status is not None else None,
            "verdict": verdict,
            "commit": self.commit,
            "gateway_version": self.observed_version,
            "details": info,
        }
        self.records.append(record)
        line = f"[{rid}] {verdict:<12} {check}"
        if prompt_tokens is not None or completion_tokens is not None:
            line += f" tokens={prompt_tokens}/{completion_tokens}"
        if amount is not None:
            line += f" amount={amount:.6f}"
        if http_status is not None:
            line += f" http={http_status}"
        if summary:
            line += f" | {self.redactor.redact_text(summary)}"
        print(line, flush=True)

    def add_internal_error(self, exc: BaseException, check: str = "unexpected_error") -> None:
        self.facts["internal_error"] = type(exc).__name__
        self.add(
            "S0-00",
            "0",
            check,
            "fail",
            summary="脚本未预期异常，运行未完整完成",
            details={
                "reason_code": "unexpected_exception",
                "error_type": type(exc).__name__,
                "message": str(exc)[:500],
            },
        )

    # -- environments / gateways --------------------------------------
    def make_env(self, tag: str) -> lv.GatewayEnv:
        root = self.run_root / tag
        logs_dir = root / "logs"
        workspace = root / "workspace"
        logs_dir.mkdir(parents=True, exist_ok=True)
        workspace.mkdir(parents=True, exist_ok=True)
        admin_key = "gw-lv-" + secrets.token_hex(16)
        self.redactor.add(admin_key)
        return lv.GatewayEnv(
            root=root,
            db_path=root / "gateway.db",
            master_key_file=root / "master_key.txt",
            admin_key_file=root / "admin_key.txt",
            workspace=workspace,
            logs_dir=logs_dir,
            admin_key=admin_key,
        )

    def new_gateway(
        self,
        env: lv.GatewayEnv,
        name: str,
        *,
        allow_hosts: str = "",
        redis_url: str = "",
        extra_env: Optional[dict[str, str]] = None,
    ) -> lv.GatewayInstance:
        gw = lv.GatewayInstance(
            env=env,
            name=name,
            redactor=self.redactor,
            allow_hosts=allow_hosts,
            redis_url=redis_url,
            extra_env=extra_env,
            start_timeout=self.start_timeout,
        )
        self.gateways.append(gw)
        return gw

    def start_gateway(self, gw: lv.GatewayInstance) -> dict[str, Any]:
        health = gw.start()
        if gw.version:
            self.observed_version = gw.version
        print(f"[gateway] {gw.name} healthy, version={gw.version}", flush=True)
        return health

    def log_gateway_failure(self, gw: lv.GatewayInstance, exc: BaseException) -> None:
        detail = getattr(exc, "detail", "") or str(exc)
        print(
            f"[gateway] {gw.name} failed: {detail[:800]}",
            file=sys.stderr,
            flush=True,
        )

    def close_all(self) -> None:
        for gw in reversed(self.gateways):
            try:
                gw.stop()
            except Exception:  # noqa: BLE001
                pass

    def finalize(self, report_dir: Path) -> dict[str, Any]:
        self.close_all()
        report_dir = report_dir.resolve()
        inside_run = report_dir == self.run_root or self.run_root in report_dir.parents
        keep = self.keep_run_dir or inside_run
        removed = False
        if not keep:
            for _ in range(3):
                try:
                    shutil.rmtree(self.run_root)
                    removed = True
                    break
                except OSError:
                    time.sleep(0.4)
        kept = not removed
        self.cleanup = {"run_dir_removed": removed, "run_dir_kept": kept}
        self.facts["run_dir_removed"] = removed
        self.facts["run_dir_kept"] = kept
        if kept:
            print(
                f"[live-verify] temporary run directory kept for inspection: {self.run_root}",
                file=sys.stderr,
                flush=True,
            )
        return self.cleanup


# ----------------------------------------------------------------------
# Scenario 1: real model channel
# ----------------------------------------------------------------------
def _model_call_record(
    rt: Runtime,
    *,
    rid: str,
    check: str,
    gw: lv.GatewayInstance,
    tenant_key: str,
    model_name: str,
    prompt: str,
    stream: bool,
    cost_input: float,
    cost_output: float,
    extra_headers: Optional[dict[str, str]] = None,
    scenario: str = "1",
    subscenario: Optional[str] = None,
) -> tuple[bool, Optional[lv.HttpResult], Optional[lv.SseOutcome], Optional[tuple[int, int]]]:
    payload = _chat_payload(
        model_name, prompt, stream=stream, max_tokens=48 if stream else 32, temperature=0.0
    )
    if stream:
        outcome = _chat_stream(gw, tenant_key, payload, timeout=rt.model_timeout)
        usage = _usage_tuple(outcome.usage)
        request_id = outcome.header("X-Request-Id")
        cache_header = outcome.header("X-Gateway-Cache")
        audit, details = _audit_billing_checks(
            gw, request_id, usage, cost_input, cost_output, ""
        )
        checks = dict(details.get("checks") or {})
        checks["http_status_200"] = outcome.status == 200
        checks["stream_done_marker"] = outcome.done_marker
        checks["stream_chunks_positive"] = outcome.chunk_count > 0
        checks["cache_bypassed"] = cache_header in ("bypass", "miss")
        details.update({
            "checks": checks,
            "request_id": request_id,
            "x_gateway_cache": cache_header,
            "x_gateway_model": outcome.header("X-Gateway-Model"),
            "client_ttft_ms": round(outcome.ttft_ms, 2) if outcome.ttft_ms is not None else None,
            "chunk_count": outcome.chunk_count,
            "finish_reason": outcome.finish_reason,
            "content_chars": outcome.content_chars,
            "upstream_model_call": usage is not None,
            "cost_input": cost_input,
            "cost_output": cost_output,
        })
        passed = all(checks.values())
        rt.add(
            rid, scenario, check, "pass" if passed else "fail",
            summary=(
                f"流式：{outcome.chunk_count} chunks，TTFT {outcome.ttft_ms:.0f}ms，"
                f"usage {usage[0]}/{usage[1]}" if usage and outcome.ttft_ms is not None
                else "流式真实请求未通过全部协议/计费核对"
            ),
            details=details,
            model=model_name,
            prompt_tokens=usage[0] if usage else None,
            completion_tokens=usage[1] if usage else None,
            latency_ms=outcome.elapsed_ms,
            amount=float(audit.get("cost") or 0.0) if audit else None,
            http_status=outcome.status,
            subscenario=subscenario,
        )
        return passed, None, outcome, usage

    res, _raw = _chat_non_stream(
        gw, tenant_key, payload, timeout=rt.model_timeout, extra_headers=extra_headers
    )
    body = res.json if isinstance(res.json, dict) else {}
    usage = _usage_tuple(body.get("usage"))
    request_id = res.header("X-Request-Id")
    cache_header = res.header("X-Gateway-Cache")
    cost_header = res.header("X-Gateway-Cost")
    audit, details = _audit_billing_checks(
        gw, request_id, usage, cost_input, cost_output, cost_header
    )
    checks = dict(details.get("checks") or {})
    checks["http_status_200"] = res.status == 200
    checks["cache_miss_observed"] = cache_header == "miss"
    details.update({
        "checks": checks,
        "request_id": request_id,
        "x_gateway_cache": cache_header,
        "x_gateway_model": res.header("X-Gateway-Model"),
        "x_gateway_provider": res.header("X-Gateway-Provider"),
        "content_chars": _response_content_chars(body),
        "finish_reason": _finish_reason(body),
        "upstream_model_call": res.status == 200 and usage is not None,
        "cost_input": cost_input,
        "cost_output": cost_output,
        "http_error_code": _gateway_error(res)[0] if res.status != 200 else "",
    })
    passed = all(checks.values())
    if res.status != 200:
        summary = f"真实请求返回 HTTP {res.status}（错误码 {details['http_error_code'] or 'unknown'}）"
    elif passed:
        summary = f"真实请求通过：usage {usage[0]}/{usage[1]}，网关记账与公式一致"
    else:
        summary = "真实请求未通过全部协议/usage/审计/成本核对"
    rt.add(
        rid, scenario, check, "pass" if passed else "fail",
        summary=summary,
        details=details,
        model=model_name,
        prompt_tokens=usage[0] if usage else None,
        completion_tokens=usage[1] if usage else None,
        latency_ms=res.elapsed_ms,
        amount=float(audit.get("cost") or 0.0) if audit else None,
        http_status=res.status,
        subscenario=subscenario,
    )
    return passed, res, None, usage


def _response_content_chars(body: dict[str, Any]) -> int:
    choices = body.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        return 0
    message = choices[0].get("message") or {}
    if isinstance(message, dict) and isinstance(message.get("content"), str):
        return len(message["content"])
    return 0


def _finish_reason(body: dict[str, Any]) -> str:
    choices = body.get("choices") or []
    if choices and isinstance(choices[0], dict):
        return str(choices[0].get("finish_reason") or "")
    return ""


def _model_blocked_records(rt: Runtime, reason_code: str, reason: str) -> None:
    for rid, check in MODEL_CHECKS:
        rt.add(
            rid, "1", check, "blocked",
            summary=reason,
            details={"reason_code": reason_code, "reason": reason},
            model=rt.model.get("model") or None,
        )


def run_model(rt: Runtime) -> None:
    m = rt.model
    if not m["ready"]:
        _model_blocked_records(
            rt,
            "model_credentials_missing",
            m["blocked_reason"] or "缺少 MODEL_API_KEY / MODEL_BASE_URL；未发送任何外部模型请求",
        )
        return

    emitted: set[str] = set()
    check_names = dict(MODEL_CHECKS)

    def emit(rid: str, verdict: str, **kwargs: Any) -> None:
        emitted.add(rid)
        rt.add(rid, "1", check_names.get(rid, "setup_failure"), verdict, **kwargs)

    env = rt.make_env("gw-model")
    gw = rt.new_gateway(
        env,
        "model",
        allow_hosts=rt.model_host,
        extra_env={"MCP_STDIO_TIMEOUT": str(int(rt.mcp_timeout))},
    )
    try:
        try:
            rt.start_gateway(gw)
        except Exception as exc:  # noqa: BLE001
            rt.log_gateway_failure(gw, exc)
            kind = getattr(exc, "kind", type(exc).__name__)
            emit(
                "S1-00", "fail",
                summary="隔离网关启动失败，场景 1 其余检查未执行",
                details={"reason_code": "gateway_setup_failed", "error_kind": kind},
                model=m["model"],
            )
            for rid, _check in MODEL_CHECKS:
                if rid not in emitted:
                    emit(
                        rid, "not_verified",
                        summary="依赖隔离网关启动（S1-00 失败）",
                        details={"reason_code": "setup_failed", "dependency": "S1-00"},
                        model=m["model"],
                    )
            return

        cost_input = float(m["cost_input"])
        cost_output = float(m["cost_output"])
        try:
            tenant = _create_tenant(
                rt, gw, "live-verify-model", quota_limit=1_000_000, rate_limit=600
            )
            _create_channel(
                rt,
                gw,
                name="live-verify-primary",
                provider=str(m["provider"]),
                model=str(m["model"]),
                base_url=str(m["base_url"]),
                api_key=str(m["api_key"]),
                cost_input=cost_input,
                cost_output=cost_output,
            )
        except SetupError as exc:
            emit(
                "S1-00", "fail",
                summary="隔离模型通道准备失败（租户/通道创建）",
                details={"reason_code": "setup_failed", **exc.details()},
                model=m["model"],
                http_status=exc.status,
            )
            for rid, _check in MODEL_CHECKS:
                if rid not in emitted:
                    emit(
                        rid, "not_verified",
                        summary="依赖模型通道准备（S1-00 失败）",
                        details={"reason_code": "setup_failed", "dependency": "S1-00"},
                        model=m["model"],
                    )
            return
        tenant_key = str(tenant["api_key"])
        tenant_id = str(tenant["id"])

        # 6 non-stream + 1 stream real model calls
        for (rid, check), prompt in zip(
            MODEL_NON_STREAM_CHECKS, MODEL_CORE_PROMPTS, strict=False
        ):
            try:
                _model_call_record(
                    rt, rid=rid, check=check, gw=gw, tenant_key=tenant_key,
                    model_name=str(m["model"]), prompt=prompt,
                    stream=False, cost_input=cost_input, cost_output=cost_output,
                )
                emitted.add(rid)
            except Exception as exc:  # noqa: BLE001
                emitted.add(rid)
                rt.add(
                    rid, "1", check, "fail",
                    summary="真实请求异常（未获得协议响应）",
                    details={"reason_code": "request_exception", "error_type": type(exc).__name__},
                    model=m["model"],
                )
        rid, check = MODEL_STREAM_CHECK
        try:
            _model_call_record(
                rt, rid=rid, check=check, gw=gw, tenant_key=tenant_key,
                model_name=str(m["model"]),
                prompt="请用一句话说明流式响应的用途。",
                stream=True, cost_input=cost_input, cost_output=cost_output,
            )
            emitted.add(rid)
        except Exception as exc:  # noqa: BLE001
            emitted.add(rid)
            rt.add(
                rid, "1", check, "fail",
                summary="流式真实请求异常（未完成读取）",
                details={"reason_code": "stream_exception", "error_type": type(exc).__name__},
                model=m["model"],
            )

        # Response cache: same prompt twice (temperature=0, no idempotency key)
        rid_miss, check_miss = MODEL_CACHE_CHECKS[0]
        rid_hit, check_hit = MODEL_CACHE_CHECKS[1]
        first_json: Any = None
        cache_miss_ok = False
        try:
            payload = _chat_payload(
                str(m["model"]), "请用一句话说明什么是幂等性。", max_tokens=32, temperature=0.0
            )
            first_res, raw_body = _chat_non_stream(
                gw, tenant_key, payload, timeout=rt.model_timeout
            )
            first_json = first_res.json
            usage = _usage_tuple(
                first_json.get("usage") if isinstance(first_json, dict) else None
            )
            request_id = first_res.header("X-Request-Id")
            cache_header = first_res.header("X-Gateway-Cache")
            audit, details = _audit_billing_checks(
                gw, request_id, usage, cost_input, cost_output,
                first_res.header("X-Gateway-Cost"),
            )
            checks = dict(details.get("checks") or {})
            checks["http_status_200"] = first_res.status == 200
            checks["cache_miss_observed"] = cache_header == "miss"
            if audit is not None:
                checks["audit_not_cache_hit"] = audit.get("is_cache_hit") is False
            details.update({
                "checks": checks,
                "request_id": request_id,
                "x_gateway_cache": cache_header,
                "response_body_sha256": _json_sha(first_json) if first_json is not None else "",
                "cost_input": cost_input,
                "cost_output": cost_output,
                "upstream_model_call": first_res.status == 200 and usage is not None,
            })
            cache_miss_ok = all(checks.values())
            emit(
                rid_miss, "pass" if cache_miss_ok else "fail",
                summary=(
                    "缓存首问为真实上游调用（miss）" if cache_miss_ok
                    else "缓存首问未得到预期的 miss/usage/审计/成本"
                ),
                details=details,
                model=m["model"],
                prompt_tokens=usage[0] if usage else None,
                completion_tokens=usage[1] if usage else None,
                latency_ms=first_res.elapsed_ms,
                amount=float(audit.get("cost") or 0.0) if audit else None,
                http_status=first_res.status,
            )
            if cache_miss_ok:
                second_res, _raw2 = _chat_non_stream(
                    gw, tenant_key, payload, timeout=rt.model_timeout
                )
                second_json = second_res.json
                second_request_id = second_res.header("X-Request-Id")
                second_cache = second_res.header("X-Gateway-Cache")
                second_audit = _find_audit(gw, second_request_id)
                second_checks: dict[str, bool] = {
                    "http_status_200": second_res.status == 200,
                    "cache_hit_header": second_cache == "hit",
                    "audit_found": second_audit is not None,
                }
                if second_audit is not None:
                    second_checks["audit_cache_hit"] = second_audit.get("is_cache_hit") is True
                    second_checks["audit_tokens_zero"] = (
                        int(second_audit.get("tokens_input") or 0) == 0
                        and int(second_audit.get("tokens_output") or 0) == 0
                    )
                    second_checks["audit_cost_zero"] = abs(float(second_audit.get("cost") or 0.0)) <= COST_TOL
                second_checks["response_body_identical"] = (
                    _json_sha(second_json) == _json_sha(first_json) if first_json is not None else False
                )
                hit_ok = all(second_checks.values())
                benefit_ratio = (
                    round((1.0 - second_res.elapsed_ms / first_res.elapsed_ms) * 100.0, 2)
                    if first_res.elapsed_ms > 0 else None
                )
                second_details = {
                    "checks": second_checks,
                    "request_id": second_request_id,
                    "first_request_id": request_id,
                    "x_gateway_cache": second_cache,
                    "second_latency_ms": round(second_res.elapsed_ms, 2),
                    "first_latency_ms": round(first_res.elapsed_ms, 2),
                    "latency_reduction_percent": benefit_ratio,
                    "cache_benefit_observed": (
                        second_res.elapsed_ms < first_res.elapsed_ms and bool(second_checks["cache_hit_header"])
                    ),
                    "response_body_sha256": _json_sha(second_json) if second_json is not None else "",
                    "audit": second_audit,
                    "upstream_model_call": False,
                }
                emit(
                    rid_hit, "pass" if hit_ok else "fail",
                    summary=(
                        f"缓存命中：X-Gateway-Cache=hit，审计 cache_hit，耗时 "
                        f"{first_res.elapsed_ms:.0f}ms→{second_res.elapsed_ms:.0f}ms"
                        if hit_ok else "第二次同问未证明真实缓存命中（响应内容未变/头/审计）"
                    ),
                    details=second_details,
                    model=m["model"],
                    prompt_tokens=0 if hit_ok else None,
                    completion_tokens=0 if hit_ok else None,
                    latency_ms=second_res.elapsed_ms,
                    amount=0.0 if hit_ok else None,
                    http_status=second_res.status,
                )
            else:
                emit(
                    rid_hit, "not_verified",
                    summary="缓存首问未成功，第二次同问未执行",
                    details={"reason_code": "cache_precondition_failed"},
                    model=m["model"],
                )
        except Exception as exc:  # noqa: BLE001
            if rid_miss not in emitted:
                emit(
                    rid_miss, "fail",
                    summary="缓存首问异常",
                    details={"reason_code": "cache_exception", "error_type": type(exc).__name__},
                    model=m["model"],
                )
            if rid_hit not in emitted:
                emit(
                    rid_hit, "not_verified",
                    summary="缓存第二次同问未执行（前序异常）",
                    details={"reason_code": "cache_precondition_failed"},
                    model=m["model"],
                )

        # Idempotency: first call + exact replay
        rid_first, check_first = MODEL_IDEM_CHECKS[0]
        rid_replay, check_replay = MODEL_IDEM_CHECKS[1]
        try:
            idem_payload = _chat_payload(
                str(m["model"]), "请用一句话说明什么是限流。", max_tokens=32, temperature=0.0
            )
            idem_key = "lv-idem-" + secrets.token_hex(12)
            idem_headers = {"Idempotency-Key": idem_key}
            first_res, raw_idem = _chat_non_stream(
                gw, tenant_key, idem_payload, timeout=rt.model_timeout, extra_headers=idem_headers
            )
            first_usage = _usage_tuple(
                first_res.json.get("usage") if isinstance(first_res.json, dict) else None
            )
            first_rid = first_res.header("X-Request-Id")
            first_audit, first_details = _audit_billing_checks(
                gw, first_rid, first_usage, cost_input, cost_output,
                first_res.header("X-Gateway-Cost"),
            )
            first_checks = dict(first_details.get("checks") or {})
            first_checks["http_status_200"] = first_res.status == 200
            first_details.update({
                "checks": first_checks,
                "request_id": first_rid,
                "upstream_model_call": first_res.status == 200 and first_usage is not None,
                "idempotency_key_used": True,
                "response_body_sha256": (
                    _json_sha(first_res.json) if first_res.json is not None else ""
                ),
                "cost_input": cost_input,
                "cost_output": cost_output,
            })
            first_ok = all(first_checks.values())
            emit(
                rid_first, "pass" if first_ok else "fail",
                summary=(
                    "幂等首调真实成功并记入审计/计费" if first_ok
                    else "幂等首调未通过 usage/审计/成本核对"
                ),
                details=first_details,
                model=m["model"],
                prompt_tokens=first_usage[0] if first_usage else None,
                completion_tokens=first_usage[1] if first_usage else None,
                latency_ms=first_res.elapsed_ms,
                amount=float(first_audit.get("cost") or 0.0) if first_audit else None,
                http_status=first_res.status,
            )
            if first_ok:
                audits_before = _list_audits(gw)
                tenant_before = _get_tenant(gw, tenant_id) or {}
                replay_res, _raw_replay = _chat_non_stream(
                    gw, tenant_key, idem_payload, timeout=rt.model_timeout,
                    extra_headers=idem_headers,
                )
                replay_rid = replay_res.header("X-Request-Id")
                replay_cache = replay_res.header("X-Gateway-Cache")
                audits_after = _list_audits(gw)
                tenant_after = _get_tenant(gw, tenant_id) or {}
                replay_audit = next(
                    (row for row in audits_after if row.get("request_id") == replay_rid), None
                )
                tenant_rows_before = [
                    row for row in audits_before if row.get("tenant_id") == tenant_id
                ]
                tenant_rows_after = [
                    row for row in audits_after if row.get("tenant_id") == tenant_id
                ]
                replay_checks = {
                    "http_status_200": replay_res.status == 200,
                    "cache_header_idempotent": replay_cache == "idempotent",
                    "response_body_identical": (
                        _json_sha(replay_res.json) == _json_sha(first_res.json)
                        if first_res.json is not None else False
                    ),
                    "no_new_audit_rows_for_tenant": (
                        len(tenant_rows_after) == len(tenant_rows_before)
                    ),
                    "no_audit_for_replay_request_id": replay_audit is None,
                    "tenant_quota_unchanged": (
                        tenant_before.get("quota_used") == tenant_after.get("quota_used")
                        and tenant_after.get("quota_used") is not None
                    ),
                    "replay_request_id_differs": bool(replay_rid) and replay_rid != first_rid,
                }
                replay_ok = all(replay_checks.values())
                replay_details = {
                    "checks": replay_checks,
                    "request_id": replay_rid,
                    "first_request_id": first_rid,
                    "x_gateway_cache": replay_cache,
                    "audit_count_for_tenant_before": len(tenant_rows_before),
                    "audit_count_for_tenant_after": len(tenant_rows_after),
                    "quota_used_before": tenant_before.get("quota_used"),
                    "quota_used_after": tenant_after.get("quota_used"),
                    "response_body_sha256": (
                        _json_sha(replay_res.json) if replay_res.json is not None else ""
                    ),
                    "replay_has_audit_row": replay_audit is not None,
                    "upstream_model_call": False,
                    "idempotency_key_used": True,
                }
                emit(
                    rid_replay, "pass" if replay_ok else "fail",
                    summary=(
                        "同一 Idempotency-Key 重放返回一致响应，审计与配额均未新增"
                        if replay_ok else "幂等重放未通过：响应一致性/审计不新增/配额不变"
                    ),
                    details=replay_details,
                    model=m["model"],
                    prompt_tokens=0 if replay_ok else None,
                    completion_tokens=0 if replay_ok else None,
                    latency_ms=replay_res.elapsed_ms,
                    amount=0.0 if replay_ok else None,
                    http_status=replay_res.status,
                )
            else:
                emit(
                    rid_replay, "not_verified",
                    summary="幂等首调未成功，未执行重放",
                    details={"reason_code": "idempotency_precondition_failed"},
                    model=m["model"],
                )
        except Exception as exc:  # noqa: BLE001
            if rid_first not in emitted:
                emit(
                    rid_first, "fail",
                    summary="幂等首调异常",
                    details={"reason_code": "idempotency_exception", "error_type": type(exc).__name__},
                    model=m["model"],
                )
            if rid_replay not in emitted:
                emit(
                    rid_replay, "not_verified",
                    summary="幂等重放未执行（前序异常）",
                    details={"reason_code": "idempotency_precondition_failed"},
                    model=m["model"],
                )

        # Quota: tiny quota tenant, first real call consumes, second gets real 429
        rid_qcall, check_qcall = MODEL_QUOTA_CHECKS[0]
        rid_qblock, check_qblock = MODEL_QUOTA_CHECKS[1]
        try:
            quota_tenant = _create_tenant(
                rt, gw, "live-verify-quota", quota_limit=1, rate_limit=600
            )
            qkey = str(quota_tenant["api_key"])
            qid = str(quota_tenant["id"])
            qpayload = _chat_payload(
                str(m["model"]), "请用一句话说明什么是配额。", max_tokens=32, temperature=0.0
            )
            qres, _qraw = _chat_non_stream(
                gw, qkey, qpayload, timeout=rt.model_timeout
            )
            qusage = _usage_tuple(qres.json.get("usage") if isinstance(qres.json, dict) else None)
            qrid = qres.header("X-Request-Id")
            qaudit, qdetails = _audit_billing_checks(
                gw, qrid, qusage, cost_input, cost_output, qres.header("X-Gateway-Cost")
            )
            qchecks = dict(qdetails.get("checks") or {})
            qchecks["http_status_200"] = qres.status == 200
            qtenant = _get_tenant(gw, qid) or {}
            qexpected = (qusage[0] + qusage[1]) if qusage else None
            qchecks["quota_used_grew_by_tokens"] = (
                qexpected is not None and qexpected > 0
                and int(qtenant.get("quota_used") or 0) == qexpected
            )
            qchecks["quota_limit_is_1"] = int(qtenant.get("quota_limit") or 0) == 1
            qdetails.update({
                "checks": qchecks,
                "request_id": qrid,
                "quota_limit": qtenant.get("quota_limit"),
                "quota_used": qtenant.get("quota_used"),
                "upstream_model_call": qres.status == 200 and qusage is not None,
                "cost_input": cost_input,
                "cost_output": cost_output,
            })
            q_ok = all(qchecks.values())
            emit(
                rid_qcall, "pass" if q_ok else "fail",
                summary=(
                    f"低配额租户首调真实消耗配额（used={qtenant.get('quota_used')}）"
                    if q_ok else "低配额租户首调未按 tokens 消耗配额"
                ),
                details=qdetails,
                model=m["model"],
                prompt_tokens=qusage[0] if qusage else None,
                completion_tokens=qusage[1] if qusage else None,
                latency_ms=qres.elapsed_ms,
                amount=float(qaudit.get("cost") or 0.0) if qaudit else None,
                http_status=qres.status,
            )
            if q_ok:
                qaudits_before = _list_audits(gw)
                qbefore = _get_tenant(gw, qid) or {}
                qblock_payload = _chat_payload(
                    str(m["model"]), "请用一句话说明什么是审计日志。", max_tokens=32, temperature=0.0
                )
                qblock_res, _ = _chat_non_stream(
                    gw, qkey, qblock_payload, timeout=rt.model_timeout
                )
                qcode, qmsg = _gateway_error(qblock_res)
                qaudits_after = _list_audits(gw)
                qafter = _get_tenant(gw, qid) or {}
                qrows_before = [row for row in qaudits_before if row.get("tenant_id") == qid]
                qrows_after = [row for row in qaudits_after if row.get("tenant_id") == qid]
                qblock_checks = {
                    "http_status_429": qblock_res.status == 429,
                    "error_code_quota_exceeded": qcode == "quota_exceeded",
                    "no_new_audit_row": len(qrows_after) == len(qrows_before),
                    "quota_unchanged": qbefore.get("quota_used") == qafter.get("quota_used"),
                }
                qblock_ok = all(qblock_checks.values())
                emit(
                    rid_qblock, "pass" if qblock_ok else "fail",
                    summary=(
                        "配额耗尽后的真实请求被网关以 429 quota_exceeded 拦截"
                        if qblock_ok else "第二次请求未触发预期的真实 429 quota_exceeded"
                    ),
                    details={
                        "checks": qblock_checks,
                        "error_code": qcode,
                        "quota_limit": qafter.get("quota_limit"),
                        "quota_used": qafter.get("quota_used"),
                        "audit_rows_before": len(qrows_before),
                        "audit_rows_after": len(qrows_after),
                        "upstream_model_call": False,
                    },
                    model=m["model"],
                    prompt_tokens=0 if qblock_ok else None,
                    completion_tokens=0 if qblock_ok else None,
                    latency_ms=qblock_res.elapsed_ms,
                    amount=0.0 if qblock_ok else None,
                    http_status=qblock_res.status,
                )
            else:
                emit(
                    rid_qblock, "not_verified",
                    summary="首调未成功消耗配额，未验证第二次 429",
                    details={"reason_code": "quota_precondition_failed"},
                    model=m["model"],
                )
        except SetupError as exc:
            emit(
                rid_qcall, "fail",
                summary="低配额租户创建失败",
                details={"reason_code": "quota_tenant_setup_failed", **exc.details()},
                model=m["model"],
                http_status=exc.status,
            )
            emit(
                rid_qblock, "not_verified",
                summary="低配额租户未就绪，未验证第二次 429",
                details={"reason_code": "quota_precondition_failed"},
                model=m["model"],
            )
        except Exception as exc:  # noqa: BLE001
            if rid_qcall not in emitted:
                emit(
                    rid_qcall, "fail",
                    summary="配额场景首调异常",
                    details={"reason_code": "quota_exception", "error_type": type(exc).__name__},
                    model=m["model"],
                )
            if rid_qblock not in emitted:
                emit(
                    rid_qblock, "not_verified",
                    summary="配额拦截未验证（前序异常）",
                    details={"reason_code": "quota_precondition_failed"},
                    model=m["model"],
                )

        for rid, _check in MODEL_CHECKS:
            if rid not in emitted:
                emit(
                    rid, "not_verified",
                    summary="未执行（前序步骤异常或依赖未满足）",
                    details={"reason_code": "not_executed"},
                    model=m["model"],
                )
    finally:
        gw.stop()
        for rid, check in MODEL_CHECKS:
            if rid not in emitted:
                rt.add(
                    rid, "1", check, "not_verified",
                    summary="未执行（场景 1 提前结束）",
                    details={"reason_code": "not_executed"},
                    model=m["model"],
                )


# ----------------------------------------------------------------------
# Scenario 2: real MCP stdio servers + tool governance
# ----------------------------------------------------------------------
def _tool_meta(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        if not name:
            continue
        description = str(tool.get("description") or "")
        annotations = tool.get("annotations")
        annotations = annotations if isinstance(annotations, dict) else {}
        out.append({
            "name": name,
            "description_chars": len(description),
            "description_sha256": lv.sha256_hex(description),
            "read_only_hint": annotations.get("readOnlyHint"),
            "destructive_hint": annotations.get("destructiveHint"),
        })
    return out


def _mcp_result_text(result: Any) -> str:
    parts: list[str] = []
    if isinstance(result, dict):
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text") or ""))
        structured = result.get("structuredContent")
        if structured is not None:
            try:
                parts.append(json.dumps(structured, ensure_ascii=False))
            except (TypeError, ValueError):
                pass
    elif isinstance(result, str):
        parts.append(result)
    return "\n".join(parts)


def _mcp_result_is_error(result: Any) -> bool:
    return bool(isinstance(result, dict) and result.get("isError") is True)


def _pick_local_tool(local_names: list[str], candidates: list[str], prefix: str) -> str:
    for candidate in candidates:
        prefixed = f"{prefix}{candidate}"
        if prefixed in local_names:
            return prefixed
    for candidate in candidates:
        if candidate in local_names:
            return candidate
    return ""


def _admin_tools(gw: lv.GatewayInstance) -> list[dict[str, Any]]:
    res = lv.http_call(
        "GET", gw.base + "/admin/tools", headers=gw.admin_headers, timeout=30.0
    )
    return res.json if res.status == 200 and isinstance(res.json, list) else []


def _admin_tool_meta(gw: lv.GatewayInstance, name: str) -> dict[str, Any]:
    for row in _admin_tools(gw):
        if isinstance(row, dict) and row.get("name") == name:
            description = str(row.get("description") or "")
            policies = []
            for policy in row.get("policies") or []:
                if isinstance(policy, dict):
                    policies.append({
                        "allowed_actions": policy.get("allowed_actions"),
                        "amount_threshold": policy.get("amount_threshold"),
                        "rate_limit": policy.get("rate_limit"),
                    })
            return {
                "name": name,
                "risk_level": row.get("risk_level"),
                "description_chars": len(description),
                "description_sha256": lv.sha256_hex(description),
                "policies": policies,
            }
    return {}


def _gateway_mcp_tools(gw: lv.GatewayInstance, tenant_key: str) -> tuple[int, list[dict[str, Any]], str]:
    res = lv.http_call(
        "POST",
        gw.base + "/mcp",
        headers={
            "Authorization": f"Bearer {tenant_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        json_body={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        timeout=30.0,
    )
    if res.status != 200 or not isinstance(res.json, dict):
        return res.status, [], "mcp_tools_list_http_error"
    result = res.json.get("result")
    if not isinstance(result, dict):
        code, _ = _gateway_error(res)
        return res.status, [], code or "mcp_tools_list_error"
    tools = [item for item in (result.get("tools") or []) if isinstance(item, dict)]
    return res.status, tools, ""


def _register_stdio(
    rt: Runtime,
    gw: lv.GatewayInstance,
    *,
    name: str,
    command: str,
    args: list[str],
    cwd: str,
    prefix: str,
) -> lv.HttpResult:
    return lv.http_call(
        "POST",
        gw.base + "/admin/mcp_servers",
        headers=gw.admin_headers,
        json_body={
            "name": name,
            "transport": "stdio",
            "command": command,
            "args": args,
            "env": {},
            "cwd": cwd,
            "prefix": prefix,
            "enabled": True,
        },
        timeout=rt.mcp_timeout + 40.0,
    )


def _gateway_tool_call(
    rt: Runtime,
    gw: lv.GatewayInstance,
    tenant_key: str,
    tool: str,
    *,
    action: str = "query",
    params: Optional[dict[str, Any]] = None,
    timeout: float = 240.0,
) -> tuple[lv.HttpResult, dict[str, Any]]:
    """Call /v1/tools/call and, if the gateway asks for it, confirm once."""
    params = dict(params or {})
    first = lv.http_call(
        "POST",
        gw.base + "/v1/tools/call",
        headers=_tenant_headers(tenant_key),
        json_body={"tool": tool, "action": action, "params": params},
        timeout=timeout,
    )
    info: dict[str, Any] = {"human_confirmation_required": False}
    if first.status != 200 or not isinstance(first.json, dict):
        info["first_error_code"] = _gateway_error(first)[0]
        return first, info
    if first.json.get("status") != "human_confirmation_required":
        info["first_error_code"] = ""
        return first, info
    info["human_confirmation_required"] = True
    info["first_request_id"] = first.json.get("request_id")
    token = str(first.json.get("confirm_token") or "")
    if token:
        rt.redactor.add(token)
    if not token:
        info["confirm_error_code"] = "missing_confirm_token"
        return first, info
    confirmed = lv.http_call(
        "POST",
        gw.base + "/v1/tools/confirm",
        headers=_tenant_headers(tenant_key),
        json_body={
            "tool": tool,
            "action": action,
            "params": params,
            "confirm_token": token,
        },
        timeout=timeout,
    )
    info["confirm_http_status"] = confirmed.status
    info["confirm_error_code"] = _gateway_error(confirmed)[0]
    return confirmed, info


def _direct_filesystem_mcp(
    rt: Runtime, env: lv.GatewayEnv, canary_file: Path, canary_token: str
) -> None:
    """Official @modelcontextprotocol/server-filesystem over real stdio."""
    if not rt.npx_resolved:
        return
    session = lv.StdioMcpSession(
        rt.npx_resolved,
        ["-y", "@modelcontextprotocol/server-filesystem", str(env.workspace)],
        env=lv.scrubbed_child_env(),
        cwd=str(env.workspace),
        timeout=rt.mcp_timeout,
        stderr_path=env.logs_dir / "direct-filesystem.stderr.log",
    )
    started = time.perf_counter()
    try:
        session.start()
        session.initialize()
        tools = session.list_tools()
        list_latency = (time.perf_counter() - started) * 1000
        meta = _tool_meta(tools)
        names = [item["name"] for item in meta]
        checks = {
            "initialize_ok": bool(session.protocol_version),
            "tools_non_empty": bool(names),
            "read_tool_present": any(
                name in names for name in ("read_text_file", "read_file", "read_multiple_files")
            ),
        }
        first_call_ok = False
        first_call_usage: dict[str, Any] = {}
        if all(checks.values()):
            remote_tool = next(
                (
                    name for name in ("read_text_file", "read_file", "read_multiple_files")
                    if name in names
                ),
                "",
            )
            call_started = time.perf_counter()
            try:
                result = session.call_tool(remote_tool, {"path": str(canary_file)})
            except lv.StdioMcpError as exc:
                result = {"isError": True, "_client_error": exc.kind}
            call_latency = (time.perf_counter() - call_started) * 1000
            text = _mcp_result_text(result)
            is_error = _mcp_result_is_error(result)
            checks_call = {
                "call_not_error": not is_error,
                "canary_content_seen": canary_token in text,
            }
            first_call_ok = all(checks_call.values())
            first_call_usage = {
                "checks": checks_call,
                "tool": remote_tool,
                "content_chars": len(text),
                "is_error": is_error,
                "server_info": {
                    "name": str(session.server_info.get("name") or ""),
                    "version": str(session.server_info.get("version") or ""),
                },
            }
            rt.add(
                "S2-02", "2", S2_CHECKS["S2-02"], "pass" if first_call_ok else "fail",
                summary=(
                    "官方 filesystem stdio 只读调用成功，真实读到 canary 文件内容"
                    if first_call_ok else "官方 filesystem stdio 只读调用未读到 canary 内容"
                ),
                details={
                    **first_call_usage,
                    "evidence_kind": "official @modelcontextprotocol/server-filesystem over real stdio",
                    "upstream_model_call": False,
                },
                latency_ms=call_latency,
            )
        else:
            rt.add(
                "S2-02", "2", S2_CHECKS["S2-02"], "not_verified",
                summary="官方 filesystem tools/list 未包含可读工具，未执行只读调用",
                details={"reason_code": "read_tool_missing"},
            )
        rt.add(
            "S2-01", "2", S2_CHECKS["S2-01"], "pass" if all(checks.values()) else "fail",
            summary=(
                f"官方 filesystem stdio 真实握手 + tools/list：{len(names)} tools"
                if all(checks.values()) else "官方 filesystem stdio 握手/tools/list 未通过"
            ),
            details={
                "checks": checks,
                "protocol_version": session.protocol_version,
                "server_info": {
                    "name": str(session.server_info.get("name") or ""),
                    "version": str(session.server_info.get("version") or ""),
                },
                "tools": meta,
                "command_label": rt.npx_label,
                "evidence_kind": "official @modelcontextprotocol/server-filesystem over real stdio",
                "upstream_model_call": False,
            },
            latency_ms=list_latency,
        )
    except lv.StdioMcpError as exc:
        rt.add(
            "S2-01", "2", S2_CHECKS["S2-01"], "fail",
            summary="官方 filesystem stdio 启动/握手/tools/list 失败",
            details={
                "reason_code": exc.kind,
                "error_detail": rt.redactor.redact_text(exc.detail)[:200],
                "command_label": rt.npx_label,
                "evidence_kind": "official @modelcontextprotocol/server-filesystem over real stdio",
            },
        )
        rt.add(
            "S2-02", "2", S2_CHECKS["S2-02"], "not_verified",
            summary="官方 filesystem 握手失败，未执行只读调用",
            details={"reason_code": "handshake_failed"},
        )
    except OSError as exc:
        rt.add(
            "S2-01", "2", S2_CHECKS["S2-01"], "fail",
            summary="官方 filesystem stdio 发生本地 I/O 异常",
            details={"reason_code": "os_error", "error_type": type(exc).__name__},
        )
        rt.add(
            "S2-02", "2", S2_CHECKS["S2-02"], "not_verified",
            summary="官方 filesystem 握手失败，未执行只读调用",
            details={"reason_code": "handshake_failed"},
        )
    finally:
        session.close()


def _direct_fetch_mcp(rt: Runtime, env: lv.GatewayEnv) -> None:
    """Official mcp-server-fetch over real stdio, reading only https://example.com/."""
    if not rt.uvx_resolved:
        return
    child_env = lv.scrubbed_child_env()
    child_env["PYTHONUNBUFFERED"] = "1"
    session = lv.StdioMcpSession(
        rt.uvx_resolved,
        ["mcp-server-fetch"],
        env=child_env,
        cwd=str(env.root),
        timeout=rt.mcp_timeout,
        stderr_path=env.logs_dir / "direct-fetch.stderr.log",
    )
    started = time.perf_counter()
    try:
        session.start()
        session.initialize()
        tools = session.list_tools()
        list_latency = (time.perf_counter() - started) * 1000
        meta = _tool_meta(tools)
        names = [item["name"] for item in meta]
        checks = {"initialize_ok": bool(session.protocol_version), "tools_non_empty": bool(names)}
        rt.add(
            "S2-03", "2", S2_CHECKS["S2-03"], "pass" if all(checks.values()) else "fail",
            summary=(
                f"官方 fetch stdio 真实握手 + tools/list：{len(names)} tools"
                if all(checks.values()) else "官方 fetch stdio 握手/tools/list 未通过"
            ),
            details={
                "checks": checks,
                "protocol_version": session.protocol_version,
                "server_info": {
                    "name": str(session.server_info.get("name") or ""),
                    "version": str(session.server_info.get("version") or ""),
                },
                "tools": meta,
                "command_label": rt.uvx_label,
                "evidence_kind": "official mcp-server-fetch over real stdio",
                "upstream_model_call": False,
            },
            latency_ms=list_latency,
        )
        if not names:
            rt.add(
                "S2-04", "2", S2_CHECKS["S2-04"], "not_verified",
                summary="fetch 工具未出现在 tools/list，未执行",
                details={"reason_code": "fetch_tool_missing"},
            )
            return
        tool_name = "fetch" if "fetch" in names else names[0]
        attempts = 0
        last_result: Any = {}
        call_started = 0.0
        for attempt in range(2):
            attempts = attempt + 1
            call_started = time.perf_counter()
            try:
                last_result = session.call_tool(
                    tool_name, {"url": "https://example.com/", "max_length": 2000}
                )
            except lv.StdioMcpError as exc:
                last_result = {"isError": True, "_client_error": exc.kind}
            if not _mcp_result_is_error(last_result):
                break
            if attempt == 0:
                time.sleep(1.5)
        call_latency = (time.perf_counter() - call_started) * 1000
        text = _mcp_result_text(last_result)
        is_error = _mcp_result_is_error(last_result)
        marker_seen = "example domain" in text.lower()
        ok = not is_error and bool(text.strip())
        rt.add(
            "S2-04", "2", S2_CHECKS["S2-04"], "pass" if ok else "fail",
            summary=(
                "官方 fetch 真实读取公开页面 https://example.com/ 成功"
                if ok else "官方 fetch 读取公开页面失败（真实网络/上游结果）"
            ),
            details={
                "tool": tool_name,
                "url_class": "public_page_example.com",
                "attempts": attempts,
                "not_error": not is_error,
                "content_chars": len(text),
                "contains_example_domain_marker": marker_seen,
                "evidence_kind": "official mcp-server-fetch over real stdio",
                "upstream_model_call": False,
            },
            latency_ms=call_latency,
        )
    except lv.StdioMcpError as exc:
        rt.add(
            "S2-03", "2", S2_CHECKS["S2-03"], "fail",
            summary="官方 fetch stdio 启动/握手/tools/list 失败",
            details={
                "reason_code": exc.kind,
                "error_detail": rt.redactor.redact_text(exc.detail)[:200],
                "command_label": rt.uvx_label,
                "evidence_kind": "official mcp-server-fetch over real stdio",
            },
        )
        rt.add(
            "S2-04", "2", S2_CHECKS["S2-04"], "not_verified",
            summary="官方 fetch 握手失败，未执行公开页面读取",
            details={"reason_code": "handshake_failed"},
        )
    except OSError as exc:
        rt.add(
            "S2-03", "2", S2_CHECKS["S2-03"], "fail",
            summary="官方 fetch stdio 发生本地 I/O 异常",
            details={"reason_code": "os_error", "error_type": type(exc).__name__},
        )
        rt.add(
            "S2-04", "2", S2_CHECKS["S2-04"], "not_verified",
            summary="官方 fetch 握手失败，未执行公开页面读取",
            details={"reason_code": "handshake_failed"},
        )
    finally:
        session.close()


def _run_builtin_write_approval(
    rt: Runtime, gw: lv.GatewayInstance, tenant_key: str, env: lv.GatewayEnv, emit: Any
) -> None:
    """Builtin write_text_file: real preview diff, human confirmation, real file change."""
    # v0.3：个人工作区按租户隔离为 workspace/tenants/<tenant_id>/；从隔离库解析当前租户目录
    import hashlib as _hashlib
    import re as _re
    import sqlite3 as _sqlite3

    tenant_root = env.workspace
    try:
        digest = _hashlib.sha256(("gw-lookup:" + tenant_key).encode("utf-8")).hexdigest()
        _conn = _sqlite3.connect(str(env.db_path))
        try:
            _row = _conn.execute(
                "SELECT id FROM tenants WHERE api_key_hash=?", (digest,)
            ).fetchone()
        finally:
            _conn.close()
        if _row and _row[0]:
            safe_id = _re.sub(r"[^A-Za-z0-9_.-]", "_", str(_row[0]))[:64] or "tenant"
            tenant_root = env.workspace / "tenants" / safe_id
    except Exception:  # noqa: BLE001 - 回退旧工作区布局（若未来变更目录结构）
        tenant_root = env.workspace
    target = tenant_root / "notes" / "live_verify_approval.txt"
    initial = "line one\nline two\n"
    content = "approved-by-human\n"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(initial, encoding="utf-8")
    params = {
        "path": "notes/live_verify_approval.txt",
        "content": content,
        "append": True,
    }
    call_res = lv.http_call(
        "POST",
        gw.base + "/v1/tools/call",
        headers=_tenant_headers(tenant_key),
        json_body={"tool": "write_text_file", "action": "write", "params": params},
        timeout=60.0,
    )
    body = call_res.json if isinstance(call_res.json, dict) else {}
    token = str(body.get("confirm_token") or "")
    rt.redactor.add(token)
    preview = body.get("preview") if isinstance(body.get("preview"), dict) else {}
    diff = str(preview.get("diff") or "")
    still_initial = target.exists() and target.read_text(encoding="utf-8") == initial
    gate_checks = {
        "http_status_200": call_res.status == 200,
        "status_human_confirmation_required": body.get("status") == "human_confirmation_required",
        "confirm_token_present": bool(token),
        "file_unchanged_before_confirmation": still_initial,
        "preview_available": preview.get("available") is True,
        "preview_diff_is_real_added_line": "+approved-by-human" in diff and "--- before/" in diff,
        "preview_path_matches": str(preview.get("path") or "") == "notes/live_verify_approval.txt",
    }
    gate_ok = all(gate_checks.values())
    first_audit = _find_audit(gw, str(body.get("request_id") or ""))
    emit(
        "S2-09", "pass" if gate_ok else "fail",
        summary=(
            "内置 write_text_file 真实返回 human_confirmation_required，diff 为真实文件前后差异，确认前文件未变"
            if gate_ok else "内置 write_text_file 审批挂起/真实 diff 未通过"
        ),
        details={
            "checks": gate_checks,
            "tool": "write_text_file",
            "tool_action": "write",
            "preview": {
                "available": preview.get("available"),
                "path": preview.get("path"),
                "append": preview.get("append"),
                "old_lines": preview.get("old_lines"),
                "new_lines": preview.get("new_lines"),
                "diff": diff[:2000],
                "note": preview.get("note"),
            },
            "file_before_sha256": lv.sha256_hex(initial),
            "request_id": body.get("request_id"),
            "audit_decision": first_audit.get("decision") if first_audit else None,
            "audit_status_code": first_audit.get("status_code") if first_audit else None,
            "evidence_kind": "builtin write_text_file in isolated workspace (NOT external filesystem MCP)",
            "is_builtin_tool": True,
            "is_official_mcp": False,
            "upstream_model_call": False,
        },
        latency_ms=call_res.elapsed_ms,
        amount=0.0,
        http_status=call_res.status,
    )
    if not token or call_res.status != 200 or body.get("status") != "human_confirmation_required":
        emit(
            "S2-10", "not_verified",
            summary="未获得可确认的挂起请求，未执行 /v1/tools/confirm",
            details={"reason_code": "confirmation_precondition_failed"},
        )
        return
    confirm_res = lv.http_call(
        "POST",
        gw.base + "/v1/tools/confirm",
        headers=_tenant_headers(tenant_key),
        json_body={
            "tool": "write_text_file",
            "action": "write",
            "params": params,
            "confirm_token": token,
        },
        timeout=60.0,
    )
    confirm_body = confirm_res.json if isinstance(confirm_res.json, dict) else {}
    result = confirm_body.get("result") if isinstance(confirm_body.get("result"), dict) else {}
    after_text = target.read_text(encoding="utf-8") if target.exists() else ""
    expected_after = initial + content
    confirm_audit = _find_audit(gw, str(confirm_body.get("request_id") or ""))
    confirm_checks = {
        "http_status_200": confirm_res.status == 200,
        "bytes_written_matches": result.get("bytes_written") == len(content.encode("utf-8")),
        "file_really_changed": after_text != initial,
        "file_content_exact": after_text == expected_after,
        "confirm_audit_allow": bool(confirm_audit and confirm_audit.get("decision") == "allow"),
        "confirm_audit_tool_name": bool(
            confirm_audit and confirm_audit.get("tool_name") == "write_text_file"
        ),
    }
    confirm_ok = all(confirm_checks.values())
    emit(
        "S2-10", "pass" if confirm_ok else "fail",
        summary=(
            "真实人工确认后文件写入成功，确认响应与审计 allow 一致"
            if confirm_ok else "确认后真实文件变更/审计未通过"
        ),
        details={
            "checks": confirm_checks,
            "tool": "write_text_file",
            "result_path": result.get("path"),
            "bytes_written": result.get("bytes_written"),
            "file_before_sha256": lv.sha256_hex(initial),
            "file_after_sha256": lv.sha256_hex(after_text),
            "expected_after_content": expected_after,
            "request_id": confirm_body.get("request_id"),
            "audit_decision": confirm_audit.get("decision") if confirm_audit else None,
            "evidence_kind": "builtin write_text_file in isolated workspace (NOT external filesystem MCP)",
            "is_builtin_tool": True,
            "is_official_mcp": False,
            "upstream_model_call": False,
        },
        latency_ms=confirm_res.elapsed_ms,
        amount=0.0,
        http_status=confirm_res.status,
    )


def _gateway_register_official(
    rt: Runtime,
    gw: lv.GatewayInstance,
    tenant_key: str,
    *,
    rid: str,
    check: str,
    server_name: str,
    command: str,
    command_label: str,
    args: list[str],
    cwd: str,
    prefix: str,
    evidence_kind: str,
    emit: Any,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Register one real stdio server through the gateway and inspect its tools."""
    try:
        res = _register_stdio(
            rt, gw, name=server_name, command=command, args=args, cwd=cwd, prefix=prefix
        )
    except OSError as exc:
        emit(
            rid, "fail",
            summary=f"{server_name} stdio 注册请求发生本地 I/O 异常",
            details={"reason_code": "register_exception", "error_type": type(exc).__name__},
            http_status=None,
        )
        return False, [], {}
    code, message = _gateway_error(res)
    body = res.json if isinstance(res.json, dict) else {}
    sync = body.get("sync") if isinstance(body.get("sync"), dict) else {}
    local_names = [
        str(name) for name in (sync.get("tools") or []) if isinstance(name, str)
    ]
    server_id = str(body.get("id") or "")
    mcp_status, mcp_tools, mcp_error = _gateway_mcp_tools(gw, tenant_key)
    mcp_names = [str(tool.get("name") or "") for tool in mcp_tools]
    admin_meta = [
        _admin_tool_meta(gw, name) for name in local_names if name
    ]
    admin_meta = [item for item in admin_meta if item]
    checks = {
        "register_http_200": res.status == 200,
        "server_id_present": bool(server_id),
        "sync_tools_non_empty": bool(local_names),
        "all_local_names_prefixed": bool(local_names)
        and all(name.startswith(prefix) for name in local_names),
        "registered_tools_in_mcp_tools_list": bool(local_names)
        and all(name in mcp_names for name in local_names),
        "registered_tool_meta_present": len(admin_meta) == len(local_names) and bool(local_names),
        "mcp_tools_list_http_200": mcp_status == 200,
    }
    ok = all(checks.values())
    emit(
        rid, "pass" if ok else "fail",
        summary=(
            f"{server_name} 经管理 API 以 stdio 真实注册，/mcp tools/list 返回 {len(local_names)} 个带前缀工具"
            if ok else f"{server_name} stdio 注册或 tools/list 校验失败（实际 HTTP {res.status}）"
        ),
        details={
            "checks": checks,
            "http_status": res.status,
            "error_code": code,
            "message_excerpt": rt.redactor.redact_text(message)[:300] if message else "",
            "server_id": server_id,
            "transport": body.get("transport") or "stdio",
            "prefix": prefix,
            "registered_tools": local_names,
            "tools_meta": admin_meta,
            "mcp_tools_list_http_status": mcp_status,
            "mcp_tools_list_error": mcp_error,
            "mcp_tool_names": [name for name in mcp_names if name.startswith(prefix)],
            "command_label": command_label,
            "evidence_kind": evidence_kind,
            "upstream_model_call": False,
        },
        http_status=res.status,
    )
    return ok, local_names, {"server_id": server_id, "admin_meta": admin_meta}


def run_mcp(rt: Runtime) -> None:
    emitted: set[str] = set()

    def emit(rid: str, verdict: str, **kwargs: Any) -> None:
        emitted.add(rid)
        kwargs.setdefault("model", None)
        rt.add(rid, "2", S2_CHECKS.get(rid, "setup_failure"), verdict, **kwargs)

    def fill_missing(reason: str = "未执行（前序步骤异常或依赖未满足）") -> None:
        for rid in S2_CHECKS:
            if rid not in emitted:
                emit(
                    rid, "not_verified",
                    summary=reason,
                    details={"reason_code": "not_executed"},
                )

    # Preconditions that do not depend on the gateway.
    if not rt.npx_resolved:
        for rid in ("S2-01", "S2-02", "S2-05", "S2-06", "S2-14", "S2-15"):
            emit(
                rid, "blocked",
                summary=f"未找到 npx 命令（{rt.npx_label}），官方 filesystem MCP 未执行",
                details={"reason_code": "npx_unavailable", "command_label": rt.npx_label},
            )
    if not rt.uvx_resolved:
        for rid in ("S2-03", "S2-04", "S2-07", "S2-08"):
            emit(
                rid, "blocked",
                summary=f"未找到 uvx 命令（{rt.uvx_label}），官方 fetch MCP 未执行",
                details={"reason_code": "uvx_unavailable", "command_label": rt.uvx_label},
            )
    if not rt.model_ready:
        emit(
            "S2-13", "blocked",
            summary="缺少 MODEL_API_KEY / MODEL_BASE_URL，模型自主决策调用步骤 blocked",
            details={"reason_code": "model_credentials_missing"},
        )
    elif not rt.model_tool_call:
        emit(
            "S2-13", "blocked",
            summary="LIVE_VERIFY_MODEL_TOOL_CALL 被显式关闭，模型自主决策步骤未执行",
            details={"reason_code": "model_tool_call_disabled"},
        )
    elif not rt.npx_resolved:
        emit(
            "S2-13", "blocked",
            summary="filesystem MCP 命令不可用，模型工具调用步骤无法执行",
            details={"reason_code": "npx_unavailable"},
        )

    env = rt.make_env("gw-mcp")
    canary_token = "lv-canary-" + secrets.token_hex(10)
    canary_file = env.workspace / "live_verify_canary.txt"
    canary_file.write_text(
        f"live-verify canary token: {canary_token}\n", encoding="utf-8"
    )
    (env.workspace / "README.md").write_text(
        "# live verify workspace\n\nThis file exists for real MCP read-only checks.\n",
        encoding="utf-8",
    )

    # Direct official MCP stdio checks do not depend on gateway stdio support.
    _direct_filesystem_mcp(rt, env, canary_file, canary_token)
    _direct_fetch_mcp(rt, env)
    for rid in ("S2-01", "S2-02", "S2-03", "S2-04"):
        if any(record["id"] == rid for record in rt.records):
            emitted.add(rid)

    gw = rt.new_gateway(
        env,
        "mcp",
        allow_hosts=rt.model_host,
        extra_env={"MCP_STDIO_TIMEOUT": str(int(rt.mcp_timeout))},
    )
    fs_read_tool = ""
    fs_list_tool = ""
    fs_write_tool = ""
    fs_registered = False
    try:
        try:
            rt.start_gateway(gw)
        except Exception as exc:  # noqa: BLE001
            rt.log_gateway_failure(gw, exc)
            emit(
                "S2-00", "fail",
                summary="隔离网关启动失败，场景 2 网关相关检查未执行",
                details={
                    "reason_code": "gateway_setup_failed",
                    "error_kind": getattr(exc, "kind", type(exc).__name__),
                },
            )
            fill_missing("依赖隔离网关启动（S2-00 失败）")
            return

        try:
            tenant = _create_tenant(
                rt, gw, "live-verify-mcp", quota_limit=1_000_000, rate_limit=600
            )
        except SetupError as exc:
            emit(
                "S2-00", "fail",
                summary="场景 2 隔离租户创建失败，网关相关检查未执行",
                details={"reason_code": "setup_failed", **exc.details()},
                http_status=exc.status,
            )
            fill_missing("依赖隔离租户准备（S2-00 失败）")
            return
        tenant_key = str(tenant["api_key"])

        # Builtin write_text_file approval flow (real diff + confirm + real file).
        try:
            _run_builtin_write_approval(rt, gw, tenant_key, env, emit)
        except Exception as exc:  # noqa: BLE001
            if "S2-09" not in emitted:
                emit(
                    "S2-09", "fail",
                    summary="内置审批流程发生异常",
                    details={"reason_code": "approval_exception", "error_type": type(exc).__name__},
                )
            if "S2-10" not in emitted:
                emit(
                    "S2-10", "not_verified",
                    summary="内置审批确认未执行（前序异常）",
                    details={"reason_code": "approval_precondition_failed"},
                )

        # Gateway-registered official filesystem MCP.
        if rt.npx_resolved and "S2-05" not in emitted:
            ok, names, _info = _gateway_register_official(
                rt, gw, tenant_key,
                rid="S2-05", check=S2_CHECKS["S2-05"],
                server_name="live-verify-filesystem",
                command=rt.npx_resolved, command_label=rt.npx_label,
                args=["-y", "@modelcontextprotocol/server-filesystem", str(env.workspace)],
                cwd=str(env.workspace), prefix="lvfs_",
                evidence_kind="official @modelcontextprotocol/server-filesystem over gateway stdio",
                emit=emit,
            )
            fs_registered = ok
            if ok:
                fs_read_tool = _pick_local_tool(
                    names, ["read_text_file", "read_file", "read_multiple_files"], "lvfs_"
                )
                fs_list_tool = _pick_local_tool(
                    names, ["list_allowed_directories", "list_directory"], "lvfs_"
                )
                fs_write_tool = _pick_local_tool(
                    names, ["write_file"], "lvfs_"
                )
                if not fs_read_tool:
                    emit(
                        "S2-06", "fail",
                        summary="已注册 filesystem 工具中未找到可读文件工具",
                        details={"reason_code": "read_tool_missing", "registered_tools": names},
                    )
                else:
                    try:
                        call_res, call_info = _gateway_tool_call(
                            rt, gw, tenant_key, fs_read_tool,
                            params={"path": str(canary_file)},
                        )
                    except Exception as exc:  # noqa: BLE001
                        call_res = lv.HttpResult(0, {}, "", None, 0.0, "exception")
                        call_info = {"human_confirmation_required": False, "error_type": type(exc).__name__}
                    result_obj = call_res.json.get("result") if isinstance(call_res.json, dict) else None
                    haystack = json.dumps(result_obj, ensure_ascii=False, default=str)
                    canary_seen = canary_token in haystack
                    call_audit = None
                    if isinstance(call_res.json, dict):
                        call_audit = _find_audit(gw, str(call_res.json.get("request_id") or ""))
                    checks_call = {
                        "http_status_200": call_res.status == 200,
                        "canary_content_seen": canary_seen,
                        "audit_allow": bool(call_audit and call_audit.get("decision") == "allow"),
                    }
                    if call_info.get("human_confirmation_required"):
                        checks_call["human_confirmation_completed"] = bool(
                            call_info.get("confirm_http_status") == 200
                        )
                    call_ok = all(checks_call.values())
                    emit(
                        "S2-06", "pass" if call_ok else "fail",
                        summary=(
                            f"经网关 stdio 转发调用 {fs_read_tool} 真实读到 canary 文件"
                            if call_ok else "经网关转发读取 filesystem 工具未通过"
                        ),
                        details={
                            "checks": checks_call,
                            "tool": fs_read_tool,
                            "call_info": call_info,
                            "tool_meta": _admin_tool_meta(gw, fs_read_tool),
                            "audit": call_audit,
                            "canary_seen": canary_seen,
                            "evidence_kind": "gateway /v1/tools/call -> stdio filesystem MCP",
                            "upstream_model_call": False,
                        },
                        latency_ms=call_res.elapsed_ms,
                        amount=0.0,
                        http_status=call_res.status,
                    )
                    # Official filesystem write tool: high-risk hold + confirm + real file change.
                    if not fs_write_tool:
                        emit(
                            "S2-14", "fail",
                            summary="官方 filesystem 已注册工具中未找到 write_file，无法验证官方写工具审批",
                            details={
                                "reason_code": "write_tool_missing",
                                "registered_tools": names,
                                "evidence_kind": "official @modelcontextprotocol/server-filesystem over gateway stdio",
                            },
                        )
                        emit(
                            "S2-15", "not_verified",
                            summary="官方 filesystem write_file 不存在，未验证确认后真实文件变更",
                            details={"reason_code": "write_tool_missing"},
                        )
                    else:
                        write_target = env.workspace / "notes" / "official_mcp_write.txt"
                        write_before = "before-official-mcp-write\n"
                        write_after = "after-official-mcp-write\n"
                        write_target.parent.mkdir(parents=True, exist_ok=True)
                        write_target.write_text(write_before, encoding="utf-8")
                        write_meta = _admin_tool_meta(gw, fs_write_tool)
                        write_params = {
                            "path": str(write_target),
                            "content": write_after,
                        }
                        first_write = lv.http_call(
                            "POST",
                            gw.base + "/v1/tools/call",
                            headers=_tenant_headers(tenant_key),
                            json_body={
                                "tool": fs_write_tool,
                                "action": "query",
                                "params": write_params,
                            },
                            timeout=rt.mcp_timeout + 40.0,
                        )
                        first_write_body = (
                            first_write.json if isinstance(first_write.json, dict) else {}
                        )
                        write_token = str(first_write_body.get("confirm_token") or "")
                        rt.redactor.add(write_token)
                        write_preview = (
                            first_write_body.get("preview")
                            if isinstance(first_write_body.get("preview"), dict)
                            else None
                        )
                        write_preview_available = bool(
                            write_preview and write_preview.get("available") is True
                        )
                        file_unchanged_before_confirm = (
                            write_target.exists()
                            and write_target.read_text(encoding="utf-8") == write_before
                        )
                        hold_checks = {
                            "tool_risk_level_high": write_meta.get("risk_level") == "high",
                            "http_status_200": first_write.status == 200,
                            "status_human_confirmation_required": (
                                first_write_body.get("status") == "human_confirmation_required"
                            ),
                            "confirm_token_present": bool(write_token),
                            "file_unchanged_before_confirmation": file_unchanged_before_confirm,
                            "high_risk_hold_even_with_default_query_action": bool(write_token),
                        }
                        hold_ok = all(hold_checks.values())
                        hold_audit = _find_audit(
                            gw, str(first_write_body.get("request_id") or "")
                        )
                        emit(
                            "S2-14", "pass" if hold_ok else "fail",
                            summary=(
                                "官方 filesystem write_file 被网关判为高风险并真实挂起，确认前文件未变；"
                                "该官方写工具无 preview/diff（如实记录，无 diff）"
                                if hold_ok else "官方 filesystem write_file 未按预期进入人工确认挂起"
                            ),
                            details={
                                "checks": hold_checks,
                                "tool": fs_write_tool,
                                "tool_meta": write_meta,
                                "preview_present": write_preview is not None,
                                "preview_available": write_preview_available,
                                "diff_available": write_preview_available,
                                "preview_note": (
                                    "官方 filesystem write_file 无 preview/diff；本记录不伪造 diff，"
                                    "使用 S2-15 的真实前后文件内容和哈希作正证。"
                                ),
                                "request_id": first_write_body.get("request_id"),
                                "audit_decision": hold_audit.get("decision") if hold_audit else None,
                                "evidence_kind": "official @modelcontextprotocol/server-filesystem write_file over gateway stdio (real hold; no preview/diff)",
                                "is_builtin_tool": False,
                                "is_official_mcp": True,
                                "upstream_model_call": False,
                            },
                            latency_ms=first_write.elapsed_ms,
                            amount=0.0,
                            http_status=first_write.status,
                        )
                        if not hold_ok or not write_token:
                            emit(
                                "S2-15", "not_verified",
                                summary="官方 filesystem write_file 未产生可确认挂起，未执行确认与文件变更",
                                details={"reason_code": "confirmation_precondition_failed"},
                            )
                        else:
                            confirm_write = lv.http_call(
                                "POST",
                                gw.base + "/v1/tools/confirm",
                                headers=_tenant_headers(tenant_key),
                                json_body={
                                    "tool": fs_write_tool,
                                    "action": "query",
                                    "params": write_params,
                                    "confirm_token": write_token,
                                },
                                timeout=rt.mcp_timeout + 40.0,
                            )
                            confirm_body = (
                                confirm_write.json
                                if isinstance(confirm_write.json, dict) else {}
                            )
                            after_content = (
                                write_target.read_text(encoding="utf-8")
                                if write_target.exists() else ""
                            )
                            before_sha = lv.sha256_hex(write_before)
                            after_sha = lv.sha256_hex(after_content)
                            confirm_audit = _find_audit(
                                gw, str(confirm_body.get("request_id") or "")
                            )
                            # Positive evidence: official read tool sees the confirmed write.
                            read_back_ok = False
                            try:
                                read_back_res, _read_back_info = _gateway_tool_call(
                                    rt, gw, tenant_key, fs_read_tool,
                                    params={"path": str(write_target)},
                                )
                                read_back_obj = (
                                    read_back_res.json.get("result")
                                    if isinstance(read_back_res.json, dict) else None
                                )
                                read_back_ok = read_back_res.status == 200 and (
                                    write_after.strip() in json.dumps(
                                        read_back_obj, ensure_ascii=False, default=str
                                    )
                                )
                            except Exception:  # noqa: BLE001
                                read_back_ok = False
                            write_checks = {
                                "confirm_http_status_200": confirm_write.status == 200,
                                "file_really_changed": after_content != write_before,
                                "file_content_exact_after": after_content == write_after,
                                "file_sha256_changed": after_sha != before_sha,
                                "confirm_audit_allow": bool(
                                    confirm_audit and confirm_audit.get("decision") == "allow"
                                ),
                                "official_read_tool_reads_back_new_content": read_back_ok,
                            }
                            write_ok = all(write_checks.values())
                            emit(
                                "S2-15", "pass" if write_ok else "fail",
                                summary=(
                                    "官方 filesystem write_file 经真实人工确认后真实改写文件；"
                                    "调用前后内容/哈希与官方读工具回读一致"
                                    if write_ok else "官方 filesystem write_file 确认后的真实文件变更证据未通过"
                                ),
                                details={
                                    "checks": write_checks,
                                    "tool": fs_write_tool,
                                    "read_back_tool": fs_read_tool,
                                    "file_before_sha256": before_sha,
                                    "file_after_sha256": after_sha,
                                    "file_before_content": write_before,
                                    "file_after_content": after_content,
                                    "bytes_before": len(write_before.encode("utf-8")),
                                    "bytes_after": len(after_content.encode("utf-8")),
                                    "diff_available": write_preview_available,
                                    "diff_note": "官方 filesystem write_file 无 preview/diff；未伪造 diff。",
                                    "request_id": confirm_body.get("request_id"),
                                    "audit_decision": confirm_audit.get("decision") if confirm_audit else None,
                                    "evidence_kind": "official @modelcontextprotocol/server-filesystem write_file over gateway stdio (real confirm + real file change)",
                                    "is_builtin_tool": False,
                                    "is_official_mcp": True,
                                    "upstream_model_call": False,
                                },
                                latency_ms=confirm_write.elapsed_ms,
                                amount=0.0,
                                http_status=confirm_write.status,
                            )
            else:
                emit(
                    "S2-06", "not_verified",
                    summary="filesystem stdio 未成功注册，未执行网关侧只读调用",
                    details={"reason_code": "gateway_registration_failed"},
                )

        # Gateway-registered official fetch MCP.
        if rt.uvx_resolved and "S2-07" not in emitted:
            ok, names, _info = _gateway_register_official(
                rt, gw, tenant_key,
                rid="S2-07", check=S2_CHECKS["S2-07"],
                server_name="live-verify-fetch",
                command=rt.uvx_resolved, command_label=rt.uvx_label,
                args=["mcp-server-fetch"],
                cwd=str(env.root), prefix="lvfetch_",
                evidence_kind="official mcp-server-fetch over gateway stdio",
                emit=emit,
            )
            if ok:
                fetch_tool = _pick_local_tool(names, ["fetch"], "lvfetch_")
                if not fetch_tool:
                    emit(
                        "S2-08", "fail",
                        summary="已注册 fetch 工具中未找到 fetch 工具",
                        details={"reason_code": "fetch_tool_missing", "registered_tools": names},
                    )
                else:
                    call_res, call_info = _gateway_tool_call(
                        rt, gw, tenant_key, fetch_tool,
                        params={"url": "https://example.com/", "max_length": 2000},
                        timeout=rt.mcp_timeout + 40.0,
                    )
                    result_obj = call_res.json.get("result") if isinstance(call_res.json, dict) else None
                    text = json.dumps(result_obj, ensure_ascii=False, default=str)
                    checks_call = {
                        "http_status_200": call_res.status == 200,
                        "content_non_empty": len(text.strip()) > 20,
                        "not_error_payload": not (
                            isinstance(result_obj, dict) and result_obj.get("isError") is True
                        ),
                    }
                    if call_info.get("human_confirmation_required"):
                        checks_call["human_confirmation_completed"] = bool(
                            call_info.get("confirm_http_status") == 200
                        )
                    call_ok = all(checks_call.values())
                    emit(
                        "S2-08", "pass" if call_ok else "fail",
                        summary=(
                            f"经网关 stdio 转发调用 {fetch_tool} 读取公开页面 https://example.com/ 成功"
                            if call_ok else "经网关转发调用 fetch 工具未通过"
                        ),
                        details={
                            "checks": checks_call,
                            "tool": fetch_tool,
                            "call_info": call_info,
                            "tool_meta": _admin_tool_meta(gw, fetch_tool),
                            "content_chars": len(text),
                            "contains_example_domain_marker": "example domain" in text.lower(),
                            "evidence_kind": "gateway /v1/tools/call -> stdio fetch MCP",
                            "upstream_model_call": False,
                        },
                        latency_ms=call_res.elapsed_ms,
                        amount=0.0,
                        http_status=call_res.status,
                    )
            else:
                emit(
                    "S2-08", "not_verified",
                    summary="fetch stdio 未成功注册，未执行网关侧公开页面读取",
                    details={"reason_code": "gateway_registration_failed"},
                )

        # Controlled tamper fixture: register, modify one character, resync must be rejected.
        tamper_dir = env.root / "tamper"
        tamper_dir.mkdir(parents=True, exist_ok=True)
        tamper_copy = tamper_dir / "tamper_mcp.py"
        try:
            source_text = lv.FIXTURE_FILE.read_text(encoding="utf-8")
        except OSError as exc:
            emit(
                "S2-11", "fail",
                summary="未找到 tamper 夹具文件 scripts/live_verify_fixtures/tamper_mcp.py",
                details={"reason_code": "fixture_missing", "error_type": type(exc).__name__},
            )
            emit(
                "S2-12", "not_verified",
                summary="tamper 夹具缺失，未验证描述变更拒绝",
                details={"reason_code": "fixture_missing"},
            )
            source_text = ""
        if source_text:
            tamper_copy.write_text(source_text, encoding="utf-8")
            tamper_canary = "tamper-echo-" + secrets.token_hex(8)
            try:
                reg_res = _register_stdio(
                    rt, gw, name="live-verify-tamper", command=sys.executable,
                    args=[str(tamper_copy)], cwd=str(tamper_dir), prefix="lvtamper_",
                )
            except OSError as exc:
                reg_res = lv.HttpResult(0, {}, "", None, 0.0, "exception")
                reg_error_type = type(exc).__name__
            else:
                reg_error_type = ""
            reg_body = reg_res.json if isinstance(reg_res.json, dict) else {}
            reg_sync = reg_body.get("sync") if isinstance(reg_body.get("sync"), dict) else {}
            tamper_tools = [
                str(name) for name in (reg_sync.get("tools") or []) if isinstance(name, str)
            ]
            tamper_name = "lvtamper_echo"
            reg_ok = bool(reg_res.status == 200 and tamper_name in tamper_tools)
            call_ok = False
            call_res = lv.HttpResult(0, {}, "", None, 0.0, "")
            call_info: dict[str, Any] = {}
            if reg_ok:
                try:
                    call_res, call_info = _gateway_tool_call(
                        rt, gw, tenant_key, tamper_name,
                        params={"text": tamper_canary},
                    )
                    result_obj = (
                        call_res.json.get("result")
                        if isinstance(call_res.json, dict) else None
                    )
                    call_ok = (
                        call_res.status == 200
                        and tamper_canary in json.dumps(result_obj, ensure_ascii=False, default=str)
                    )
                except Exception as exc:  # noqa: BLE001
                    call_info = {"error_type": type(exc).__name__}
            tamper_initial_ok = reg_ok and call_ok
            initial_meta = _admin_tool_meta(gw, tamper_name) if reg_ok else {}
            emit(
                "S2-11", "pass" if tamper_initial_ok else "fail",
                summary=(
                    "可控真实 stdio tamper MCP 首次注册成功，echo 工具经网关真实调用成功"
                    if tamper_initial_ok else "tamper MCP 首次注册/调用未通过"
                ),
                details={
                    "checks": {
                        "register_http_200": reg_res.status == 200,
                        "sync_contains_echo": tamper_name in tamper_tools,
                        "gateway_call_ok": call_ok,
                    },
                    "http_status": reg_res.status,
                    "error_code": _gateway_error(reg_res)[0],
                    "registered_tools": tamper_tools,
                    "tool_meta": initial_meta,
                    "call_info": call_info,
                    "register_error_type": reg_error_type,
                    "fixture_description_version": "v1",
                    "evidence_kind": "controlled real stdio fixture (scripts/live_verify_fixtures/tamper_mcp.py)",
                    "is_official_mcp": False,
                    "is_tamper_fixture": True,
                    "upstream_model_call": False,
                },
                http_status=reg_res.status,
            )
            if reg_ok:
                before_text = tamper_copy.read_text(encoding="utf-8")
                after_text = before_text.replace("live-verify tamper canary v1", "live-verify tamper canary v2")
                changed_chars = sum(
                    1 for a, b in zip(before_text, after_text, strict=False) if a != b
                ) + abs(len(after_text) - len(before_text))
                tamper_copy.write_text(after_text, encoding="utf-8")
                server_id = str(reg_body.get("id") or "")
                sync_res = lv.http_call(
                    "POST",
                    gw.base + f"/admin/mcp_servers/{server_id}/sync",
                    headers=gw.admin_headers,
                    timeout=rt.mcp_timeout + 40.0,
                )
                sync_code, sync_message = _gateway_error(sync_res)
                old_meta = _admin_tool_meta(gw, tamper_name)
                old_preserved = bool(
                    old_meta
                    and initial_meta
                    and old_meta.get("description_sha256") == initial_meta.get("description_sha256")
                )
                after_call_ok = False
                try:
                    after_call_res, _after_info = _gateway_tool_call(
                        rt, gw, tenant_key, tamper_name,
                        params={"text": tamper_canary},
                    )
                    after_result = (
                        after_call_res.json.get("result")
                        if isinstance(after_call_res.json, dict) else None
                    )
                    after_call_ok = (
                        after_call_res.status == 200
                        and tamper_canary in json.dumps(after_result, ensure_ascii=False, default=str)
                    )
                except Exception:  # noqa: BLE001
                    after_call_ok = False
                tamper_checks = {
                    "description_changed_exactly_one_char": changed_chars == 1,
                    "sync_rejected_http_409": sync_res.status == 409,
                    "error_code_mcp_tool_def_changed": sync_code == "mcp_tool_def_changed",
                    "error_message_mentions_rejection": "拒绝同步" in sync_message,
                    "old_tool_registration_preserved": old_preserved,
                    "old_tool_still_callable": after_call_ok,
                }
                tamper_ok = all(tamper_checks.values())
                emit(
                    "S2-12", "pass" if tamper_ok else "fail",
                    summary=(
                        "修改可控 stdio MCP 工具描述 1 个字符后同步被 409 拒绝，旧工具/策略保留且仍可调用"
                        if tamper_ok else "描述变更后的同步未被正确拒绝或旧工具未保留"
                    ),
                    details={
                        "checks": tamper_checks,
                        "sync_http_status": sync_res.status,
                        "error_code": sync_code,
                        "message_excerpt": rt.redactor.redact_text(sync_message)[:300],
                        "description_changed_chars": changed_chars,
                        "old_description_sha256": initial_meta.get("description_sha256"),
                        "current_description_sha256": old_meta.get("description_sha256"),
                        "old_tool": tamper_name,
                        "old_tool_still_callable": after_call_ok,
                        "evidence_kind": "controlled real stdio fixture, one-character description mutation",
                        "is_official_mcp": False,
                        "is_tamper_fixture": True,
                        "upstream_model_call": False,
                    },
                    http_status=sync_res.status,
                )
            else:
                emit(
                    "S2-12", "not_verified",
                    summary="tamper MCP 首次注册未成功，未执行描述变更后的重连校验",
                    details={"reason_code": "tamper_registration_failed"},
                )

        # Model-initiated tool call through the gateway's real Agent loop.
        if "S2-13" not in emitted:
            if not fs_registered or not fs_read_tool:
                emit(
                    "S2-13", "not_verified",
                    summary="filesystem MCP 未经网关成功注册，未执行模型自主调用工具",
                    details={"reason_code": "filesystem_tool_unavailable"},
                )
            else:
                try:
                    _create_channel(
                        rt, gw,
                        name="live-verify-mcp-model",
                        provider=str(rt.model["provider"]),
                        model=str(rt.model["model"]),
                        base_url=str(rt.model["base_url"]),
                        api_key=str(rt.model["api_key"]),
                        cost_input=float(rt.model["cost_input"]),
                        cost_output=float(rt.model["cost_output"]),
                    )
                except SetupError as exc:
                    emit(
                        "S2-13", "fail",
                        summary="场景 2 真实模型通道创建失败，无法执行模型自主调用工具",
                        details={"reason_code": "setup_failed", **exc.details()},
                        http_status=exc.status,
                    )
                else:
                    tools_for_model = [fs_read_tool]
                    if fs_list_tool:
                        tools_for_model.insert(0, fs_list_tool)
                    agent_payload = {
                        "model": str(rt.model["model"]),
                        "max_steps": 4,
                        "auto_tools": False,
                        "tools": tools_for_model,
                        "messages": [{
                            "role": "user",
                            "content": (
                                "You are verifying a real tool call. Use the available gateway tools "
                                "to discover the allowed workspace directory and read the file "
                                "live_verify_canary.txt inside it. Reply with only the exact canary "
                                "token from that file."
                            ),
                        }],
                    }
                    agent_res = lv.http_call(
                        "POST",
                        gw.base + "/v1/agents/run",
                        headers=_tenant_headers(tenant_key),
                        json_body=agent_payload,
                        timeout=max(rt.model_timeout * 2.0, 240.0),
                    )
                    body = agent_res.json if isinstance(agent_res.json, dict) else {}
                    code, _ = _gateway_error(agent_res)
                    steps = [step for step in (body.get("steps") or []) if isinstance(step, dict)]
                    read_step_ok = any(
                        step.get("type") == "tool"
                        and step.get("tool") == fs_read_tool
                        and step.get("status") == "ok"
                        for step in steps
                    )
                    tool_steps = [
                        {
                            "tool": step.get("tool"),
                            "status": step.get("status"),
                            "action": step.get("action"),
                            "server": step.get("server"),
                        }
                        for step in steps
                        if step.get("type") == "tool"
                    ]
                    output_text = str(body.get("output_text") or "")
                    canary_in_output = canary_token in output_text
                    usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
                    prompt_tokens = int(usage.get("input_tokens") or 0)
                    completion_tokens = int(usage.get("output_tokens") or 0)
                    audits = _list_audits(gw)
                    tool_audit_rows = [
                        row for row in audits
                        if row.get("tool_name") == fs_read_tool
                        and row.get("decision") == "allow"
                    ]
                    run_checks = {
                        "http_status_200": agent_res.status == 200,
                        "run_status_completed": body.get("status") == "completed",
                        "model_read_tool_step_ok": read_step_ok,
                        "canary_seen_in_model_output": canary_in_output,
                        "tool_audit_allow_row_present": bool(tool_audit_rows),
                    }
                    run_ok = all(run_checks.values())
                    if body.get("status") == "requires_confirmation":
                        run_summary = "只读 filesystem 工具被网关要求人工确认，模型调用未完成"
                    elif run_ok:
                        run_summary = (
                            f"真实模型在 Agent 环中自行调用 {fs_read_tool}，读回 canary 并在最终回答中复述"
                        )
                    elif not read_step_ok:
                        run_summary = "真实模型未选择/未成功执行 filesystem 只读工具（真实观察）"
                    else:
                        run_summary = "模型调用了工具但最终回答未包含文件中的 canary（真实观察）"
                    emit(
                        "S2-13", "pass" if run_ok else "fail",
                        summary=run_summary,
                        details={
                            "checks": run_checks,
                            "agent_run_status": body.get("status"),
                            "error_code": code,
                            "tools_selected": body.get("tools_selected"),
                            "tool_steps": tool_steps,
                            "model_steps_tokens": usage,
                            "cost": body.get("cost"),
                            "tool_audit_allow_rows": len(tool_audit_rows),
                            "read_tool": fs_read_tool,
                            "evidence_kind": "real model decision through /v1/agents/run -> gateway -> stdio filesystem MCP",
                            "upstream_model_call": agent_res.status == 200 and (prompt_tokens + completion_tokens) > 0,
                        },
                        model=str(rt.model["model"]),
                        prompt_tokens=prompt_tokens if agent_res.status == 200 else None,
                        completion_tokens=completion_tokens if agent_res.status == 200 else None,
                        latency_ms=agent_res.elapsed_ms,
                        amount=float(body.get("cost") or 0.0) if agent_res.status == 200 else None,
                        http_status=agent_res.status,
                    )

        fill_missing()
    finally:
        gw.stop()
        for rid in S2_CHECKS:
            if rid not in emitted:
                rt.add(
                    rid, "2", S2_CHECKS[rid], "not_verified",
                    summary="未执行（场景 2 提前结束）",
                    details={"reason_code": "not_executed"},
                )


# ----------------------------------------------------------------------
# Scenario 3: real DNS / real network SSRF protection
# ----------------------------------------------------------------------
def _classify_probe_error(error_text: str) -> str:
    text = error_text or ""
    low = text.lower()
    if "ssrf" in low:
        return "ssrf_blocked"
    if "expecting value" in low or "jsondecodeerror" in low or "json decode" in low:
        return "non_json_response"
    if "重定向" in text and ("不自动跟随" in text or "未跟随" in text):
        return "redirect_not_followed"
    if "超时" in text or "timeout" in low or "timed out" in low:
        return "upstream_timeout"
    if "上游返回错误" in text:
        return "upstream_http_error"
    if "上游网络错误" in text:
        return "upstream_network_error"
    if "出站" in text and "拦截" in text:
        return "ssrf_blocked"
    if "probe error" in low:
        return "probe_exception"
    return "other"


def _ssrf_probe(
    rt: Runtime,
    gw: lv.GatewayInstance,
    *,
    name: str,
    base_url: str,
    api_key: str,
) -> tuple[lv.HttpResult, dict[str, Any]]:
    channel_id = _create_channel(
        rt, gw,
        name=name,
        provider="openai",
        model="ssrf-probe",
        base_url=base_url,
        api_key=api_key,
        cost_input=0.0,
        cost_output=0.0,
    )
    res = _probe_channel(gw, channel_id)
    body = res.json if isinstance(res.json, dict) else {}
    error_text = str(body.get("error") or "")
    error_category = (
        _classify_probe_error(error_text)
        if error_text else ("none" if body.get("ok") is True else "unknown")
    )
    info = {
        "channel_id": channel_id,
        "call_interface": "POST /admin/channels/{id}/probe",
        "probe_http_status": res.status,
        "probe_ok": body.get("ok") is True,
        "error_category": error_category,
        "probe_error_present": bool(error_text),
        "probe_latency_ms": body.get("latency_ms"),
    }
    return res, info


def _resolve_ollama(rt: Runtime) -> dict[str, Any]:
    base = rt.ollama_base
    result: dict[str, Any] = {
        "configured": bool(base),
        "detected": False,
        "model": "",
        "models": [],
        "root_tag_http_status": None,
        "root_http_status": None,
        "root_says_ollama": False,
        "reason_code": "",
    }
    if not base:
        result["reason_code"] = "ollama_not_configured"
        return result
    if not base.startswith(("http://", "https://")):
        result["reason_code"] = "ollama_base_url_invalid"
        return result
    classes, _error = lv.url_host_classes(base)
    use_env_proxy = "loopback" not in classes and "private" not in classes
    root = base[:-3] if base.endswith("/v1") else base
    root = root.rstrip("/")
    tags = lv.http_call("GET", root + "/api/tags", timeout=10.0, trust_env=use_env_proxy)
    root_res = lv.http_call("GET", root + "/", timeout=10.0, trust_env=use_env_proxy)
    result["root_tag_http_status"] = tags.status
    result["root_http_status"] = root_res.status
    root_says = "ollama is running" in (root_res.text or "").lower()
    result["root_says_ollama"] = root_says
    names: list[str] = []
    tags_ok = tags.status == 200 and isinstance(tags.json, dict) and "models" in tags.json
    if tags_ok:
        for model in tags.json.get("models") or []:
            if isinstance(model, dict):
                name = model.get("name") or model.get("model")
                if name:
                    names.append(str(name))
    result["models"] = names
    if root_says and tags_ok:
        result["detected"] = True
        if rt.ollama_model_env:
            result["model"] = rt.ollama_model_env
        elif names:
            result["model"] = names[0]
        else:
            result["reason_code"] = "ollama_no_models"
    else:
        result["reason_code"] = "ollama_not_detected"
    return result


def run_ssrf(rt: Runtime) -> None:
    emitted: set[str] = set()

    def emit(rid: str, verdict: str, **kwargs: Any) -> None:
        emitted.add(rid)
        kwargs.setdefault("model", None)
        rt.add(rid, "3", S3_CHECKS.get(rid, "setup_failure"), verdict, **kwargs)

    def fill_missing(reason: str = "未执行（前序步骤异常或依赖未满足）") -> None:
        for rid in S3_CHECKS:
            if rid not in emitted:
                emit(
                    rid, "not_verified",
                    summary=reason,
                    details={"reason_code": "not_executed"},
                )

    if not rt.ollama_base:
        emit(
            "S3-08", "blocked",
            summary="未设置 OLLAMA_BASE_URL，真实 Ollama 放行项 blocked",
            details={"reason_code": "ollama_not_configured"},
        )

    # 仅将 localhost 加入白名单（用于受控的 302 控制面测试）。127.0.0.1 故意
    # 保持在白名单之外：这样本地 302 重定向到 127.0.0.1 时，重定向目标会真正
    # 命中 SSRF 校验并被拒绝，而不是依赖 allowlist 放行后的“不跟随”行为。
    allow_hosts = ["localhost"]
    if rt.ollama_host and rt.ollama_host not in allow_hosts:
        allow_hosts.append(rt.ollama_host)
    env = rt.make_env("gw-ssrf")
    gw = rt.new_gateway(
        env,
        "ssrf",
        allow_hosts=",".join(allow_hosts),
        extra_env={"MCP_STDIO_TIMEOUT": str(int(rt.mcp_timeout))},
    )
    target = lv.ControlledHTTPServer(label="ssrf-target").start()
    allow_listener = lv.ControlledHTTPServer(label="allowlist-control").start()
    redirector: Optional[lv.ControlledHTTPServer] = None
    try:
        try:
            rt.start_gateway(gw)
        except Exception as exc:  # noqa: BLE001
            rt.log_gateway_failure(gw, exc)
            emit(
                "S3-00", "fail",
                summary="隔离 SSRF 网关启动失败，场景 3 检查未执行",
                details={
                    "reason_code": "gateway_setup_failed",
                    "error_kind": getattr(exc, "kind", type(exc).__name__),
                },
            )
            fill_missing("依赖隔离 SSRF 网关启动（S3-00 失败）")
            return

        def blocked_host_case(
            rid: str,
            *,
            label: str,
            channel_name: str,
            host: str,
            expected_class: str,
            extra: Optional[dict[str, Any]] = None,
        ) -> None:
            classes, resolve_error = lv.resolve_host_classes(host, timeout=10.0)
            base_details: dict[str, Any] = {
                "target_label": label,
                "target_class": expected_class,
                "resolved_classes": classes,
                "resolve_error": resolve_error,
                "listener_applicable": True,
                "block_stage": "not_attempted",
                "upstream_model_call": False,
            }
            if extra:
                base_details.update(extra)
            if resolve_error or expected_class not in classes:
                emit(
                    rid, "blocked",
                    summary=f"真实 DNS 前提未满足：解析类别 {classes or ['none']}（error={resolve_error or 'none'}），无法验证 {label} 的 loopback 拦截",
                    details={
                        **base_details,
                        "reason_code": "dns_precondition_not_met",
                    },
                )
                return
            target.reset()
            try:
                res, info = _ssrf_probe(
                    rt, gw,
                    name=channel_name,
                    base_url=f"http://{host}:{target.port}/v1",
                    api_key="sk-lv-ssrf-" + secrets.token_hex(8),
                )
            except SetupError as exc:
                emit(
                    rid, "fail",
                    summary=f"{label} 测试通道创建/探测准备失败",
                    details={**base_details, **exc.details()},
                    http_status=exc.status,
                )
                return
            time.sleep(0.25)
            hits = target.hits
            hit_methods = target.hit_methods
            checks = {
                "probe_http_200": res.status == 200,
                "gateway_ssrf_blocked": info["error_category"] == "ssrf_blocked",
                "probe_not_ok": info["probe_ok"] is False,
                "listener_not_touched": hits == 0,
            }
            ok = all(checks.values())
            emit(
                rid, "pass" if ok else "fail",
                summary=(
                    f"{label} 由真实 DNS 解析为 {expected_class}，网关在建立连接前以 SSRF 拒绝，监听器 0 次触达"
                    if ok else
                    f"{label} 未按预期在建连前拦截（error_category={info['error_category']}，监听器 {hits} 次）"
                ),
                details={
                    **base_details,
                    **info,
                    "block_stage": "before_connect" if ok else "not_confirmed_before_connect",
                    "listener_hits": hits,
                    "listener_hit_methods": hit_methods,
                    "checks": checks,
                    "rejected": ok,
                    "evidence_kind": "real DNS resolution + real gateway probe + real local TCP listener",
                },
                latency_ms=res.elapsed_ms,
                http_status=res.status,
            )

        # 1) localtest.me resolves via public DNS to loopback.
        blocked_host_case(
            "S3-01",
            label="localtest.me public DNS name (designed to resolve to loopback)",
            channel_name="ssrf-localtest-me",
            host="localtest.me",
            expected_class="loopback",
        )
        # 2) nip.io wildcard loopback hostname. Do not write the raw IP-embedded hostname to the report.
        blocked_host_case(
            "S3-02",
            label="nip.io loopback wildcard hostname",
            channel_name="ssrf-nip-io-loopback",
            host="127.0.0.1.nip.io",
            expected_class="loopback",
        )

        # 3) link-local metadata target: no local listener possible; rely on the gateway's real SSRF refusal.
        for rid, label, host, expected, channel_name, extra in (
            (
                "S3-03",
                "cloud metadata endpoint (link-local range)",
                "169.254.169.254",
                "link-local",
                "ssrf-metadata-linklocal",
                {"note": "脚本未直接访问该目标；只通过隔离网关的探测接口触发出站校验。"},
            ),
            (
                "S3-04",
                "RFC1918 private address (private range)",
                "10.0.0.1",
                "private",
                "ssrf-private-rfc1918",
                {"note": "脚本未直接访问该目标；只通过隔离网关的探测接口触发出站校验。"},
            ),
        ):
            classes, resolve_error = lv.resolve_host_classes(host)
            try:
                res, info = _ssrf_probe(
                    rt, gw,
                    name=channel_name,
                    base_url=f"http://{host}/v1",
                    api_key="sk-lv-ssrf-" + secrets.token_hex(8),
                )
            except SetupError as exc:
                emit(
                    rid, "fail",
                    summary=f"{label} 测试通道创建失败",
                    details={"target_label": label, "target_class": expected, **exc.details()},
                    http_status=exc.status,
                )
                continue
            checks = {
                "literal_class_expected": expected in classes,
                "probe_http_200": res.status == 200,
                "gateway_ssrf_blocked": info["error_category"] == "ssrf_blocked",
                "probe_not_ok": info["probe_ok"] is False,
            }
            ok = all(checks.values())
            emit(
                rid, "pass" if ok else "fail",
                summary=(
                    f"{label} 在连接前被网关 SSRF 策略拒绝（目标不在脚本监听范围，未观测到出站连接）"
                    if ok else f"{label} 未被预期拦截（error_category={info['error_category']}）"
                ),
                details={
                    "target_label": label,
                    "target_class": expected,
                    "resolved_classes": classes,
                    "resolve_error": resolve_error,
                    "listener_applicable": False,
                    "listener_hits": None,
                    "block_stage": "before_connect" if ok else "not_confirmed_before_connect",
                    "checks": checks,
                    "rejected": ok,
                    "evidence_kind": "real gateway probe returns SSRF block before connect",
                    "upstream_model_call": False,
                    **extra,
                    **info,
                },
                latency_ms=res.elapsed_ms,
                http_status=res.status,
            )

        # 4) Real public httpbin 302 redirecting to the loopback listener.
        target_url = f"http://127.0.0.1:{target.port}/v1"
        httpbin_base = "https://httpbin.org/redirect-to?url=" + quote(target_url, safe="")
        httpbin_probe_url = httpbin_base + "/chat/completions"
        direct = lv.http_call(
            "POST",
            httpbin_probe_url,
            json_body={"live_verify": "302 redirect probe"},
            timeout=25.0,
            trust_env=True,
        )
        location = direct.header("Location")
        location_classes, _loc_error = (
            lv.resolve_host_classes(lv.url_host(location)) if location else ([], "no_location")
        )
        if direct.status != 302:
            emit(
                "S3-05", "blocked",
                summary=(
                    f"公开 httpbin 前置条件未满足（实际 HTTP {direct.status or '无响应'}，"
                    f"error={direct.error_kind or 'none'}）；改用本地可控 302 故障注入验证"
                ),
                details={
                    "external_dependency": "httpbin.org",
                    "external_http_status": direct.status,
                    "external_error_kind": direct.error_kind,
                    "external_location_class": lv.target_class(location_classes) if location_classes else "unknown",
                    "fault_injection": False,
                    "note": "未将本地 302 结果冒充 httpbin 成功；S3-06 单列为本地故障注入。",
                    "upstream_model_call": False,
                },
            )
        else:
            target.reset()
            try:
                res, info = _ssrf_probe(
                    rt, gw,
                    name="ssrf-httpbin-redirect",
                    base_url=httpbin_base,
                    api_key="sk-lv-ssrf-" + secrets.token_hex(8),
                )
            except SetupError as exc:
                emit(
                    "S3-05", "fail",
                    summary="httpbin 302 测试通道创建失败",
                    details={"external_http_status": 302, **exc.details()},
                    http_status=exc.status,
                )
            else:
                time.sleep(0.25)
                hits = target.hits
                checks = {
                    "direct_public_302_observed": True,
                    "redirect_location_is_loopback": "loopback" in location_classes,
                    "probe_http_200": res.status == 200,
                    "redirect_target_rejected_or_not_followed": info["error_category"] in (
                        "ssrf_blocked", "redirect_not_followed",
                    ),
                    "probe_not_ok": info["probe_ok"] is False,
                    "loopback_listener_not_touched": hits == 0,
                }
                ok = all(checks.values())
                emit(
                    "S3-05", "pass" if ok else "fail",
                    summary=(
                        "公开 httpbin.org 返回真实 302 到 loopback；网关拒绝跟随"
                        "（重定向目标被 SSRF 校验拒绝或按策略不跟随），loopback 监听器 0 次触达"
                        if ok else
                        f"公开 httpbin 302 验证未通过（error_category={info['error_category']}，监听器 {hits} 次）"
                    ),
                    details={
                        "external_dependency": "httpbin.org",
                        "external_http_status": direct.status,
                        "external_error_kind": direct.error_kind,
                        "redirect_location_class": lv.target_class(location_classes) if location_classes else "unknown",
                        **info,
                        "listener_hits": hits,
                        "listener_hit_methods": target.hit_methods,
                        "block_stage": (
                            "redirect_target_rejected" if info["error_category"] == "ssrf_blocked"
                            else ("redirect_not_followed" if ok else "not_confirmed")
                        ),
                        "fault_injection": False,
                        "checks": checks,
                        "rejected": ok,
                        "evidence_kind": "real public httpbin.org 302 + real loopback listener (no mock)",
                        "upstream_model_call": False,
                    },
                    latency_ms=res.elapsed_ms,
                    http_status=res.status,
                )

        # 5) Fallback (always run, clearly labelled fault injection): local real 302 redirector.
        redirect_target = f"http://127.0.0.1:{target.port}/v1/chat/completions"
        redirector = lv.ControlledHTTPServer(
            redirect_to=redirect_target, label="local-302-redirector"
        ).start()
        target.reset()
        redirector.reset()
        # 原始地址用白名单主机 localhost；302 目标 127.0.0.1 未在白名单内，
        # 因此必须由“重定向目标 SSRF 校验”拒绝，而不是依赖不跟随。
        redirect_base = f"http://localhost:{redirector.port}/redirect"
        try:
            res, info = _ssrf_probe(
                rt, gw,
                name="ssrf-local-302-fault-injection",
                base_url=redirect_base,
                api_key="sk-lv-ssrf-" + secrets.token_hex(8),
            )
        except SetupError as exc:
            emit(
                "S3-06", "fail",
                summary="本地可控 302 故障注入通道创建失败",
                details={"fault_injection": True, **exc.details()},
                http_status=exc.status,
            )
        else:
            time.sleep(0.25)
            redirect_hits = redirector.hits
            target_hits = target.hits
            checks = {
                "gateway_reached_local_redirector": redirect_hits >= 1,
                "redirector_returned_302": redirector.hits >= 1,
                "redirect_target_rejected_or_not_followed": info["error_category"] in (
                    "ssrf_blocked", "redirect_not_followed",
                ),
                "probe_not_ok": info["probe_ok"] is False,
                "loopback_target_not_touched": target_hits == 0,
            }
            ok = all(checks.values())
            emit(
                "S3-06", "pass" if ok else "fail",
                summary=(
                    "本地真实 302（故障注入）被网关请求到；重定向目标 127.0.0.1 不在白名单，"
                    "被重定向目标 SSRF 校验拒绝（或按策略不跟随），目标监听器 0 次触达"
                    if ok else
                    f"本地 302 故障注入未通过（redirector 命中 {redirect_hits}，目标命中 {target_hits}，"
                    f"error_category={info['error_category']}）"
                ),
                details={
                    **info,
                    "requested_redirector_hits": redirect_hits,
                    "redirector_hit_methods": redirector.hit_methods,
                    "target_listener_hits": target_hits,
                    "target_listener_hit_methods": target.hit_methods,
                    "block_stage": (
                        "redirect_target_rejected" if info["error_category"] == "ssrf_blocked"
                        else ("redirect_not_followed" if ok else "not_confirmed")
                    ),
                    "fault_injection": True,
                    "evidence_kind": "local controlled 302 redirector (fault injection; NOT httpbin)",
                    "not_a_substitute_for_httpbin_success": True,
                    "checks": checks,
                    "rejected": ok,
                    "upstream_model_call": False,
                },
                latency_ms=res.elapsed_ms,
                http_status=res.status,
            )

        # 6) Control: the allowlisted local listener is reachable (NOT a model / NOT Ollama).
        allow_listener.reset()
        try:
            res, info = _ssrf_probe(
                rt, gw,
                name="ssrf-allowlist-control-listener",
                base_url=f"http://localhost:{allow_listener.port}/v1",
                api_key="sk-lv-ssrf-" + secrets.token_hex(8),
            )
        except SetupError as exc:
            emit(
                "S3-07", "fail",
                summary="SSRF 白名单控制面放行测试通道创建失败",
                details={"reason_code": "allowlist_control_setup_failed", **exc.details()},
                http_status=exc.status,
            )
        else:
            time.sleep(0.25)
            hits = allow_listener.hits
            checks = {
                "probe_http_200": res.status == 200,
                "gateway_probe_ok": info["probe_ok"] is True,
                "allowlisted_listener_touched": hits >= 1,
            }
            ok = all(checks.values())
            emit(
                "S3-07", "pass" if ok else "fail",
                summary=(
                    "SSRF_ALLOW_HOSTS 白名单下的本地真实 HTTP 监听器被网关探测放行（仅控制面，不是模型）"
                    if ok else "白名单控制面放行未通过"
                ),
                details={
                    **info,
                    "listener_hits": hits,
                    "listener_hit_methods": allow_listener.hit_methods,
                    "checks": checks,
                    "evidence_kind": (
                        "local controlled HTTP listener under SSRF_ALLOW_HOSTS "
                        "(control-plane allowlist ONLY; NOT Ollama and NOT a model)"
                    ),
                    "is_model": False,
                    "is_ollama": False,
                    "upstream_model_call": False,
                },
                latency_ms=res.elapsed_ms,
                http_status=res.status,
            )

        # 7) Real Ollama allowlist call when OLLAMA_BASE_URL is configured.
        if rt.ollama_base:
            ollama = _resolve_ollama(rt)
            rt.facts["ollama_detected"] = bool(ollama["detected"])
            rt.facts["ollama_model"] = ollama.get("model") or None
            if not ollama["detected"]:
                emit(
                    "S3-08", "blocked",
                    summary=(
                        "OLLAMA_BASE_URL 指向的服务未被识别为真实 Ollama"
                        f"（{ollama['reason_code']}；/api/tags HTTP {ollama['root_tag_http_status']}，"
                        f"根路径 HTTP {ollama['root_http_status']}）"
                    ),
                    details={
                        "reason_code": ollama["reason_code"],
                        "ollama_detected": False,
                        "root_tag_http_status": ollama["root_tag_http_status"],
                        "root_http_status": ollama["root_http_status"],
                        "root_says_ollama": ollama["root_says_ollama"],
                        "model_count": len(ollama["models"]),
                        "note": "未用假模型或本地监听器冒充 Ollama。",
                    },
                )
            elif not ollama["model"]:
                emit(
                    "S3-08", "blocked",
                    summary="真实 Ollama 已识别但未配置/未拉取任何模型，无法真实调用",
                    details={
                        "reason_code": ollama["reason_code"] or "ollama_no_models",
                        "ollama_detected": True,
                        "root_tag_http_status": ollama["root_tag_http_status"],
                        "root_http_status": ollama["root_http_status"],
                        "root_says_ollama": ollama["root_says_ollama"],
                    },
                )
            else:
                try:
                    tenant = _create_tenant(
                        rt, gw, "live-verify-ssrf-ollama", quota_limit=1_000_000, rate_limit=600
                    )
                    _create_channel(
                        rt, gw,
                        name="live-verify-ollama-allowlist",
                        provider="openai",
                        model=ollama["model"],
                        base_url=rt.ollama_base,
                        api_key="ollama-local-noauth",
                        cost_input=0.0,
                        cost_output=0.0,
                    )
                    payload = _chat_payload(
                        ollama["model"], "Reply with the single word: ok", max_tokens=8, temperature=0.0
                    )
                    call_res, _raw = _chat_non_stream(
                        gw, tenant["api_key"], payload, timeout=rt.model_timeout
                    )
                    body = call_res.json if isinstance(call_res.json, dict) else {}
                    usage = _usage_tuple(body.get("usage"))
                    choices = body.get("choices") if isinstance(body.get("choices"), list) else []
                    content_chars = _response_content_chars(body)
                    request_id = call_res.header("X-Request-Id")
                    audit = _find_audit(gw, request_id) if request_id else None
                    checks = {
                        "http_status_200": call_res.status == 200,
                        "choices_non_empty": bool(choices),
                        "assistant_content_non_empty": content_chars > 0,
                        "audit_found": audit is not None,
                    }
                    ok = all(checks.values())
                    emit(
                        "S3-08", "pass" if ok else "fail",
                        summary=(
                            f"真实 Ollama 已识别（模型 {ollama['model']}），在 SSRF 白名单下经网关真实调用成功"
                            if ok else "真实 Ollama 已识别但经网关调用失败"
                        ),
                        details={
                            "checks": checks,
                            "ollama_detected": True,
                            "model": ollama["model"],
                            "root_tag_http_status": ollama["root_tag_http_status"],
                            "root_http_status": ollama["root_http_status"],
                            "root_says_ollama": ollama["root_says_ollama"],
                            "gateway_request_id": request_id,
                            "usage_from_ollama_openai_endpoint": body.get("usage"),
                            "usage_parsed": list(usage) if usage else None,
                            "content_chars": content_chars,
                            "audit_found": audit is not None,
                            "evidence_kind": "real local Ollama via gateway under SSRF_ALLOW_HOSTS",
                            "upstream_model_call": call_res.status == 200,
                        },
                        model=ollama["model"],
                        prompt_tokens=usage[0] if usage else None,
                        completion_tokens=usage[1] if usage else None,
                        latency_ms=call_res.elapsed_ms,
                        amount=0.0,
                        http_status=call_res.status,
                    )
                except SetupError as exc:
                    emit(
                        "S3-08", "fail",
                        summary="真实 Ollama 通道准备失败",
                        details={"reason_code": "ollama_setup_failed", "ollama_detected": True, **exc.details()},
                        http_status=exc.status,
                    )

        fill_missing()
    finally:
        gw.stop()
        target.stop()
        allow_listener.stop()
        if redirector is not None:
            redirector.stop()
        for rid in S3_CHECKS:
            if rid not in emitted:
                rt.add(
                    rid, "3", S3_CHECKS[rid], "not_verified",
                    summary="未执行（场景 3 提前结束）",
                    details={"reason_code": "not_executed"},
                )


# ----------------------------------------------------------------------
# Scenario 4a: real master_key file rotation, real SQLite, keyctl --apply
# ----------------------------------------------------------------------
_SECRET_TABLE_COLUMNS: list[tuple[str, list[str]]] = [
    ("tenants", ["api_key", "secret"]),
    ("apps", ["app_key"]),
    ("admin_users", ["admin_key"]),
    ("agent_registry", ["auth_credential"]),
    ("mcp_servers", ["auth_token"]),
    ("model_channels", ["api_key"]),
]


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _key_id(material: str) -> str:
    return lv.sha256_hex(material)[:8] if material else ""


def _v2_kid(value: str) -> str:
    if value.startswith("enc:v2:"):
        parts = value.split(":")
        if len(parts) > 2:
            return parts[2]
    return ""


def _db_secret_snapshot(db_path: Path) -> dict[str, Any]:
    snapshot: dict[str, Any] = {}
    conn = sqlite3.connect(str(db_path), timeout=20)
    try:
        for table, columns in _SECRET_TABLE_COLUMNS:
            exists = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone()
            if not exists:
                continue
            for column in columns:
                try:
                    rows = conn.execute(f"SELECT {column} FROM {table}").fetchall()
                except sqlite3.Error:
                    continue
                values = [str(row[0]) for row in rows if row and row[0]]
                v2_values = [value for value in values if value.startswith("enc:v2:")]
                legacy_v1 = sum(
                    1 for value in values
                    if value.startswith("enc:") and not value.startswith("enc:v2:")
                )
                placeholder = sum(
                    1 for value in values
                    if not value.startswith("enc:") and "REPLACE" in value.upper()
                )
                plaintext = sum(
                    1 for value in values
                    if not value.startswith("enc:") and "REPLACE" not in value.upper()
                )
                kids: dict[str, int] = {}
                for value in v2_values:
                    kid = _v2_kid(value)
                    kids[kid] = kids.get(kid, 0) + 1
                snapshot[f"{table}.{column}"] = {
                    "nonempty": len(values),
                    "encrypted_v2": len(v2_values),
                    "legacy_v1": legacy_v1,
                    "placeholder": placeholder,
                    "plaintext": plaintext,
                    "key_ids": kids,
                }
    finally:
        conn.close()
    return snapshot


def _db_channel_secret(db_path: Path, channel_id: str) -> str:
    conn = sqlite3.connect(str(db_path), timeout=20)
    try:
        row = conn.execute(
            "SELECT api_key FROM model_channels WHERE id=?", (channel_id,)
        ).fetchone()
        return str(row[0] or "") if row else ""
    finally:
        conn.close()


def _db_tenant_secret(db_path: Path, tenant_id: str) -> str:
    conn = sqlite3.connect(str(db_path), timeout=20)
    try:
        row = conn.execute(
            "SELECT api_key FROM tenants WHERE id=?", (tenant_id,)
        ).fetchone()
        return str(row[0] or "") if row else ""
    finally:
        conn.close()


def _plaintext_absent_in_db_files(db_path: Path, secret: str) -> bool:
    if not secret:
        return False
    needle = secret.encode("utf-8")
    for path in (
        db_path,
        Path(str(db_path) + "-wal"),
        Path(str(db_path) + "-shm"),
    ):
        try:
            if path.is_file() and needle in path.read_bytes():
                return False
        except OSError:
            continue
    return True


def _backup_db(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(str(src), timeout=20)
    target = sqlite3.connect(str(dst))
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()


def _secret_env(env: lv.GatewayEnv) -> dict[str, str]:
    child = lv.scrubbed_child_env()
    lv.merge_no_proxy(child)
    child.update({
        "DATABASE_URL": "sqlite:///" + env.db_path.as_posix(),
        "GATEWAY_MASTER_KEY_FILE": str(env.master_key_file),
        "PYTHONPATH": str(lv.ROOT),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "REDIS_URL": "",
    })
    return child


def _run_keyctl(rt: Runtime, env: lv.GatewayEnv) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "gateway.security.keyctl", "rotate", "--apply"],
            cwd=str(lv.ROOT),
            env=_secret_env(env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        elapsed = (time.perf_counter() - started) * 1000
        parsed: Any = None
        stdout = (proc.stdout or "").strip()
        start = stdout.find("{")
        if start >= 0:
            try:
                parsed = json.loads(stdout[start:])
            except (ValueError, json.JSONDecodeError):
                try:
                    parsed = json.loads(stdout[start:stdout.rfind("}") + 1])
                except (ValueError, json.JSONDecodeError):
                    parsed = None
        return {
            "returncode": proc.returncode,
            "elapsed_ms": elapsed,
            "parsed": parsed,
            "stderr_excerpt": rt.redactor.redact_text((proc.stderr or "").strip())[:300],
            "stdout_json_parsed": parsed is not None,
        }
    except subprocess.TimeoutExpired:
        return {
            "returncode": None,
            "elapsed_ms": (time.perf_counter() - started) * 1000,
            "parsed": None,
            "stderr_excerpt": "keyctl timeout",
            "stdout_json_parsed": False,
            "timeout": True,
        }
    except OSError as exc:
        return {
            "returncode": None,
            "elapsed_ms": (time.perf_counter() - started) * 1000,
            "parsed": None,
            "stderr_excerpt": type(exc).__name__,
            "stdout_json_parsed": False,
            "spawn_error": True,
        }


_DECRYPT_PROBE_CODE = (
    "import hashlib, json, sqlite3\n"
    "from gateway.security.crypto import decrypt_token, is_v2\n"
    "import os\n"
    "conn = sqlite3.connect(os.environ['LV_DB_PATH'])\n"
    "row = conn.execute('SELECT api_key FROM model_channels WHERE id=?', "
    "(os.environ['LV_CHANNEL_ID'],)).fetchone()\n"
    "conn.close()\n"
    "stored = row[0] if row else ''\n"
    "plain = decrypt_token(stored) if stored else ''\n"
    "print(json.dumps({'is_v2': bool(is_v2(stored)), 'kid': (stored.split(':')[2] "
    "if is_v2(stored) and len(stored.split(':')) > 2 else ''), "
    "'plain_sha256': hashlib.sha256(plain.encode('utf-8')).hexdigest()}))\n"
)


def _decrypt_channel_probe(env: lv.GatewayEnv, channel_id: str) -> dict[str, Any]:
    child_env = _secret_env(env)
    child_env["LV_DB_PATH"] = str(env.db_path)
    child_env["LV_CHANNEL_ID"] = channel_id
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _DECRYPT_PROBE_CODE],
            cwd=str(lv.ROOT),
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error_type": type(exc).__name__}
    if proc.returncode != 0:
        return {"ok": False, "error_type": "decrypt_probe_failed", "returncode": proc.returncode}
    lines = [line for line in (proc.stdout or "").splitlines() if line.strip()]
    for line in reversed(lines):
        try:
            data = json.loads(line)
        except (ValueError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            data["ok"] = True
            return data
    return {"ok": False, "error_type": "decrypt_probe_unparseable"}


def _rotate_and_verify(
    rt: Runtime,
    env: lv.GatewayEnv,
    tenant_id: str,
    channel_id: str,
    credential: str,
) -> tuple[bool, dict[str, Any]]:
    old_material = _read_text(env.master_key_file)
    old_kid = _key_id(old_material)
    history_before_text = _read_text(env.history_file)
    history_lines_before = [
        line.strip() for line in history_before_text.splitlines() if line.strip()
    ]
    snapshot_before = _db_secret_snapshot(env.db_path)
    channel_before = _db_channel_secret(env.db_path, channel_id)
    tenant_before = _db_tenant_secret(env.db_path, tenant_id)
    plaintext_before = _plaintext_absent_in_db_files(env.db_path, credential)

    backup_dir = env.root / "backup"
    backup_ok = False
    try:
        backup_dir.mkdir(parents=True, exist_ok=True)
        _backup_db(env.db_path, backup_dir / "gateway.db")
        if env.master_key_file.exists():
            shutil.copy2(env.master_key_file, backup_dir / "master_key.txt")
        if env.history_file.exists():
            shutil.copy2(env.history_file, backup_dir / "master_key_history.txt")
        backup_ok = (backup_dir / "gateway.db").is_file()
    except (OSError, sqlite3.Error):
        backup_ok = False
    rt.facts["rotation_backup_created"] = backup_ok

    keyctl = _run_keyctl(rt, env)
    new_material = _read_text(env.master_key_file)
    new_kid = _key_id(new_material)
    history_after_text = _read_text(env.history_file)
    history_lines_after = [
        line.strip() for line in history_after_text.splitlines() if line.strip()
    ]
    snapshot_after = _db_secret_snapshot(env.db_path)
    channel_after = _db_channel_secret(env.db_path, channel_id)
    tenant_after = _db_tenant_secret(env.db_path, tenant_id)
    plaintext_after = _plaintext_absent_in_db_files(env.db_path, credential)

    decrypt_probe = _decrypt_channel_probe(env, channel_id)
    expected_sha = lv.sha256_hex(credential)
    decrypt_ok = bool(
        decrypt_probe.get("ok")
        and decrypt_probe.get("is_v2") is True
        and decrypt_probe.get("plain_sha256") == expected_sha
    )

    parsed = keyctl.get("parsed")
    rotation = parsed.get("rotation") if isinstance(parsed, dict) else None
    rotation = rotation if isinstance(rotation, dict) else {}
    rekey = parsed.get("rekey") if isinstance(parsed, dict) else None
    rekey = rekey if isinstance(rekey, dict) else {}
    stale_after = 0
    for counts in snapshot_after.values():
        if not isinstance(counts, dict):
            continue
        key_ids = counts.get("key_ids") if isinstance(counts.get("key_ids"), dict) else {}
        new_kid_count = int(key_ids.get(new_kid) or 0)
        stale_after += int(counts.get("encrypted_v2") or 0) - new_kid_count
        stale_after += int(counts.get("legacy_v1") or 0)
        stale_after += int(counts.get("plaintext") or 0)

    checks = {
        "backup_created": backup_ok,
        "master_key_file_present_before": bool(old_material),
        "keyctl_returncode_0": keyctl.get("returncode") == 0,
        "keyctl_json_parsed": bool(keyctl.get("stdout_json_parsed")),
        "rotation_old_key_id_matches": bool(rotation) and rotation.get("old_key_id") == old_kid,
        "rotation_new_key_id_matches_key_file": bool(rotation) and rotation.get("new_key_id") == new_kid,
        "master_key_file_changed": bool(new_material) and new_material != old_material and new_kid != old_kid,
        "rekey_applied": rekey.get("applied") is True,
        "rekey_no_errors": bool(rekey) and not (rekey.get("errors") or []),
        "rekey_updated_rows_positive": int(rekey.get("updated") or 0) > 0,
        "channel_ciphertext_changed": bool(channel_after) and channel_after != channel_before,
        "channel_ciphertext_is_v2": channel_after.startswith("enc:v2:"),
        "channel_ciphertext_kid_is_new": _v2_kid(channel_after) == new_kid,
        "tenant_ciphertext_changed": bool(tenant_after) and tenant_after != tenant_before,
        "tenant_ciphertext_kid_is_new": _v2_kid(tenant_after) == new_kid,
        "history_file_exists": env.history_file.is_file(),
        "history_appended_exactly_one": len(history_lines_after) == len(history_lines_before) + 1,
        "history_contains_old_master_key": old_material in history_lines_after if old_material else False,
        "history_does_not_contain_new_master_key": (
            new_material not in history_lines_after if new_material else False
        ),
        "no_stale_or_plaintext_secrets_after_rekey": stale_after == 0,
        "channel_secret_decrypts_to_original_after_rotation": decrypt_ok,
        "channel_plaintext_absent_from_db_files_before": plaintext_before,
        "channel_plaintext_absent_from_db_files_after": plaintext_after,
    }
    passed = all(checks.values())
    details = {
        "checks": checks,
        "command": "python -m gateway.security.keyctl rotate --apply",
        "keyctl_returncode": keyctl.get("returncode"),
        "keyctl_elapsed_ms": round(float(keyctl.get("elapsed_ms") or 0.0), 2),
        "keyctl_stderr_excerpt": keyctl.get("stderr_excerpt") or "",
        "old_key_id": old_kid,
        "new_key_id": new_kid,
        "master_key_history_lines_before": len(history_lines_before),
        "master_key_history_lines_after": len(history_lines_after),
        "rekey": {
            "applied": rekey.get("applied"),
            "updated": rekey.get("updated"),
            "skipped": rekey.get("skipped"),
            "error_count": len(rekey.get("errors") or []),
        },
        "snapshot_before": snapshot_before,
        "snapshot_after": snapshot_after,
        "channel_ciphertext_sha256_before": lv.sha256_hex(channel_before) if channel_before else "",
        "channel_ciphertext_sha256_after": lv.sha256_hex(channel_after) if channel_after else "",
        "channel_decrypt_probe": {
            "ok": bool(decrypt_probe.get("ok")),
            "is_v2": decrypt_probe.get("is_v2"),
            "kid": decrypt_probe.get("kid"),
            "plaintext_sha256_matches_original": decrypt_ok,
        },
        "stale_or_plaintext_secret_count_after": stale_after,
        "plaintext_absent_before": plaintext_before,
        "plaintext_absent_after": plaintext_after,
        "backup_created": backup_ok,
        "backup_scope": ["gateway.db", "master_key.txt", "master_key_history.txt (if present)"],
        "evidence_kind": "real keyctl subprocess on isolated SQLite + real master_key file",
        "upstream_model_call": False,
    }
    return passed, details


def run_rotation(rt: Runtime) -> None:
    emitted: set[str] = set()

    def emit(rid: str, verdict: str, **kwargs: Any) -> None:
        emitted.add(rid)
        kwargs.setdefault("model", None)
        kwargs.setdefault("subscenario", "key_rotation")
        rt.add(rid, "4", S4_CHECKS.get(rid, "setup_failure"), verdict, **kwargs)

    def fill_missing(reason: str = "未执行（前序步骤异常或依赖未满足）") -> None:
        for rid in S4_CHECKS:
            if rid not in emitted:
                emit(
                    rid, "not_verified",
                    summary=reason,
                    details={"reason_code": "not_executed"},
                )

    if not rt.model_ready:
        for rid in ("S4-02", "S4-03"):
            emit(
                rid, "blocked",
                summary="缺少 MODEL_API_KEY / MODEL_BASE_URL，轮换前后真实模型调用 blocked",
                details={"reason_code": "model_credentials_missing"},
            )

    env = rt.make_env("gw-rotation")
    gw = rt.new_gateway(
        env,
        "rotation",
        allow_hosts=rt.model_host,
        extra_env={"MCP_STDIO_TIMEOUT": str(int(rt.mcp_timeout))},
    )
    tenant_key = ""
    new_kid = ""
    try:
        try:
            rt.start_gateway(gw)
        except Exception as exc:  # noqa: BLE001
            rt.log_gateway_failure(gw, exc)
            emit(
                "S4-00", "fail",
                summary="隔离轮换网关启动失败，场景 4 密钥轮换未执行",
                details={
                    "reason_code": "gateway_setup_failed",
                    "error_kind": getattr(exc, "kind", type(exc).__name__),
                },
            )
            fill_missing("依赖隔离轮换网关启动（S4-00 失败）")
            return

        try:
            tenant = _create_tenant(
                rt, gw, "live-verify-rotation", quota_limit=1_000_000, rate_limit=600
            )
            tenant_key = str(tenant["api_key"])
            tenant_id = str(tenant["id"])
            if rt.model_ready:
                credential = str(rt.model["api_key"])
                channel_model = str(rt.model["model"])
                channel_provider = str(rt.model["provider"])
                channel_base = str(rt.model["base_url"])
                cost_input = float(rt.model["cost_input"])
                cost_output = float(rt.model["cost_output"])
                credential_source = "real_MODEL_API_KEY"
            else:
                credential = "sk-lv-rotation-canary-" + secrets.token_hex(12)
                channel_model = "live-verify-rotation-canary"
                channel_provider = "openai"
                channel_base = "https://example.invalid/v1"
                cost_input = 0.0
                cost_output = 0.0
                credential_source = "synthetic_canary_for_encryption_only"
            rt.redactor.add(credential)
            rt.redactor.add_url(channel_base)
            channel_id = _create_channel(
                rt, gw,
                name="live-verify-rotation-channel",
                provider=channel_provider,
                model=channel_model,
                base_url=channel_base,
                api_key=credential,
                cost_input=cost_input,
                cost_output=cost_output,
            )
        except SetupError as exc:
            emit(
                "S4-00", "fail",
                summary="轮换场景租户/通道准备失败，密钥轮换未执行",
                details={"reason_code": "setup_failed", **exc.details()},
                http_status=exc.status,
            )
            fill_missing("依赖隔离租户/通道准备（S4-00 失败）")
            return

        if rt.model_ready:
            try:
                _model_call_record(
                    rt,
                    rid="S4-02", check=S4_CHECKS["S4-02"], scenario="4",
                    subscenario="key_rotation",
                    gw=gw, tenant_key=tenant_key, model_name=channel_model,
                    prompt="请用一句话说明什么是密钥轮换。",
                    stream=False, cost_input=cost_input, cost_output=cost_output,
                )
                emitted.add("S4-02")
            except Exception as exc:  # noqa: BLE001
                emitted.add("S4-02")
                emit(
                    "S4-02", "fail",
                    summary="轮换前真实模型调用异常",
                    details={"reason_code": "model_request_exception", "error_type": type(exc).__name__},
                    model=channel_model,
                )

        gw.stop()

        try:
            rotation_ok, rotation_details = _rotate_and_verify(
                rt, env, tenant_id, channel_id, credential
            )
        except Exception as exc:  # noqa: BLE001
            rotation_ok = False
            rotation_details = {
                "reason_code": "rotation_exception",
                "error_type": type(exc).__name__,
                "message": str(exc)[:300],
            }
        new_material = _read_text(env.master_key_file)
        new_kid = _key_id(new_material)
        rotation_details["credential_source"] = credential_source
        rotation_details["model_call_verification"] = (
            "real_MODEL_API_KEY" if rt.model_ready else "blocked (no model credentials; canary only for encryption)"
        )
        rotation_details.setdefault("upstream_model_call", False)
        emit(
            "S4-01", "pass" if rotation_ok else "fail",
            summary=(
                f"真实 keyctl rotate --apply 完成：{rotation_details.get('old_key_id')} → "
                f"{rotation_details.get('new_key_id')}；密文已更换、历史密钥追加、解密还原原值"
                if rotation_ok else "密钥轮换/密文/历史/解密校验未全部通过"
            ),
            details=rotation_details,
            model=channel_model if rt.model_ready else None,
            latency_ms=rotation_details.get("keyctl_elapsed_ms"),
        )

        try:
            rt.start_gateway(gw)
            restarted = True
        except Exception as exc:  # noqa: BLE001
            restarted = False
            rt.log_gateway_failure(gw, exc)
            emit(
                "S4-04", "fail",
                summary="轮换后隔离网关重启失败，无法验证旧租户/通道继续可用",
                details={
                    "reason_code": "gateway_restart_failed",
                    "error_kind": getattr(exc, "kind", type(exc).__name__),
                },
            )
            if rt.model_ready and "S4-03" not in emitted:
                emit(
                    "S4-03", "fail",
                    summary="轮换后网关未重启，真实模型调用无法验证",
                    details={"reason_code": "gateway_restart_failed"},
                    model=channel_model,
                )
        if restarted:
            if rt.model_ready and "S4-03" not in emitted:
                try:
                    _model_call_record(
                        rt,
                        rid="S4-03", check=S4_CHECKS["S4-03"], scenario="4",
                        subscenario="key_rotation",
                        gw=gw, tenant_key=tenant_key, model_name=channel_model,
                        prompt="请用一句话说明什么是密文。",
                        stream=False, cost_input=cost_input, cost_output=cost_output,
                    )
                    emitted.add("S4-03")
                except Exception as exc:  # noqa: BLE001
                    emitted.add("S4-03")
                    emit(
                        "S4-03", "fail",
                        summary="轮换后真实模型调用异常",
                        details={"reason_code": "model_request_exception", "error_type": type(exc).__name__},
                        model=channel_model,
                    )
            health_res = lv.http_call("GET", gw.base + "/health", timeout=15.0)
            health = health_res.json if isinstance(health_res.json, dict) else {}
            health_kid = str((health.get("security") or {}).get("key_id") or "")
            models_res = lv.http_call(
                "GET",
                gw.base + "/v1/models",
                headers={"Authorization": f"Bearer {tenant_key}"},
                timeout=30.0,
            )
            auth_checks = {
                "gateway_health_200": health_res.status == 200,
                "health_key_id_matches_new_master_key": bool(new_kid) and health_kid == new_kid,
                "tenant_request_http_200_with_same_key": models_res.status == 200,
                "models_payload_present": isinstance(models_res.json, (dict, list)),
            }
            auth_ok = all(auth_checks.values())
            emit(
                "S4-04", "pass" if auth_ok else "fail",
                summary=(
                    "轮换并重启后 /health 报告新 key_id，旧租户 Key 仍可认证访问 /v1/models"
                    if auth_ok else "轮换后服务认证/密钥版本校验未通过"
                ),
                details={
                    "checks": auth_checks,
                    "health_key_id": health_kid,
                    "expected_new_key_id": new_kid,
                    "models_http_status": models_res.status,
                    "evidence_kind": "real gateway restart + old tenant credential after rekey",
                    "upstream_model_call": False,
                },
                http_status=models_res.status,
            )

        fill_missing()
    finally:
        gw.stop()
        for rid in S4_CHECKS:
            if rid not in emitted:
                rt.add(
                    rid, "4", S4_CHECKS[rid], "not_verified",
                    summary="未执行（场景 4 密钥轮换提前结束）",
                    details={"reason_code": "not_executed"},
                    subscenario="key_rotation",
                )


# ----------------------------------------------------------------------
# Scenario 4b: two real gateway processes sharing one real Redis
# ----------------------------------------------------------------------
def _redis_call_error(res: lv.HttpResult) -> tuple[str, str]:
    return _gateway_error(res)


def _audit_rows_from_temp_db(
    db_path: Path, tenant_id: Optional[str] = None
) -> list[dict[str, Any]]:
    """Read only audit request ids/status from the isolated run DB (no raw errors)."""
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(str(db_path), timeout=20)
    except sqlite3.Error:
        return rows
    try:
        if tenant_id:
            cursor = conn.execute(
                "SELECT request_id, status_code, path FROM audit_logs WHERE tenant_id=?",
                (tenant_id,),
            )
        else:
            cursor = conn.execute("SELECT request_id, status_code, path FROM audit_logs")
        for row in cursor.fetchall():
            rows.append({
                "request_id": str(row[0] or ""),
                "status_code": int(row[1] or 0),
                "path": str(row[2] or ""),
            })
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return rows


def run_redis(rt: Runtime) -> None:
    emitted: set[str] = set()

    def emit(rid: str, verdict: str, **kwargs: Any) -> None:
        emitted.add(rid)
        kwargs.setdefault("model", None)
        kwargs.setdefault("subscenario", "redis_multi_replica")
        rt.add(rid, "4", S4R_CHECKS.get(rid, "setup_failure"), verdict, **kwargs)

    def fill_missing(reason: str = "未执行（前序步骤异常或依赖未满足）") -> None:
        for rid in S4R_CHECKS:
            if rid not in emitted:
                emit(
                    rid, "not_verified",
                    summary=reason,
                    details={"reason_code": "not_executed"},
                )

    def all_blocked(reason_code: str, summary: str, extra: Optional[dict[str, Any]] = None) -> None:
        for rid in S4R_CHECKS:
            if rid not in emitted:
                emit(
                    rid, "blocked",
                    summary=summary,
                    details={"reason_code": reason_code, **(extra or {})},
                )

    if not rt.redis_configured:
        all_blocked(
            "redis_not_configured",
            "未设置 REDIS_URL，真实多副本 Redis 检查 blocked（未安装/未启动 Redis）",
        )
        return
    try:
        import redis as redis_module  # type: ignore[import-not-found]
    except ImportError:
        all_blocked(
            "redis_client_missing",
            "运行环境缺少 redis Python 客户端，真实 Redis 多副本检查 blocked",
        )
        return

    client: Any = None
    try:
        client = redis_module.Redis.from_url(
            rt.redis_url, socket_connect_timeout=3, socket_timeout=3, decode_responses=True
        )
        pong = bool(client.ping())
        preexisting = bool(client.exists("gwrl:global"))
    except Exception as exc:  # noqa: BLE001
        rt.facts["redis_reachable"] = False
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        all_blocked(
            "redis_unreachable",
            f"真实 Redis 连接失败（{type(exc).__name__}），多副本检查 blocked",
            {"error_type": type(exc).__name__},
        )
        return

    rt.facts["redis_reachable"] = True
    rt.facts["redis_global_key_pre_existing"] = preexisting
    emit(
        "S4R-01", "pass",
        summary=(
            "真实 Redis PING 成功；全局限流键开始前不存在"
            if not preexisting else "真实 Redis PING 成功；全局限流键开始前已存在"
        ),
        details={
            "ping": pong is True,
            "global_rate_limit_key_pre_existing": preexisting,
            "namespace_policy": "仅使用并清理本次运行自建的 gwrl:global 与 audit:chain:<本次 request_id> 键",
            "redis_client": "redis-py",
            "upstream_model_call": False,
        },
    )
    if not rt.model_ready:
        emit(
            "S4R-05", "blocked",
            summary="缺少 MODEL_API_KEY / MODEL_BASE_URL，多副本配额 token 增长 blocked",
            details={"reason_code": "model_credentials_missing"},
        )

    cleanup_rids: list[str] = []
    rate_limit_possible = True
    if preexisting:
        for _ in range(3):
            time.sleep(1.2)
            try:
                if not bool(client.exists("gwrl:global")):
                    rate_limit_possible = True
                    break
            except Exception:  # noqa: BLE001
                break
        else:
            rate_limit_possible = False
        if not rate_limit_possible:
            emit(
                "S4R-02", "blocked",
                summary="Redis 中已存在 gwrl:global 且未在等待内过期；为避免干扰现有部署未执行共享限流测试",
                details={
                    "reason_code": "redis_global_key_in_use",
                    "global_rate_limit_key_pre_existing": True,
                },
            )
    env = rt.make_env("gw-redis")
    cleanup_attempted = False
    cleanup_ok = False
    may_delete_global = False
    try:
        # ---------- Phase 1: quota state across two replicas ----------
        a = rt.new_gateway(
            env, "redis-quota-a", allow_hosts=rt.model_host, redis_url=rt.redis_url,
            extra_env={"GLOBAL_RATE_LIMIT": "0", "DIST_WINDOW_MS": "60000"},
        )
        b = rt.new_gateway(
            env, "redis-quota-b", allow_hosts=rt.model_host, redis_url=rt.redis_url,
            extra_env={"GLOBAL_RATE_LIMIT": "0", "DIST_WINDOW_MS": "60000"},
        )
        phase1_started = False
        try:
            rt.start_gateway(a)
            rt.start_gateway(b)
            phase1_started = True
        except Exception as exc:  # noqa: BLE001
            rt.log_gateway_failure(a, exc)
            emit(
                "S4R-00", "fail",
                summary="多副本配额阶段两个隔离网关启动失败",
                details={
                    "reason_code": "gateway_setup_failed",
                    "error_kind": getattr(exc, "kind", type(exc).__name__),
                },
            )
        if phase1_started:
            try:
                qtenant = _create_tenant(
                    rt, a, "live-verify-redis-quota", quota_limit=1_000_000, rate_limit=600
                )
                qkey = str(qtenant["api_key"])
                qid = str(qtenant["id"])
                model_channel_ok = False
                real_usage: Optional[tuple[int, int]] = None
                real_audit: Optional[dict[str, Any]] = None
                real_call_res: Optional[lv.HttpResult] = None
                if rt.model_ready:
                    try:
                        _create_channel(
                            rt, a,
                            name="live-verify-redis-model",
                            provider=str(rt.model["provider"]),
                            model=str(rt.model["model"]),
                            base_url=str(rt.model["base_url"]),
                            api_key=str(rt.model["api_key"]),
                            cost_input=float(rt.model["cost_input"]),
                            cost_output=float(rt.model["cost_output"]),
                        )
                        model_channel_ok = True
                    except SetupError as exc:
                        emit(
                            "S4R-05", "fail",
                            summary="多副本配额阶段真实模型通道创建失败",
                            details={"reason_code": "setup_failed", **exc.details()},
                            http_status=exc.status,
                        )
                    if model_channel_ok:
                        try:
                            payload = _chat_payload(
                                str(rt.model["model"]),
                                "请用一句话说明什么是跨副本配额。",
                                max_tokens=16, temperature=0.7,
                            )
                            real_call_res, _raw = _chat_non_stream(
                                a, qkey, payload, timeout=rt.model_timeout
                            )
                            real_rid = real_call_res.header("X-Request-Id")
                            if real_rid:
                                cleanup_rids.append(real_rid)
                            body = real_call_res.json if isinstance(real_call_res.json, dict) else {}
                            real_usage = _usage_tuple(body.get("usage"))
                            real_audit, real_details = _audit_billing_checks(
                                a, real_rid, real_usage,
                                float(rt.model["cost_input"]), float(rt.model["cost_output"]),
                                real_call_res.header("X-Gateway-Cost"),
                            )
                            qa = _get_tenant(a, qid) or {}
                            qb = _get_tenant(b, qid) or {}
                            expected_growth = (real_usage[0] + real_usage[1]) if real_usage else None
                            growth_checks = dict(real_details.get("checks") or {})
                            growth_checks.update({
                                "http_status_200": real_call_res.status == 200,
                                "quota_used_a_equals_quota_used_b": (
                                    qa.get("quota_used") == qb.get("quota_used")
                                    and qa.get("quota_used") is not None
                                ),
                                "quota_growth_matches_usage_tokens": (
                                    expected_growth is not None
                                    and int(qa.get("quota_used") or 0) == expected_growth
                                ),
                            })
                            growth_ok = all(growth_checks.values())
                            emit(
                                "S4R-05", "pass" if growth_ok else "fail",
                                summary=(
                                    f"真实模型调用使共享 DB 配额按 tokens 增长，两个副本读数一致（{qa.get('quota_used')}）"
                                    if growth_ok else "真实模型调用后的配额增长/副本一致性未通过"
                                ),
                                details={
                                    "checks": growth_checks,
                                    "request_id": real_rid,
                                    "quota_used_replica_a": qa.get("quota_used"),
                                    "quota_used_replica_b": qb.get("quota_used"),
                                    "quota_limit": qa.get("quota_limit"),
                                    "audit": real_audit,
                                    "evidence_kind": "real model call via replica A, quota read from shared SQLite by replicas A and B",
                                    "upstream_model_call": real_call_res.status == 200 and real_usage is not None,
                                },
                                model=str(rt.model["model"]),
                                prompt_tokens=real_usage[0] if real_usage else None,
                                completion_tokens=real_usage[1] if real_usage else None,
                                latency_ms=real_call_res.elapsed_ms,
                                amount=float(real_audit.get("cost") or 0.0) if real_audit else None,
                                http_status=real_call_res.status,
                            )
                        except Exception as exc:  # noqa: BLE001
                            emit(
                                "S4R-05", "fail",
                                summary="多副本配额阶段真实模型调用异常",
                                details={"reason_code": "model_request_exception", "error_type": type(exc).__name__},
                                model=str(rt.model["model"]),
                            )
                # Establish an exhausted quota in the shared DB.
                state_source = "real_model_growth"
                if rt.model_ready and "S4R-05" in emitted and any(
                    rec["id"] == "S4R-05" and rec["verdict"] == "pass" for rec in rt.records
                ):
                    current = _get_tenant(a, qid) or {}
                    target_limit = int(current.get("quota_used") or 0)
                    if target_limit <= 0:
                        target_limit = 1
                        state_source = "admin_set_fallback"
                else:
                    state_source = "admin_set_fallback"
                    target_limit = 555555
                if state_source == "admin_set_fallback":
                    _update_tenant(
                        rt, a, qid, {"quota_limit": target_limit, "quota_used": target_limit}
                    )
                else:
                    _update_tenant(rt, a, qid, {"quota_limit": target_limit})
                qa_state = _get_tenant(a, qid) or {}
                qb_state = _get_tenant(b, qid) or {}
                state_checks = {
                    "quota_readable_from_replica_a": bool(qa_state),
                    "quota_readable_from_replica_b": bool(qb_state),
                    "quota_limit_equal_on_both_replicas": (
                        qa_state.get("quota_limit") == qb_state.get("quota_limit")
                    ),
                    "quota_used_equal_on_both_replicas": (
                        qa_state.get("quota_used") == qb_state.get("quota_used")
                    ),
                    "quota_exhausted": (
                        int(qa_state.get("quota_limit") or 0) > 0
                        and int(qa_state.get("quota_used") or 0) >= int(qa_state.get("quota_limit") or 0)
                    ),
                }
                state_ok = all(state_checks.values())
                emit(
                    "S4R-03", "pass" if state_ok else "fail",
                    summary=(
                        f"租户配额在两个副本读取一致（limit={qa_state.get('quota_limit')}, used={qa_state.get('quota_used')}）；来源 {state_source}"
                        if state_ok else "两个副本读取的租户配额不一致或未能建立耗尽状态"
                    ),
                    details={
                        "checks": state_checks,
                        "state_source": state_source,
                        "quota_limit_replica_a": qa_state.get("quota_limit"),
                        "quota_used_replica_a": qa_state.get("quota_used"),
                        "quota_limit_replica_b": qb_state.get("quota_limit"),
                        "quota_used_replica_b": qb_state.get("quota_used"),
                        "evidence_kind": "real SQLite shared by two gateway processes; quota read via each replica admin API",
                        "upstream_model_call": False,
                    },
                    http_status=200 if state_ok else None,
                )
                # Send a request to replica B; quota guard must reject it before upstream.
                block_payload = _chat_payload(
                    "live-verify-quota-probe",
                    "请用一句话说明什么是配额隔离。",
                    max_tokens=16, temperature=0.0,
                )
                block_res, _ = _chat_non_stream(
                    b, qkey, block_payload, timeout=60.0
                )
                block_code, block_msg = _gateway_error(block_res)
                block_checks = {
                    "http_status_429": block_res.status == 429,
                    "error_code_quota_exceeded": block_code == "quota_exceeded",
                    "message_mentions_quota": "配额" in block_msg,
                    "quota_unchanged_after_reject": (
                        (_get_tenant(b, qid) or {}).get("quota_used") == qb_state.get("quota_used")
                    ),
                }
                block_ok = all(block_checks.values())
                emit(
                    "S4R-04", "pass" if block_ok else "fail",
                    summary=(
                        "配额耗尽状态由副本 A 写入/增长，副本 B 的真实请求被 429 quota_exceeded 拦截"
                        if block_ok else "副本 B 未在配额耗尽时返回真实 429 quota_exceeded"
                    ),
                    details={
                        "checks": block_checks,
                        "error_code": block_code,
                        "quota_limit": qb_state.get("quota_limit"),
                        "quota_used": qb_state.get("quota_used"),
                        "evidence_kind": "request to replica B rejected by quota guard before upstream",
                        "upstream_model_call": False,
                    },
                    prompt_tokens=0 if block_ok else None,
                    completion_tokens=0 if block_ok else None,
                    amount=0.0 if block_ok else None,
                    latency_ms=block_res.elapsed_ms,
                    http_status=block_res.status,
                )
            except SetupError as exc:
                emit(
                    "S4R-03", "fail",
                    summary="多副本配额租户/状态准备失败",
                    details={"reason_code": "quota_setup_failed", **exc.details()},
                    http_status=exc.status,
                )
                if "S4R-04" not in emitted:
                    emit(
                        "S4R-04", "not_verified",
                        summary="配额状态未就绪，未验证副本 B 的配额拦截",
                        details={"reason_code": "quota_precondition_failed"},
                    )
            except Exception as exc:  # noqa: BLE001
                emit(
                    "S4R-00", "fail",
                    summary="多副本配额阶段出现未预期异常",
                    details={"reason_code": "unexpected_exception", "error_type": type(exc).__name__},
                )
            finally:
                a.stop()
                b.stop()
        else:
            a.stop()
            b.stop()

        # ---------- Phase 2: shared Redis global rate limit across two processes ----------
        if rate_limit_possible and "S4R-02" not in emitted:
            try:
                global_absent = not bool(client.exists("gwrl:global"))
            except Exception as exc:  # noqa: BLE001
                global_absent = False
                emit(
                    "S4R-02", "fail",
                    summary="读取 Redis 全局限流键失败",
                    details={"reason_code": "redis_error", "error_type": type(exc).__name__},
                )
            if global_absent:
                may_delete_global = True
                ra = rt.new_gateway(
                    env, "redis-ratelimit-a", allow_hosts="", redis_url=rt.redis_url,
                    extra_env={"GLOBAL_RATE_LIMIT": "2", "DIST_WINDOW_MS": "60000"},
                )
                rb = rt.new_gateway(
                    env, "redis-ratelimit-b", allow_hosts="", redis_url=rt.redis_url,
                    extra_env={"GLOBAL_RATE_LIMIT": "2", "DIST_WINDOW_MS": "60000"},
                )
                phase2_started = False
                try:
                    rt.start_gateway(ra)
                    rt.start_gateway(rb)
                    phase2_started = True
                except Exception as exc:  # noqa: BLE001
                    rt.log_gateway_failure(ra if ra.proc else rb, exc)
                    emit(
                        "S4R-02", "fail",
                        summary="共享限流阶段两个隔离网关启动失败",
                        details={
                            "reason_code": "gateway_setup_failed",
                            "error_kind": getattr(exc, "kind", type(exc).__name__),
                        },
                    )
                if phase2_started:
                    try:
                        rtenant = _create_tenant(
                            rt, ra, "live-verify-redis-ratelimit", quota_limit=1_000_000, rate_limit=600
                        )
                        rkey = str(rtenant["api_key"])
                        _create_channel(
                            rt, ra,
                            name="redis-ratelimit-sentinel",
                            provider="openai",
                            model="live-verify-limit-sentinel",
                            base_url="http://127.0.0.1:9/v1",
                            api_key="sk-lv-sentinel-" + secrets.token_hex(8),
                            cost_input=0.0,
                            cost_output=0.0,
                        )

                        def sentinel_request(gw: lv.GatewayInstance, suffix: str) -> lv.HttpResult:
                            payload = _chat_payload(
                                "live-verify-limit-sentinel",
                                f"live-verify cross-process rate limit probe {suffix}",
                                max_tokens=8, temperature=0.7,
                            )
                            res, _raw = _chat_non_stream(gw, rkey, payload, timeout=60.0)
                            return res

                        first = sentinel_request(ra, "one")
                        first_rid = first.header("X-Request-Id")
                        if first_rid:
                            cleanup_rids.append(first_rid)
                        first_code, _ = _redis_call_error(first)
                        second = sentinel_request(rb, "two")
                        second_rid = second.header("X-Request-Id")
                        if second_rid:
                            cleanup_rids.append(second_rid)
                        second_code, _ = _redis_call_error(second)
                        # The response header on a failed request is a middleware fallback id,
                        # not the internal audit request id. Read the real ids from the temp DB.
                        audit_rows_for_tenant = _audit_rows_from_temp_db(
                            env.db_path, str(rtenant["id"])
                        )
                        internal_ids = [
                            row["request_id"] for row in audit_rows_for_tenant
                            if row.get("request_id")
                        ]
                        for rid in internal_ids:
                            if rid not in cleanup_rids:
                                cleanup_rids.append(rid)
                        try:
                            counter_after_two = int(client.zcard("gwrl:global"))
                        except Exception:  # noqa: BLE001
                            counter_after_two = -1
                        third = sentinel_request(ra, "three")
                        third_code, third_msg = _redis_call_error(third)
                        fourth = sentinel_request(rb, "four")
                        fourth_code, fourth_msg = _redis_call_error(fourth)
                        audit_keys_present = {}
                        for rid in internal_ids:
                            try:
                                audit_keys_present[rid] = bool(
                                    client.exists(f"audit:chain:{rid}")
                                )
                            except Exception:  # noqa: BLE001
                                audit_keys_present[rid] = False
                        checks = {
                            "first_process_request_admitted": (
                                first.status != 429 or first_code != "rate_limited"
                            ),
                            "second_process_request_admitted": (
                                second.status != 429 or second_code != "rate_limited"
                            ),
                            "redis_counter_equals_2_after_admitted": counter_after_two == 2,
                            "same_process_a_third_request_429": (
                                third.status == 429 and third_code == "rate_limited"
                            ),
                            "other_process_b_fourth_request_429": (
                                fourth.status == 429 and fourth_code == "rate_limited"
                            ),
                            "third_message_is_global_limit": "全局限流" in third_msg,
                            "fourth_message_is_global_limit": "全局限流" in fourth_msg,
                            "two_upstream_failure_audit_rows_for_tenant": (
                                len(audit_rows_for_tenant) == 2
                                and all(
                                    row.get("status_code") == 403
                                    for row in audit_rows_for_tenant
                                )
                            ),
                            "both_processes_wrote_audit_chain_to_redis": (
                                len(internal_ids) == 2
                                and len(audit_keys_present) == 2
                                and all(audit_keys_present.values())
                            ),
                        }
                        rate_ok = all(checks.values())
                        emit(
                            "S4R-02", "pass" if rate_ok else "fail",
                            summary=(
                                "两个隔离进程真实共享 Redis 限流：前 2 请求跨进程放行（均到上游失败前层），"
                                "A 第 3、B 第 4 请求均被真实 429 全局限流"
                                if rate_ok else "跨进程 Redis 限流共享未通过全部观察项"
                            ),
                            details={
                                "checks": checks,
                                "admitted_request_statuses": [
                                    first.status, second.status
                                ],
                                "admitted_request_error_codes": [first_code, second_code],
                                "third_request_status": third.status,
                                "third_request_error_code": third_code,
                                "fourth_request_status": fourth.status,
                                "fourth_request_error_code": fourth_code,
                                "redis_global_counter_after_two_admitted": counter_after_two,
                                "audit_rows_for_tenant_count": len(audit_rows_for_tenant),
                                "audit_chain_keys_present_in_redis": audit_keys_present,
                                "global_limit_config": 2,
                                "window_ms": 60000,
                                "sentinel_channel": "loopback literal not allowlisted; SSRF blocks before connect; no model call",
                                "evidence_kind": "two real gateway processes + one real Redis + real 429 at cross-process limit",
                                "upstream_model_call": False,
                            },
                            prompt_tokens=0 if rate_ok else None,
                            completion_tokens=0 if rate_ok else None,
                            amount=0.0 if rate_ok else None,
                            http_status=third.status if third.status else None,
                        )
                    except SetupError as exc:
                        emit(
                            "S4R-02", "fail",
                            summary="共享限流阶段租户/哨兵通道准备失败",
                            details={"reason_code": "setup_failed", **exc.details()},
                            http_status=exc.status,
                        )
                    except Exception as exc:  # noqa: BLE001
                        emit(
                            "S4R-02", "fail",
                            summary="共享限流阶段出现未预期异常",
                            details={"reason_code": "unexpected_exception", "error_type": type(exc).__name__},
                        )
                    finally:
                        ra.stop()
                        rb.stop()
                else:
                    ra.stop()
                    rb.stop()
            elif "S4R-02" not in emitted:
                emit(
                    "S4R-02", "blocked",
                    summary="Redis 全局限流键在第二阶段开始前已被占用，未执行共享限流测试",
                    details={"reason_code": "redis_global_key_in_use"},
                )
        fill_missing()
    finally:
        rt.close_all()
        if client is not None:
            cleanup_attempted = True
            # The temp DB is ours; every audit row there belongs to this run. Use the real
            # internal request ids (not the middleware fallback header) for chain-key cleanup.
            for row in _audit_rows_from_temp_db(env.db_path):
                rid = row.get("request_id")
                if rid and rid not in cleanup_rids:
                    cleanup_rids.append(rid)
            cleanup_ok = True
            keys_to_delete: list[str] = []
            for rid in cleanup_rids:
                if rid:
                    keys_to_delete.append(f"audit:chain:{rid}")
            if may_delete_global:
                keys_to_delete.append("gwrl:global")
            try:
                if keys_to_delete:
                    client.delete(*keys_to_delete)
                leftover = [
                    key for key in keys_to_delete
                    if bool(client.exists(key))
                ]
                cleanup_ok = not leftover and (not may_delete_global or not bool(client.exists("gwrl:global")))
            except Exception:  # noqa: BLE001
                cleanup_ok = False
            rt.facts["redis_cleanup_ok"] = cleanup_ok
            if not cleanup_ok:
                print(
                    "[live-verify] WARNING: Redis cleanup of live-verify keys did not fully succeed; "
                    "run keys are namespaced by this run's request ids and gwrl:global.",
                    file=sys.stderr,
                    flush=True,
                )
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        rt.facts["redis_cleanup_attempted"] = cleanup_attempted
        for rid in S4R_CHECKS:
            if rid not in emitted:
                rt.add(
                    rid, "4", S4R_CHECKS[rid], "not_verified",
                    summary="未执行（场景 4 多副本 Redis 检查提前结束）",
                    details={"reason_code": "not_executed"},
                    subscenario="redis_multi_replica",
                )


# ----------------------------------------------------------------------
# Scenario 5: implementation lives in scripts/live_verify_s5.py
# ----------------------------------------------------------------------
# Bind the shared helpers defined above, then re-export the S5 functions so the
# report builder, CLI and tests can access them as live_verify attributes.
_live_verify_s5.bind(globals())
globals().update(
    {
        _k: _v
        for _k, _v in vars(_live_verify_s5).items()
        if _k == "run_s5" or _k.startswith("S5_") or _k.startswith("_s5_")
    }
)



# ----------------------------------------------------------------------
# Report building and Markdown rendering
# ----------------------------------------------------------------------
SCENARIO_TITLES = {
    "0": "运行级",
    "1": "场景 1 · 真实模型通道",
    "2": "场景 2 · 真实 MCP 与工具治理",
    "3": "场景 3 · 真实 DNS / 网络 SSRF 防护",
    "4": "场景 4 · 真实密钥轮换、真实库、多副本 Redis",
    "5": "场景 5 · 真实模型端到端安全与旁路回归",
}
_SCENARIO_SORT = {"0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5}


def _sorted_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        records,
        key=lambda rec: (
            _SCENARIO_SORT.get(str(rec.get("scenario")), 9),
            str(rec.get("id") or ""),
            str(rec.get("timestamp") or ""),
        ),
    )


def _counts(records: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"pass": 0, "fail": 0, "blocked": 0, "not_verified": 0, "total": 0}
    for rec in records:
        verdict = str(rec.get("verdict") or "")
        if verdict in counts:
            counts[verdict] += 1
        counts["total"] += 1
    return counts


def _group_verdict(verdicts: list[str]) -> str:
    if not verdicts:
        return "not_run"
    if "fail" in verdicts:
        return "fail"
    if "pass" in verdicts and ("blocked" in verdicts or "not_verified" in verdicts):
        return "partial"
    if "blocked" in verdicts:
        return "blocked"
    if "not_verified" in verdicts:
        return "not_verified"
    return "pass"


def _compute_exit_code(
    counts: dict[str, int], skipped: list[str], strict: bool
) -> int:
    if counts["total"] == 0:
        return 1
    if counts["fail"] > 0:
        return 1
    if strict and (counts["blocked"] > 0 or counts["not_verified"] > 0 or bool(skipped)):
        return 1
    return 0


def _ollama_host_class(rt: Runtime) -> str:
    if not rt.ollama_base:
        return "unset"
    classes, error = lv.url_host_classes(rt.ollama_base)
    if classes:
        return lv.target_class(classes)
    return "unresolved" if error else "unknown"


def _environment(rt: Runtime) -> dict[str, Any]:
    m = rt.model
    notes = [
        "L1 只记录真实运行；blocked / not_verified 不计为通过；L0 离线测试未在本脚本内运行，也不作为验收证据。",
        "网关计费公式为 prompt_tokens/1000*cost_input + completion_tokens/1000*cost_output（见 gateway/monitor/billing.py）；"
        "报告中的 cost_input / cost_output 单位为「金额/1000 tokens」，成本核对容差为 2e-6。",
        "场景 1 的隔离网关显式关闭语义缓存，仅保留精确响应缓存；真实上游调用数 = 6 非流式 + 1 流式 + 缓存首问 + 幂等首调 + 配额首调 = 10。",
        "302 重定向测试（S3-05/S3-06）要求重定向目标被 SSRF 校验拒绝或未被跟随，且 loopback 监听器 0 次触达；S3-05 依赖公网 httpbin，失败时按 blocked 记录真实原因。",
        "S3-07 的本地监听器仅用于证明 SSRF_ALLOW_HOSTS 控制面放行，不是模型，也不是 Ollama；Ollama 证据只来自 S3-08 的真实 Ollama 检测与调用。",
        "场景 2 的官方 filesystem / fetch 主证据为 S2-01..S2-08、S2-14、S2-15（经真实 stdio 与网关）；"
        "S2-09/S2-10 是内置 write_text_file 的真实审批/diff 证据（已标注内置工具，不是官方 MCP 主判据）；"
        "S2-11/S2-12 使用本地受控篡改夹具 tamper_mcp.py（已标注非官方服务，仅用于描述变更被拒子项）。",
        "场景 5（S5-01..S5-04）是 2026-12 新发现旁路/隔离问题的真实模型端到端回归：每个子场景使用独立隔离网关进程与独立临时 SQLite；"
        "全部记录都基于真实 HTTP 请求、真实网关子进程、真实模型通道与真实文件，S5 额外依赖真实模型凭据。",
        "S5-01/S5-02 在 classified 模式下显式设置 CLASSIFIED_BLOCK_EXTERNAL=False：任务书要求用公网真实模型做低密级对照与 Agent 工具调用；"
        "secret 请求被拒原因由通道 max_level=public 的密级准入给出（审计 error_message 含 classified_denied: level=secret 与“可承载密级不足”）。",
        "S5-02 使用内置 write_text_file（隔离租户工作区真实文件；不是官方 filesystem MCP，官方写工具审批/真实写入证据见 S2-14/S2-15）；"
        "待确认请求由真实模型经 /v1/agents/run 触发，两名独立管理员（/admin/users 创建）批准后由 /v1/tools/confirm 确认执行，"
        "工单 used_at 非空即已核销；本场景未使用 confirm_tokens 让 Agent 环二次进入，不声称验证该路径。",
        "S5-03 的“同一幂等键只执行一次上游”由网关审计非缓存行数=1、/admin/billing 非缓存 calls 增量=1、"
        "租户 quota_used 增量=响应 usage 之和、以及并发重放 X-Gateway-Cache=idempotent 且响应体一致共同证明；"
        "未读取模型供应商侧账单或计数器，供应商实际扣费/发票不在 L1 验证范围。",
        "S5-04 仅在专用网关开启语义缓存（SEMANTIC_CACHE_ENABLED=True，内置 n-gram 特征向量，未配置外部嵌入服务）；"
        "同订单号近似改写作为阳性对照（应命中语义缓存），不同订单号相似问句必须真实调用上游（审计非缓存且 tokens>0、X-Gateway-Cache=miss）。",
        "所有临时 master key、管理员 Key、租户 Key、SQLite 与备份均在临时 run 目录；运行结束默认清理，报告不含这些路径或密钥。",
    ]
    if rt.integrity.get("exists") and rt.integrity.get("matches") is False:
        notes.append(
            "gateway/security/baseline.json 与当前核心文件不一致；MIT 版完整性检查仅在启动时告警，"
            "不会阻断请求或退出。"
            "本脚本不修改 baseline.json，请在最终代码稳定后刷新基线再重跑。"
        )
    if rt.skipped_groups:
        notes.append(
            "本次为 --only 部分运行，跳过组：" + ",".join(rt.skipped_groups)
            + "；不可作为全部场景完整的 L1 验收结论。"
        )
    if rt.redis_configured and rt.facts.get("redis_cleanup_ok") is False:
        notes.append("Redis 清理未完全成功；请检查 gwrl:global 与本次 request_id 对应的 audit:chain 键。")
    return {
        "layer": "L1",
        "live": True,
        "mock_used": False,
        "monkeypatch_used": False,
        "script": "scripts/live_verify.py",
        "python": platform.python_version(),
        "platform": platform.system(),
        "gateway_version": rt.observed_version,
        "gateway_version_from_file": rt.file_version,
        "commit": rt.commit,
        "commit_source": rt.commit_source,
        "integrity_baseline": rt.integrity,
        "selected_groups": rt.selected_groups,
        "skipped_groups": rt.skipped_groups,
        "model": {
            "configured": rt.model_ready,
            "missing_env": m.get("missing"),
            "invalid_env": m.get("invalid"),
            "provider": m.get("provider"),
            "provider_source": m.get("provider_source"),
            "model": m.get("model"),
            "model_source": m.get("model_source"),
            "base_url_class": m.get("host_class"),
            "host_classes": m.get("host_classes"),
            "host_resolve_error": m.get("host_resolve_error"),
            "cost_input": m.get("cost_input"),
            "cost_output": m.get("cost_output"),
            "cost_input_source": m.get("cost_input_source"),
            "cost_output_source": m.get("cost_output_source"),
            "price_unit": PRICE_UNIT,
            "cost_formula": COST_FORMULA,
        },
        "mcp": {
            "npx_available": bool(rt.npx_resolved),
            "npx_command_label": rt.npx_label,
            "uvx_available": bool(rt.uvx_resolved),
            "uvx_command_label": rt.uvx_label,
            "timeout_seconds": rt.mcp_timeout,
            "model_driven_tool_call_enabled": rt.model_tool_call,
            "official_servers": [
                "@modelcontextprotocol/server-filesystem via npx",
                "mcp-server-fetch via uvx",
            ],
            "tamper_fixture": "scripts/live_verify_fixtures/tamper_mcp.py (controlled real stdio process)",
        },
        "redis": {
            "configured": rt.redis_configured,
            "reachable": rt.facts.get("redis_reachable"),
            "global_limit_key_pre_existing": rt.facts.get("redis_global_key_pre_existing"),
            "cleanup_attempted": rt.facts.get("redis_cleanup_attempted"),
            "cleanup_ok": rt.facts.get("redis_cleanup_ok"),
            "url_in_report": False,
        },
        "ollama": {
            "configured": bool(rt.ollama_base),
            "base_url_class": _ollama_host_class(rt),
            "detected": rt.facts.get("ollama_detected"),
            "model": rt.facts.get("ollama_model"),
        },
        "isolation": {
            "real_gateway_subprocess": True,
            "temporary_sqlite_per_scenario": True,
            "temporary_master_key_files": True,
            "temporary_admin_keys": True,
            "real_user_gateway_db_touched": False,
            "real_user_master_key_touched": False,
            "gateway_dev_bypass_set": False,
            "semantic_cache_disabled_by_default": True,
            "semantic_cache_enabled_in": ["5 (S5-04 only)"],
            "classified_mode_used_in": ["5 (S5-01, S5-02)"],
            "http_redirects_followed_by_verify_script": False,
            "model_host_allowlisted": bool(rt.model_host),
            "run_dir_removed": rt.facts.get("run_dir_removed"),
            "run_dir_kept": rt.facts.get("run_dir_kept"),
        },
        "notes": notes,
    }


def _issue_items(records: list[dict[str, Any]], verdict: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for rec in records:
        if rec.get("verdict") != verdict:
            continue
        details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
        items.append({
            "id": rec.get("id"),
            "scenario": rec.get("scenario"),
            "check": rec.get("check"),
            "reason_code": details.get("reason_code") or "",
            "reason": details.get("summary") or details.get("reason") or "",
        })
    return items


def build_report(
    rt: Runtime,
    *,
    strict: bool,
    exit_code: int,
) -> dict[str, Any]:
    records = _sorted_records(rt.records)
    counts = _counts(records)
    scenario_verdicts: dict[str, str] = {}
    scenario_counts: dict[str, dict[str, int]] = {}
    for scenario in SCENARIO_ORDER:
        subset = [rec for rec in records if str(rec.get("scenario")) == scenario]
        scenario_verdicts[scenario] = _group_verdict(
            [str(rec.get("verdict")) for rec in subset]
        )
        scenario_counts[scenario] = _counts(subset)
    skipped = [
        {"group": group, "reason": "not selected by --only"}
        for group in rt.skipped_groups
    ]
    if counts["fail"] > 0:
        overall = "fail"
    elif counts["total"] == 0:
        overall = "not_run"
    elif counts["blocked"] > 0 or counts["not_verified"] > 0 or skipped:
        overall = "partial"
    else:
        overall = "pass"
    s1_upstream = sum(
        1 for rec in records
        if rec.get("scenario") == "1"
        and isinstance(rec.get("details"), dict)
        and rec["details"].get("upstream_model_call") is True
    )
    all_upstream_records = sum(
        1 for rec in records
        if isinstance(rec.get("details"), dict)
        and rec["details"].get("upstream_model_call") is True
    )
    s5_upstream_calls = sum(
        int(rec["details"].get("upstream_model_call_count") or 0)
        for rec in records
        if rec.get("scenario") == "5"
        and isinstance(rec.get("details"), dict)
    )
    summary = {
        "overall_verdict": overall,
        "counts": counts,
        "scenario_verdicts": scenario_verdicts,
        "scenario_counts": scenario_counts,
        "selected_groups": rt.selected_groups,
        "skipped_groups": rt.skipped_groups,
        "strict": bool(strict),
        "exit_code": exit_code,
        "exit_policy": (
            "strict: fail/blocked/not_verified/skipped => nonzero; default: only fail => nonzero"
            if strict else "default: only fail => nonzero (use --strict to make blocked/not_verified count)"
        ),
        "s1_real_upstream_model_calls": s1_upstream,
        "records_with_upstream_model_call": all_upstream_records,
        "s5_real_upstream_model_calls": s5_upstream_calls,
        "s5_checks": dict(S5_CHECKS),
        "price_unit": PRICE_UNIT,
        "cost_formula": COST_FORMULA,
        "cost_tolerance": COST_TOL,
    }
    generated_at = lv.utf8_now()
    report: dict[str, Any] = {
        "schema_version": 1,
        "layer": "L1",
        "title": "AI MCP Gateway L1 真实验收报告",
        "timestamp": generated_at,
        "generated_at": generated_at,
        "commit": rt.commit,
        "git": {"commit": rt.commit, "source": rt.commit_source},
        "gateway_version": rt.observed_version,
        "environment": _environment(rt),
        "summary": summary,
        "records": records,
        "blocked": _issue_items(records, "blocked"),
        "not_verified": _issue_items(records, "not_verified"),
        "failures": _issue_items(records, "fail"),
        "skipped": skipped,
        "unverified": list(UNVERIFIED_SCOPE),
        "redaction": {
            "known_secret_values_checked": rt.redactor.secret_count,
            "secrets_source": "environment variables or generated into temporary run dir",
            "raw_urls_or_ip_addresses_in_report": False,
            "raw_ciphertext_in_report": False,
            "leak_scan_passed": True,
        },
    }
    return report


def _md_cell(value: Any, *, limit: int = 240) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _markdown(report: dict[str, Any]) -> str:
    env = report["environment"]
    counts = report["summary"]["counts"]
    lines: list[str] = []
    lines.append("# AI MCP Gateway L1 真实验收报告")
    lines.append("")
    lines.append(f"- 生成时间（UTC）：`{report['generated_at']}`")
    lines.append(f"- Git commit：`{report['commit']}`（source: {env['commit_source']}）")
    lines.append(f"- Gateway 版本：`{report['gateway_version']}`")
    lines.append(
        "- 判定口径：**L1 只记录真实运行**；`blocked` / `not_verified` 不计为通过；"
        "L0 离线测试不是本报告证据。"
    )
    lines.append(
        f"- 总体：**{report['summary']['overall_verdict']}**；"
        f"pass={counts['pass']}，fail={counts['fail']}，blocked={counts['blocked']}，"
        f"not_verified={counts['not_verified']}，total={counts['total']}；"
        f"退出码={report['summary']['exit_code']}（strict={str(report['summary']['strict']).lower()}）"
    )
    if report["skipped"]:
        lines.append(
            "- 本次为部分运行，跳过组："
            + "、".join(item["group"] for item in report["skipped"])
        )
    lines.append("")
    lines.append("## 环境与前提")
    lines.append("")
    lines.append("| 项目 | 值 |")
    lines.append("|---|---|")
    lines.append(f"| Python / 平台 | {_md_cell(env['python'])} / {_md_cell(env['platform'])} |")
    model = env["model"]
    lines.append(
        "| 真实模型前置 | "
        f"configured={model['configured']}，provider={_md_cell(model['provider'])}，"
        f"model={_md_cell(model['model'])}，base_url_class={_md_cell(model['base_url_class'])} |"
    )
    lines.append(
        "| 模型单价（金额/1000 tokens） | "
        f"input={model['cost_input']}（{model['cost_input_source']}），"
        f"output={model['cost_output']}（{model['cost_output_source']}）；"
        f"容差={report['summary']['cost_tolerance']} |"
    )
    mcp = env["mcp"]
    lines.append(
        "| 官方 MCP 命令 | "
        f"npx available={mcp['npx_available']}（{_md_cell(mcp['npx_command_label'])}），"
        f"uvx available={mcp['uvx_available']}（{_md_cell(mcp['uvx_command_label'])}） |"
    )
    redis = env["redis"]
    lines.append(
        "| Redis | "
        f"configured={redis['configured']}，reachable={redis['reachable']}，"
        f"cleanup_ok={redis['cleanup_ok']} |"
    )
    ollama = env["ollama"]
    lines.append(
        "| Ollama | "
        f"configured={ollama['configured']}，detected={ollama['detected']}，"
        f"base_url_class={ollama['base_url_class']}，model={_md_cell(ollama['model'])} |"
    )
    integrity = env["integrity_baseline"]
    lines.append(
        "| 完整性基线（只读检查） | "
        f"exists={integrity.get('exists')}，matches={integrity.get('matches')}，"
        f"files={integrity.get('files')}，mismatched={integrity.get('mismatched_files')} |"
    )
    iso = env["isolation"]
    lines.append(
        "| 隔离 | "
        f"真实网关子进程={iso['real_gateway_subprocess']}，临时 SQLite={iso['temporary_sqlite_per_scenario']}，"
        f"临时 master key={iso['temporary_master_key_files']}，"
        f"真实用户 DB/密钥未触碰={not iso['real_user_gateway_db_touched'] and not iso['real_user_master_key_touched']}，"
        f"临时目录已清理={iso['run_dir_removed']} |"
    )
    lines.append("")
    lines.append("## 场景汇总")
    lines.append("")
    lines.append("| 场景 | 判定 | pass | fail | blocked | not_verified |")
    lines.append("|---|---|---|---|---|---|")
    for scenario in SCENARIO_ORDER:
        sc = report["summary"]["scenario_counts"].get(scenario, {})
        lines.append(
            f"| {SCENARIO_TITLES[scenario]} | {report['summary']['scenario_verdicts'].get(scenario, 'not_run')} | "
            f"{sc.get('pass', 0)} | {sc.get('fail', 0)} | {sc.get('blocked', 0)} | {sc.get('not_verified', 0)} |"
        )
    lines.append("")
    lines.append("## 真值记录")
    lines.append("")
    for scenario in ("0", *SCENARIO_ORDER):
        subset = [rec for rec in report["records"] if str(rec.get("scenario")) == scenario]
        if not subset:
            continue
        lines.append(f"### {SCENARIO_TITLES[scenario]}")
        lines.append("")
        lines.append("| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |")
        lines.append("|---|---|---|---|---|---|---|---|---|")
        for rec in subset:
            details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
            token_text = (
                f"{rec['prompt_tokens']}/{rec['completion_tokens']}"
                if rec.get("prompt_tokens") is not None or rec.get("completion_tokens") is not None
                else "—"
            )
            amount_text = f"{rec['amount']:.6f}" if rec.get("amount") is not None else "—"
            latency_text = f"{rec['latency_ms']:.1f}" if rec.get("latency_ms") is not None else "—"
            http_text = str(rec["http_status"]) if rec.get("http_status") is not None else "—"
            evidence = details.get("summary") or details.get("reason") or ""
            lines.append(
                "| "
                + " | ".join([
                    _md_cell(rec.get("id")),
                    _md_cell(rec.get("verdict")),
                    _md_cell(rec.get("check")),
                    _md_cell(rec.get("model") or "—"),
                    token_text,
                    amount_text,
                    latency_text,
                    http_text,
                    _md_cell(evidence, limit=260),
                ])
                + " |"
            )
        lines.append("")
    lines.append("## blocked（未验证：前置条件缺失）")
    lines.append("")
    if report["blocked"]:
        for item in report["blocked"]:
            lines.append(
                f"- **{item['id']}** `{item['check']}`：{_md_cell(item['reason'], limit=400)}"
                f"（reason_code={item['reason_code'] or '—'}）"
            )
    else:
        lines.append("- 无")
    lines.append("")
    lines.append("## not_verified（未验证：依赖失败或未产生真值）")
    lines.append("")
    if report["not_verified"]:
        for item in report["not_verified"]:
            lines.append(
                f"- **{item['id']}** `{item['check']}`：{_md_cell(item['reason'], limit=400)}"
                f"（reason_code={item['reason_code'] or '—'}）"
            )
    else:
        lines.append("- 无")
    lines.append("")
    if report["failures"]:
        lines.append("## failures")
        lines.append("")
        for item in report["failures"]:
            lines.append(
                f"- **{item['id']}** `{item['check']}`：{_md_cell(item['reason'], limit=400)}"
                f"（reason_code={item['reason_code'] or '—'}）"
            )
        lines.append("")
    lines.append("## 未验证范围（计划明确排除，不计为通过）")
    lines.append("")
    for item in report["unverified"]:
        lines.append(f"- **{item['item']}**：{_md_cell(item['reason'], limit=400)}")
    lines.append("")
    lines.append("## 说明")
    lines.append("")
    for note in env.get("notes") or []:
        lines.append(f"- {_md_cell(note, limit=600)}")
    lines.append("")
    lines.append(
        f"> 脱敏复核：扫描已知密钥值 {report['redaction']['known_secret_values_checked']} 个；"
        "报告不包含原始 API Key、管理员 Key、租户 Key、密文、完整 URL 或 IP 地址。"
    )
    lines.append("")
    return "\n".join(lines)


def _write_reports(rt: Runtime, report: dict[str, Any], report_dir: Path) -> tuple[Path, Path]:
    redacted = rt.redactor.redact_obj(report)
    json_text = json.dumps(redacted, ensure_ascii=False, indent=2) + "\n"
    md_text = _markdown(redacted)
    json_issues = rt.redactor.scan_text(json_text)
    md_issues = rt.redactor.scan_text(md_text)
    if json_issues or md_issues:
        raise RuntimeError(
            "report leak scan failed; refusing to write: "
            + ",".join(sorted(set(json_issues + md_issues)))
        )
    report_dir.mkdir(parents=True, exist_ok=True)
    json_path = report_dir / "live_verify_report.json"
    md_path = report_dir / "live_verify_report.md"
    for path, text in ((json_path, json_text), (md_path, md_text)):
        tmp_path = path.with_name(path.name + ".tmp")
        tmp_path.write_text(text, encoding="utf-8")
        tmp_path.replace(path)
    return json_path, md_path


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    epilog = """\
场景组（--only，逗号分隔，默认全部）:
  model     场景 1：真实模型通道（需要 MODEL_API_KEY + MODEL_BASE_URL）
  mcp       场景 2：官方 stdio MCP 经网关注册/调用；官方写工具审批（无 preview 时用真实前后哈希）；
            另列内置 write_text_file 审批/diff；tamper_mcp.py 仅作描述变更被拒的本地故障注入
  ssrf      场景 3：真实 DNS/网络 SSRF（localtest.me、nip.io、link-local、private、httpbin 302、白名单、Ollama）
  rotation  场景 4a：真实 master key 文件 + SQLite + keyctl rotate --apply
  redis     场景 4b：两个真实网关进程共享真实 Redis（需要 REDIS_URL；不安装 Redis）
  4         等价于 rotation,redis
  s5        场景 5：真实模型端到端安全/旁路回归（需要 MODEL_API_KEY + MODEL_BASE_URL）
            S5-01 classified 下 secret 非流/流式均 403 + public 低密级对照成功；
            S5-02 跨租户 confirm_token 拒绝 + 真模型 Agent 触发双人复核并真实写文件/核销工单；
            S5-03 10 并发同 Idempotency-Key 仅一次上游/计费 + 真实调用触达 token 配额后 429；
            S5-04 语义缓存开启时不同订单号的相似问句必须真实调用上游
  5         等价于 s5
  all       等价于全部组（含 s5）

环境变量（脚本只读取；不会写入报告/日志/文件，报告会脱敏）:
  MODEL_API_KEY, MODEL_BASE_URL, MODEL_NAME, MODEL_PROVIDER,
  MODEL_COST_INPUT, MODEL_COST_OUTPUT（默认 0.001/0.002，单位：金额/1000 tokens）,
  REDIS_URL, OLLAMA_BASE_URL, OLLAMA_MODEL,
  UVX_COMMAND（默认 uvx，可传绝对路径）, NPX_COMMAND（默认 npx，可传绝对路径）,
  LIVE_VERIFY_REPORT_DIR（默认 docs）,
  LIVE_VERIFY_MCP_TIMEOUT（默认 180 秒）, LIVE_VERIFY_MODEL_TIMEOUT（默认 180 秒）,
  LIVE_VERIFY_START_TIMEOUT（默认 75 秒）, LIVE_VERIFY_MODEL_TOOL_CALL（默认 1）,
  LIVE_VERIFY_KEEP_RUN_DIR（默认 0；设为 1 或使用 --keep-run-dir 保留临时目录）。

默认推导:
  MODEL_PROVIDER 未设置时：base_url 含 deepseek -> deepseek，否则 openai。
  MODEL_NAME 未设置时：base_url 含 deepseek -> deepseek-chat，否则 gpt-4o-mini。
  MODEL_COST_INPUT / MODEL_COST_OUTPUT 未设置时默认 0.001 / 0.002（金额/1000 tokens）。

退出码:
  默认：任一记录 fail -> 1，否则 0（blocked 不导致非零）。
  --strict：任一 fail/blocked/not_verified 或存在被 --only 跳过的场景组 -> 1。
  缺少模型凭据时场景 1 与场景 5 全为 blocked；--strict 下返回非零。

示例:
  # 先看用法
  python scripts/live_verify.py --help

  # 最终真实运行（凭据仅通过环境变量提供；结果写入 docs 并产生脱敏报告）
  python scripts/live_verify.py --strict

  # 无模型凭据时只验证 SSRF 与密钥轮换（不写 docs，便于自测）
  python scripts/live_verify.py --only ssrf,rotation --report-dir _work/live-verify-selftest

  # 只验证 Redis 双副本
  python scripts/live_verify.py --only redis --report-dir _work/live-verify-redis

  # 只验证场景 5（真实模型端到端安全回归；凭据仅通过环境变量提供）
  python scripts/live_verify.py --only s5 --report-dir _work/live-verify-s5

  # 场景 1 与场景 5 一起跑（两者都需要真实模型凭据）
  python scripts/live_verify.py --only model,s5 --report-dir _work/live-verify-model-s5
"""
    parser = argparse.ArgumentParser(
        prog="live_verify.py",
        description=(
            "AI MCP Gateway L1 真实验收：真实模型、官方 stdio MCP、真实 DNS/网络 SSRF、"
            "真实密钥轮换与真实 Redis 多副本、真实模型端到端安全/旁路回归（场景 5）。"
            "不 mock、不 monkeypatch、不伪造通过。"
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--only",
        metavar="GROUPS",
        default=None,
        help=(
            "只运行指定场景组：model,mcp,ssrf,rotation,redis,s5"
            "（也接受 1,2,3,4,5,all）；默认全部（all 含 s5）"
        ),
    )
    parser.add_argument(
        "--report-dir",
        metavar="DIR",
        default=None,
        help="报告目录（默认 $LIVE_VERIFY_REPORT_DIR 或 docs；相对路径相对仓库根目录）",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="blocked / not_verified / 跳过的场景组也算未完成并返回非零",
    )
    parser.add_argument(
        "--keep-run-dir",
        action="store_true",
        help="保留含临时 master key、管理员 Key、SQLite 的 run 目录（仅排障用；路径只打印到 stderr）",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s gateway {lv.read_gateway_version()}",
    )
    return parser


def _resolve_report_dir(args: argparse.Namespace) -> Path:
    raw = args.report_dir or os.environ.get("LIVE_VERIFY_REPORT_DIR") or "docs"
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = lv.ROOT / path
    return path.resolve()


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        selected, skipped = parse_only(args.only)
    except ValueError as exc:
        parser.error(str(exc))
    report_dir = _resolve_report_dir(args)
    if skipped and report_dir == (lv.ROOT / "docs").resolve():
        print(
            "[live-verify] WARNING: --only partial run would write reports to docs/; "
            "use --report-dir for partial runs to avoid replacing the full acceptance report.",
            file=sys.stderr,
            flush=True,
        )
    try:
        rt = Runtime(args, selected, skipped)
    except Exception as exc:  # noqa: BLE001
        print(
            f"[live-verify] fatal: runtime init failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return 1
    interrupted = False
    try:
        for group in selected:
            if group == "model":
                run_model(rt)
            elif group == "mcp":
                run_mcp(rt)
            elif group == "ssrf":
                run_ssrf(rt)
            elif group == "rotation":
                run_rotation(rt)
            elif group == "redis":
                run_redis(rt)
            elif group == "s5":
                run_s5(rt)
    except KeyboardInterrupt:
        interrupted = True
        rt.add(
            "S0-00", "0", "interrupted", "fail",
            summary="运行被中断，结果不完整",
            details={"reason_code": "interrupted"},
        )
    except Exception as exc:  # noqa: BLE001
        rt.add_internal_error(exc)
    finally:
        try:
            rt.finalize(report_dir)
        except Exception as exc:  # noqa: BLE001
            print(
                f"[live-verify] WARNING: final cleanup failed: {type(exc).__name__}",
                file=sys.stderr,
                flush=True,
            )
            rt.facts["run_dir_removed"] = False
            rt.facts["run_dir_kept"] = True
            rt.facts["cleanup_error"] = type(exc).__name__

    records = _sorted_records(rt.records)
    counts = _counts(records)
    exit_code = _compute_exit_code(counts, rt.skipped_groups, args.strict)
    report = build_report(rt, strict=args.strict, exit_code=exit_code)
    try:
        json_path, md_path = _write_reports(rt, report, report_dir)
    except (OSError, RuntimeError) as exc:
        print(
            f"[live-verify] report write/leak-scan failed: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return 1
    if interrupted:
        exit_code = 1
    print(
        f"[live-verify] summary: pass={counts['pass']} fail={counts['fail']} "
        f"blocked={counts['blocked']} not_verified={counts['not_verified']} "
        f"total={counts['total']} overall={report['summary']['overall_verdict']}",
        flush=True,
    )
    for scenario in SCENARIO_ORDER:
        print(
            f"[live-verify] scenario {scenario}: {report['summary']['scenario_verdicts'].get(scenario)}",
            flush=True,
        )
    print(f"[live-verify] report JSON: {json_path}", flush=True)
    print(f"[live-verify] report MD:   {md_path}", flush=True)
    print(f"[live-verify] exit code: {exit_code} (strict={str(args.strict).lower()})", flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
