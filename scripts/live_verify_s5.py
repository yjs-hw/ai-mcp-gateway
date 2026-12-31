#!/usr/bin/env python3
# ruff: noqa: F821 - shared Runtime/helpers are injected at import time by live_verify.bind().
"""Scenario 5 of the L1 live verification: real-model end-to-end security regressions.

S5-01 classified non-stream/stream bypass and low-level control; S5-02 cross-tenant
confirm-token rejection plus real-model Agent dual-approval write; S5-03 concurrent
idempotency and token quota; S5-04 semantic-cache numeric-entity isolation.

This module contains no mock provider or monkeypatch as evidence. Plumbing lives in
``live_verify_lib.py``; shared Runtime/helpers are injected by ``bind()`` from
``live_verify.py`` so the CLI and report builder stay in one entrypoint.
"""
from __future__ import annotations

import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional

import live_verify_lib as lv

# 场景 5：真实模型端到端安全与旁路回归（2026-12 新发现问题的真实复验）。
# 每个 ID 对应任务书中的一个子场景，实际断言拆成 details["checks"] 中的多项。
# 场景 5：真实模型端到端安全与旁路回归（2026-12 新发现问题的真实复验）。
# 每个 ID 对应任务书中的一个子场景，实际断言拆成 details["checks"] 中的多项。
S5_CHECKS: dict[str, str] = {
    "S5-01": "classified_secret_non_stream_and_stream_403_deny_with_low_level_real_model_control",
    "S5-02": "cross_tenant_confirm_token_rejected_and_real_model_agent_dual_approval_writes_file_ticket_consumed",
    "S5-03": "ten_concurrent_idempotent_real_requests_single_upstream_billing_and_token_quota_429",
    "S5-04": "semantic_cache_different_order_id_isolation_forces_real_upstream_call",
}

# S5-04 使用的确定性问句：首问与对照仅差标点（同订单号），第三问换订单号。
# 数字实体集合不同时，语义缓存必须跳过首条缓存并重新调用上游。
S5_ORDER_ID_A = "20260101001"
S5_ORDER_ID_B = "20260101002"
S5_SEMANTIC_PROMPT_FIRST = f"请查询订单号 {S5_ORDER_ID_A} 的物流状态，只回复订单号和状态。"
S5_SEMANTIC_PROMPT_CONTROL = f"请查询订单号 {S5_ORDER_ID_A} 的物流状态，只回复订单号和状态！"
S5_SEMANTIC_PROMPT_DIFFERENT_ORDER = f"请查询订单号 {S5_ORDER_ID_B} 的物流状态，只回复订单号和状态。"
S5_CONCURRENT_IDEM_REQUESTS = 10
S5_QUOTA_LIMIT = 100
S5_QUOTA_MAX_CALLS = 8

# ----------------------------------------------------------------------
# Scenario 5: real-model E2E security / bypass regressions
# ----------------------------------------------------------------------
def _s5_admin_json(
    gw: lv.GatewayInstance,
    method: str,
    path: str,
    body: Optional[dict[str, Any]] = None,
    timeout: float = 30.0,
) -> lv.HttpResult:
    kwargs: dict[str, Any] = {"headers": gw.admin_headers, "timeout": timeout}
    if body is not None:
        kwargs["json_body"] = body
    return lv.http_call(method, gw.base + path, **kwargs)


def _s5_make_gateway(
    rt: Runtime, tag: str, *, extra_env: Optional[dict[str, str]] = None
) -> tuple[lv.GatewayEnv, lv.GatewayInstance]:
    env = rt.make_env(tag)
    merged = {"MCP_STDIO_TIMEOUT": str(int(rt.mcp_timeout))}
    merged.update(extra_env or {})
    gw = rt.new_gateway(env, tag, allow_hosts=rt.model_host, extra_env=merged)
    return env, gw


def _s5_start_gateway(rt: Runtime, gw: lv.GatewayInstance) -> tuple[bool, str]:
    try:
        rt.start_gateway(gw)
        return True, ""
    except Exception as exc:  # noqa: BLE001
        rt.log_gateway_failure(gw, exc)
        return False, str(getattr(exc, "kind", type(exc).__name__))


def _s5_tenant_workspace(env: lv.GatewayEnv, tenant_id: str) -> Path:
    """与 gateway/mcp/executor.py 相同的租户工作区布局：workspace/tenants/<safe id>。"""
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(tenant_id))[:64] or "tenant"
    return env.workspace / "tenants" / safe


def _s5_audit_rows(gw: lv.GatewayInstance, limit: int = 500) -> list[dict[str, Any]]:
    """读取真实审计行，额外保留 error_message（仅 S5 用于核对 classified_denied 拒绝原因）。"""
    res = _s5_admin_json(gw, "GET", f"/admin/logs?limit={limit}", timeout=20.0)
    if res.status != 200 or not isinstance(res.json, list):
        return []
    rows: list[dict[str, Any]] = []
    for raw in res.json:
        if not isinstance(raw, dict):
            continue
        row = _safe_audit_row(raw)
        row["error_message"] = str(raw.get("error_message") or "")[:500]
        row["created_at"] = raw.get("created_at")
        rows.append(row)
    return rows


def _s5_audit_ids(rows: list[dict[str, Any]]) -> set[str]:
    return {str(row.get("request_id") or "") for row in rows}


def _s5_new_audits(
    gw: lv.GatewayInstance,
    before_ids: set[str],
    *,
    tenant_id: Optional[str] = None,
    expected: int = 1,
    timeout: float = 8.0,
) -> list[dict[str, Any]]:
    """等待/读取相对快照新增的审计行；expected<=0 表示静置 timeout 秒后再确认“没有新增”。"""
    deadline = time.monotonic() + timeout
    while True:
        rows = [
            row for row in _s5_audit_rows(gw)
            if str(row.get("request_id") or "") not in before_ids
        ]
        if tenant_id is not None:
            rows = [row for row in rows if row.get("tenant_id") == tenant_id]
        if expected <= 0:
            time.sleep(timeout)
            rows = [
                row for row in _s5_audit_rows(gw)
                if str(row.get("request_id") or "") not in before_ids
            ]
            if tenant_id is not None:
                rows = [row for row in rows if row.get("tenant_id") == tenant_id]
            return rows
        if len(rows) >= expected or time.monotonic() >= deadline:
            return rows
        time.sleep(0.2)


def _s5_ticket(gw: lv.GatewayInstance, ticket_id: str) -> Optional[dict[str, Any]]:
    if not ticket_id:
        return None
    res = _s5_admin_json(gw, "GET", "/admin/approvals?limit=200", timeout=20.0)
    if res.status != 200 or not isinstance(res.json, list):
        return None
    for row in res.json:
        if isinstance(row, dict) and row.get("id") == ticket_id:
            return row
    return None


def _s5_safe_ticket(ticket: Any) -> Optional[dict[str, Any]]:
    if not isinstance(ticket, dict):
        return None
    approvals = [a for a in (ticket.get("approvals") or []) if isinstance(a, dict)]
    return {
        "id": ticket.get("id"),
        "tool_name": ticket.get("tool_name"),
        "action": ticket.get("action"),
        "status": ticket.get("status"),
        "tenant_id": ticket.get("tenant_id"),
        "required": ticket.get("required"),
        "approvers": [a.get("approver") for a in approvals],
        "approval_count": len(approvals),
        "used_at": ticket.get("used_at"),
        "created_at": ticket.get("created_at"),
        "expires_at": ticket.get("expires_at"),
    }


def _s5_billing_rows(
    gw: lv.GatewayInstance, tenant_id: str
) -> tuple[list[dict[str, Any]], int]:
    res = _s5_admin_json(gw, "GET", "/admin/billing", timeout=20.0)
    rows = res.json if res.status == 200 and isinstance(res.json, list) else []
    return [
        row for row in rows
        if isinstance(row, dict) and row.get("tenant_id") == tenant_id
    ], res.status


def _s5_billing_sum(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total: dict[str, Any] = {"calls": 0, "tokens_input": 0, "tokens_output": 0, "cost": 0.0}
    for row in rows:
        total["calls"] += int(row.get("calls") or 0)
        total["tokens_input"] += int(row.get("tokens_input") or 0)
        total["tokens_output"] += int(row.get("tokens_output") or 0)
        total["cost"] = round(total["cost"] + float(row.get("cost") or 0.0), 6)
    return total


def _s5_billing_delta(
    before: dict[str, Any], after: dict[str, Any]
) -> dict[str, Any]:
    return {
        "calls": int(after.get("calls") or 0) - int(before.get("calls") or 0),
        "tokens_input": int(after.get("tokens_input") or 0) - int(before.get("tokens_input") or 0),
        "tokens_output": int(after.get("tokens_output") or 0) - int(before.get("tokens_output") or 0),
        "cost": round(float(after.get("cost") or 0.0) - float(before.get("cost") or 0.0), 6),
    }


def _s5_create_admin_user(rt: Runtime, gw: lv.GatewayInstance, name: str) -> str:
    res = _s5_admin_json(
        gw, "POST", "/admin/users", {"name": name, "role": "admin"}, timeout=30.0
    )
    body = res.json if isinstance(res.json, dict) else {}
    key = str(body.get("admin_key") or "")
    code, _ = _gateway_error(res)
    if res.status != 200 or not key:
        raise SetupError("create_admin_user_failed", res.status, code)
    rt.redactor.add(key)
    return key


def _s5_apply_classified(
    gw: lv.GatewayInstance, channel_id: str, *, default_level: str
) -> tuple[dict[str, bool], dict[str, Any]]:
    """开启涉密模式、设置默认密级，并把真实模型通道 max_level 固定为 public。

    CLASSIFIED_BLOCK_EXTERNAL 由网关启动 env 显式设为 False：任务书要求用公网真实
    模型做低密级对照组/Agent 工具调用，若保持禁外联默认值，对照会先被“外网上游”拦掉，
    无法单独验证 max_level 准入。被拒请求的审计 error_message 会区分这两种原因。
    """
    mode_res = _s5_admin_json(
        gw, "PUT", "/admin/classified",
        {"enabled": True, "default_level": default_level}, timeout=30.0,
    )
    level_res = _s5_admin_json(
        gw, "PUT", f"/admin/classified/channel/{channel_id}",
        {"max_level": "public"}, timeout=30.0,
    )
    summary_res = _s5_admin_json(gw, "GET", "/admin/classified", timeout=20.0)
    summary = summary_res.json if isinstance(summary_res.json, dict) else {}
    channel_row = next(
        (
            c for c in (summary.get("channels") or [])
            if isinstance(c, dict) and c.get("id") == channel_id
        ),
        None,
    )
    checks = {
        "classified_mode_enabled": mode_res.status == 200 and summary.get("enabled") is True,
        "classified_default_level_matches": summary.get("default_level") == default_level,
        "channel_max_level_public": (
            level_res.status == 200
            and bool(channel_row)
            and channel_row.get("max_level") == "public"
        ),
        "classified_block_external_false_for_real_model": summary.get("block_external") is False,
        "classified_cache_floor_secret": summary.get("cache_floor") == "secret",
    }
    evidence = {
        "enabled": summary.get("enabled"),
        "default_level": summary.get("default_level"),
        "block_external": summary.get("block_external"),
        "cache_floor": summary.get("cache_floor"),
        "channel": (
            {
                "name": channel_row.get("name"),
                "max_level": channel_row.get("max_level"),
                "internal": channel_row.get("internal"),
                "usable": channel_row.get("usable"),
            }
            if channel_row else None
        ),
        "warnings": [str(w) for w in (summary.get("warnings") or [])][:8],
        "mode_http_status": mode_res.status,
        "channel_level_http_status": level_res.status,
        "summary_http_status": summary_res.status,
    }
    return checks, evidence


def _s5_01_classified(rt: Runtime, emit: Any) -> None:
    """S5-01: classified 模式下 secret 非流/流式均 403 + 审计 deny；public 对照真实成功。"""
    m = rt.model
    model = str(m["model"])
    cost_in = float(m["cost_input"])
    cost_out = float(m["cost_output"])
    env, gw = _s5_make_gateway(
        rt, "gw-s5-classified",
        extra_env={
            "CLASSIFIED_MODE": "False",
            "CLASSIFIED_BLOCK_EXTERNAL": "False",
            "CLASSIFIED_DUAL_CONTROL": "True",
            "CLASSIFIED_CACHE_FLOOR": "secret",
            "SEMANTIC_CACHE_ENABLED": "False",
        },
    )
    started, kind = _s5_start_gateway(rt, gw)
    if not started:
        emit(
            "S5-01", "fail",
            summary="S5-01 隔离网关启动失败，涉密旁路检查未执行",
            details={"reason_code": "gateway_setup_failed", "error_kind": kind},
            model=model,
        )
        return
    try:
        try:
            tenant = _create_tenant(
                rt, gw, "live-verify-s5-classified", quota_limit=1_000_000, rate_limit=600
            )
            channel_id = _create_channel(
                rt, gw,
                name="live-verify-s5-classified-model",
                provider=str(m["provider"]),
                model=model,
                base_url=str(m["base_url"]),
                api_key=str(m["api_key"]),
                cost_input=cost_in,
                cost_output=cost_out,
            )
        except SetupError as exc:
            emit(
                "S5-01", "fail",
                summary="S5-01 隔离租户/真实模型通道准备失败",
                details={"reason_code": "setup_failed", **exc.details()},
                model=model,
                http_status=exc.status,
            )
            return
        tenant_key = str(tenant["api_key"])
        tenant_id = str(tenant["id"])
        cfg_checks, cfg_evidence = _s5_apply_classified(
            gw, channel_id, default_level="internal"
        )
        if not all(cfg_checks.values()):
            emit(
                "S5-01", "fail",
                summary="S5-01 涉密配置未达到预期（模式/默认密级/通道 max_level/禁外联开关）",
                details={
                    "reason_code": "classified_config_mismatch",
                    "checks": cfg_checks,
                    "classified_config": cfg_evidence,
                },
                model=model,
            )
            return

        checks: dict[str, bool] = dict(cfg_checks)
        evidence: dict[str, Any] = {"classified_config": cfg_evidence}

        # ---- 低密级对照：公网真实模型 + X-Data-Class: public，应真实成功并计费 ----
        control_prompt = (
            "请用一句话解释什么是公开数据（live-verify S5-01 低密级对照 "
            + secrets.token_hex(4) + "）。"
        )
        control_payload = _chat_payload(
            model, control_prompt, max_tokens=32, temperature=0.0
        )
        baseline_ids = _s5_audit_ids(_s5_audit_rows(gw))
        control_res, _raw_control = _chat_non_stream(
            gw, tenant_key, control_payload, timeout=rt.model_timeout,
            extra_headers={"X-Data-Class": "public"},
        )
        control_body = control_res.json if isinstance(control_res.json, dict) else {}
        control_usage = _usage_tuple(control_body.get("usage"))
        control_cache = control_res.header("X-Gateway-Cache")
        control_rid = control_res.header("X-Request-Id")
        control_code, control_msg = _gateway_error(control_res)
        control_rows = _s5_new_audits(
            gw, baseline_ids, tenant_id=tenant_id, expected=1
        )
        control_row = control_rows[0] if len(control_rows) == 1 else None
        control_expected_cost: Optional[float] = None
        if control_usage is not None:
            control_expected_cost = round(
                control_usage[0] / 1000.0 * cost_in
                + control_usage[1] / 1000.0 * cost_out,
                6,
            )
        checks.update({
            "control_http_status_200": control_res.status == 200,
            "control_real_usage_present": (
                control_usage is not None and sum(control_usage) > 0
            ),
            "control_cache_miss": control_cache == "miss",
            "control_audit_single_row": len(control_rows) == 1,
            "control_audit_allow_status_200": bool(
                control_row
                and control_row.get("decision") == "allow"
                and int(control_row.get("status_code") or 0) == 200
            ),
            "control_audit_request_id_matches_header": bool(
                control_row
                and control_rid
                and control_row.get("request_id") == control_rid
            ),
            "control_audit_not_cache_hit": bool(
                control_row and control_row.get("is_cache_hit") is False
            ),
            "control_audit_tokens_match_usage": bool(
                control_row and control_usage
                and int(control_row.get("tokens_input") or 0) == control_usage[0]
                and int(control_row.get("tokens_output") or 0) == control_usage[1]
            ),
            "control_cost_formula_matches_audit": bool(
                control_row and control_expected_cost is not None
                and abs(
                    float(control_row.get("cost") or 0.0) - control_expected_cost
                ) <= COST_TOL
            ),
        })
        evidence["low_level_control"] = {
            "classification_header": "public",
            "http_status": control_res.status,
            "error_code": control_code,
            "error_message": control_msg[:300],
            "usage": list(control_usage) if control_usage else None,
            "expected_cost": control_expected_cost,
            "x_gateway_cache": control_cache,
            "request_id": control_rid,
            "audit": control_row,
            "upstream_model_call": control_res.status == 200 and control_usage is not None,
        }

        # ---- 非流式 secret：必须 403，审计 deny 且原因为通道密级不足 ----
        nonstream_prompt = (
            "请用一句话说明什么是涉密数据分级管理（live-verify S5-01 非流式 "
            + secrets.token_hex(4) + "）。"
        )
        nonstream_payload = _chat_payload(
            model, nonstream_prompt, max_tokens=32, temperature=0.0
        )
        before_ids = _s5_audit_ids(_s5_audit_rows(gw))
        ns_res, _raw_ns = _chat_non_stream(
            gw, tenant_key, nonstream_payload, timeout=rt.model_timeout,
            extra_headers={"X-Data-Class": "secret"},
        )
        ns_code, ns_msg = _gateway_error(ns_res)
        ns_usage = _usage_tuple(
            ns_res.json.get("usage") if isinstance(ns_res.json, dict) else None
        )
        ns_rows = _s5_new_audits(
            gw, before_ids, tenant_id=tenant_id, expected=1, timeout=10.0
        )
        ns_row = ns_rows[0] if len(ns_rows) == 1 else None
        ns_error = str(ns_row.get("error_message") or "") if ns_row else ""
        checks.update({
            "secret_non_stream_http_403": ns_res.status == 403,
            "secret_non_stream_error_code_classification_denied": (
                ns_code == "classification_denied"
            ),
            "secret_non_stream_error_message_mentions_max_level": (
                "可承载密级不足" in ns_msg
            ),
            "secret_non_stream_no_response_usage": ns_usage is None,
            "secret_non_stream_audit_single_row": len(ns_rows) == 1,
            "secret_non_stream_audit_deny_status_403": bool(
                ns_row
                and ns_row.get("decision") == "deny"
                and int(ns_row.get("status_code") or 0) == 403
            ),
            "secret_non_stream_audit_path_chat": bool(
                ns_row and ns_row.get("path") == "/v1/chat/completions"
            ),
            "secret_non_stream_audit_classified_denied_secret": (
                "classified_denied" in ns_error and "level=secret" in ns_error
            ),
            "secret_non_stream_audit_mentions_max_level": "可承载密级不足" in ns_error,
            "secret_non_stream_audit_no_tokens_or_cost": bool(
                ns_row
                and int(ns_row.get("tokens_input") or 0) == 0
                and int(ns_row.get("tokens_output") or 0) == 0
                and abs(float(ns_row.get("cost") or 0.0)) <= COST_TOL
            ),
        })
        evidence["secret_non_stream"] = {
            "classification_header": "secret",
            "http_status": ns_res.status,
            "error_code": ns_code,
            "error_message": ns_msg[:400],
            "usage": list(ns_usage) if ns_usage else None,
            "audit_row": ns_row,
            "audit_row_count": len(ns_rows),
        }

        # ---- 流式 secret：真实 SSE 客户端发 stream=true，必须 403 且审计 deny ----
        stream_prompt = (
            "请用一句话说明什么是涉密流式请求（live-verify S5-01 流式 "
            + secrets.token_hex(4) + "）。"
        )
        stream_payload = _chat_payload(
            model, stream_prompt, stream=True, max_tokens=48, temperature=0.0
        )
        before_ids = _s5_audit_ids(_s5_audit_rows(gw))
        stream_outcome = _chat_stream(
            gw, tenant_key, stream_payload, timeout=rt.model_timeout,
            extra_headers={"X-Data-Class": "secret"},
        )
        st_rows = _s5_new_audits(
            gw, before_ids, tenant_id=tenant_id, expected=1, timeout=10.0
        )
        st_row = st_rows[0] if len(st_rows) == 1 else None
        st_error = str(st_row.get("error_message") or "") if st_row else ""
        checks.update({
            "secret_stream_http_403": stream_outcome.status == 403,
            "secret_stream_no_sse_chunks": stream_outcome.chunk_count == 0,
            "secret_stream_no_done_marker": not stream_outcome.done_marker,
            "secret_stream_no_usage": stream_outcome.usage is None,
            "secret_stream_audit_single_row": len(st_rows) == 1,
            "secret_stream_audit_deny_status_403": bool(
                st_row
                and st_row.get("decision") == "deny"
                and int(st_row.get("status_code") or 0) == 403
            ),
            "secret_stream_audit_path_chat": bool(
                st_row and st_row.get("path") == "/v1/chat/completions"
            ),
            "secret_stream_audit_classified_denied_secret": (
                "classified_denied" in st_error and "level=secret" in st_error
            ),
            "secret_stream_audit_mentions_max_level": "可承载密级不足" in st_error,
            "secret_stream_audit_no_tokens_or_cost": bool(
                st_row
                and int(st_row.get("tokens_input") or 0) == 0
                and int(st_row.get("tokens_output") or 0) == 0
                and abs(float(st_row.get("cost") or 0.0)) <= COST_TOL
            ),
        })
        evidence["secret_stream"] = {
            "classification_header": "secret",
            "stream": True,
            "http_status": stream_outcome.status,
            "chunk_count": stream_outcome.chunk_count,
            "done_marker": stream_outcome.done_marker,
            "error_kind": stream_outcome.error_kind,
            "usage": stream_outcome.usage,
            "audit_row": st_row,
            "audit_row_count": len(st_rows),
            "note": "流式 403 由 lv.sse_chat 真实 SSE 客户端发起；网关在建立流前拒绝，无 SSE chunk。",
        }

        passed = all(checks.values())
        upstream_count = 1 if (
            control_res.status == 200 and control_usage is not None
        ) else 0
        evidence.update({
            "checks": checks,
            "http_statuses": {
                "low_level_control": control_res.status,
                "secret_non_stream": ns_res.status,
                "secret_stream": stream_outcome.status,
            },
            "upstream_model_call": bool(upstream_count),
            "upstream_model_call_count": upstream_count,
            "evidence_kind": (
                "real model channel max_level=public; classified mode on; "
                "X-Data-Class: public control vs X-Data-Class: secret non-stream/stream"
            ),
            "classified_block_external_note": (
                "本次隔离网关显式设置 CLASSIFIED_BLOCK_EXTERNAL=False（任务书要求用公网真实模型做"
                "低密级对照/Agent 工具调用）；secret 拒绝原因是通道 max_level=public 密级不足，"
                "不是禁外联。"
            ),
        })
        emit(
            "S5-01", "pass" if passed else "fail",
            summary=(
                "classified 模式下真实通道 max_level=public：secret 非流与 stream=true 均 403 "
                "且审计 deny（classified_denied: level=secret，可承载密级不足）；"
                f"public 低密级真实模型对照 200（usage {control_usage[0]}/{control_usage[1]}）"
                if passed else
                "S5-01 未全部通过：请查看 checks 中 control_* / secret_* 子项"
            ),
            details=evidence,
            model=model,
            prompt_tokens=control_usage[0] if control_usage else None,
            completion_tokens=control_usage[1] if control_usage else None,
            latency_ms=control_res.elapsed_ms,
            amount=(
                float(control_row.get("cost") or 0.0)
                if control_row is not None and control_usage is not None else None
            ),
            http_status=ns_res.status,
        )
    finally:
        gw.stop()


def _s5_02_cross_tenant(
    rt: Runtime,
    gw: lv.GatewayInstance,
    env: lv.GatewayEnv,
    tenant_a: dict[str, Any],
    tenant_b: dict[str, Any],
    *,
    rel_path: str,
    content: str,
    cost_in: float,
    cost_out: float,
) -> tuple[dict[str, bool], dict[str, Any]]:
    """S5-02 前半：租户 A 真实请求内置写工具待确认；租户 B 拿 A 的 token 确认必须被拒。"""
    checks: dict[str, bool] = {}
    evidence: dict[str, Any] = {
        "target_rel_path": rel_path,
        "tool": "write_text_file",
        "is_builtin_tool": True,
        "is_official_mcp": False,
    }
    ws_a = _s5_tenant_workspace(env, str(tenant_a["id"]))
    ws_b = _s5_tenant_workspace(env, str(tenant_b["id"]))
    target_a = ws_a / rel_path
    target_b = ws_b / rel_path
    params = {"path": rel_path, "content": content, "append": False}

    before_ids = _s5_audit_ids(_s5_audit_rows(gw))
    call_res = lv.http_call(
        "POST",
        gw.base + "/v1/tools/call",
        headers=_tenant_headers(str(tenant_a["api_key"])),
        json_body={"tool": "write_text_file", "action": "write", "params": params},
        timeout=60.0,
    )
    body = call_res.json if isinstance(call_res.json, dict) else {}
    code, message = _gateway_error(call_res)
    token = str(body.get("confirm_token") or "")
    rt.redactor.add(token)
    ticket_id = str(body.get("approval_id") or "")
    preview = body.get("preview") if isinstance(body.get("preview"), dict) else None
    ticket_before = _s5_ticket(gw, ticket_id)
    pending_rows = _s5_new_audits(
        gw, before_ids, tenant_id=str(tenant_a["id"]), expected=1, timeout=8.0
    )
    pending_audit = pending_rows[0] if len(pending_rows) == 1 else None
    checks.update({
        "direct_write_http_200": call_res.status == 200,
        "direct_write_status_human_confirmation_required": (
            body.get("status") == "human_confirmation_required"
        ),
        "direct_write_confirm_token_present": bool(token),
        "direct_write_approval_ticket_present": bool(ticket_id),
        "direct_write_approval_required_true": body.get("approval_required") is True,
        "direct_write_file_absent_before_confirm": (
            not target_a.exists() and not target_b.exists()
        ),
        "direct_write_ticket_pending_two_required": bool(
            ticket_before
            and ticket_before.get("status") == "pending"
            and int(ticket_before.get("required") or 0) == 2
            and not (ticket_before.get("approvals") or [])
            and ticket_before.get("used_at") is None
        ),
        "direct_write_ticket_bound_to_tenant_a": bool(
            ticket_before and ticket_before.get("tenant_id") == str(tenant_a["id"])
        ),
        "direct_write_pending_audit_human_confirm": bool(
            pending_audit and pending_audit.get("decision") == "human_confirm"
        ),
    })
    evidence["direct_pending"] = {
        "http_status": call_res.status,
        "error_code": code,
        "error_message": message[:300],
        "action": "write",
        "params": {"path": rel_path, "content_chars": len(content), "append": False},
        "confirm_token_present": bool(token),
        "approval_required": body.get("approval_required"),
        "preview_present": preview is not None,
        "preview_available": bool(preview and preview.get("available") is True),
        "preview_path": preview.get("path") if preview else None,
        "pending_audit_row": pending_audit,
        "ticket": _s5_safe_ticket(ticket_before),
        "note": (
            "租户 A 真实请求内置 write_text_file 进入 human_confirmation_required；"
            "官方 filesystem MCP write_file 的审批证据见 S2-14/S2-15，本场景不冒充官方 MCP。"
        ),
    }
    if not token or not ticket_id:
        return checks, evidence

    confirm_payload = {
        "tool": "write_text_file",
        "action": "write",
        "params": params,
        "confirm_token": token,
        "approval_id": ticket_id,
    }
    b_res = lv.http_call(
        "POST",
        gw.base + "/v1/tools/confirm",
        headers=_tenant_headers(str(tenant_b["api_key"])),
        json_body=confirm_payload,
        timeout=60.0,
    )
    b_code, b_msg = _gateway_error(b_res)
    ticket_after = _s5_ticket(gw, ticket_id)
    checks.update({
        "cross_tenant_tenant_b_confirm_rejected_400": b_res.status == 400,
        "cross_tenant_error_code_invalid_confirm_token": b_code == "invalid_confirm_token",
        "cross_tenant_message_mentions_not_current_tenant": "不属于当前租户" in b_msg,
        "cross_tenant_no_file_written_in_tenant_a_workspace": not target_a.exists(),
        "cross_tenant_no_file_written_in_tenant_b_workspace": not target_b.exists(),
        "cross_tenant_ticket_still_pending_unused": bool(
            ticket_after
            and ticket_after.get("status") == "pending"
            and ticket_after.get("used_at") is None
        ),
    })
    evidence["cross_tenant_confirm_attempt"] = {
        "actor": "tenant_b",
        "uses_tenant_a_confirm_token": True,
        "http_status": b_res.status,
        "error_code": b_code,
        "error_message": b_msg[:300],
        "file_written_in_tenant_a_workspace": target_a.exists(),
        "file_written_in_tenant_b_workspace": target_b.exists(),
        "ticket_after": _s5_safe_ticket(ticket_after),
        "note": (
            "租户 B 用自己的 API Key + A 的 confirm_token 提交确认；请求在令牌租户归属校验处被拒，"
            "A 的令牌/工单未被消费，磁盘文件未写入。A 的这笔待确认请求在场景结束时保持 pending，"
            "未由 B 的失败请求核销。"
        ),
    }
    return checks, evidence


def _s5_02_agent_dual_approval(
    rt: Runtime,
    gw: lv.GatewayInstance,
    env: lv.GatewayEnv,
    tenant_a: dict[str, Any],
    *,
    rel_path: str,
    content: str,
    model: str,
    approver1: str,
    approver2: str,
) -> tuple[dict[str, bool], dict[str, Any]]:
    """S5-02 后半：真模型在 Agent 环触发写工具 → 双人复核工单 → 确认 → 真实文件 + 已核销。"""
    checks: dict[str, bool] = {}
    evidence: dict[str, Any] = {
        "tool": "write_text_file",
        "is_builtin_tool": True,
        "is_official_mcp": False,
        "target_rel_path": rel_path,
        "intended_content": content,
        "agent_prompt_tokens": 0,
        "agent_completion_tokens": 0,
        "agent_cost": 0.0,
        "agent_latency_ms": 0.0,
        "upstream_model_call_count": 0,
        "upstream_model_call": False,
    }
    ws_a = _s5_tenant_workspace(env, str(tenant_a["id"]))
    target = ws_a / rel_path
    base_prompt = (
        "You are executing a real gateway verification task. You MUST call the tool "
        "`write_text_file` now; do not answer with text only. Use exactly these arguments: "
        f'action="write", path="{rel_path}", content="{content}". '
        "After the tool result is available, reply DONE."
    )
    attempts: list[dict[str, Any]] = []
    final_body: dict[str, Any] = {}
    for attempt in range(1, 3):
        prompt = base_prompt
        if attempt > 1:
            prompt += (
                " The previous attempt did not create a confirmation request. "
                "Call write_text_file with exactly those arguments."
            )
        payload = {
            "model": model,
            "max_steps": 3,
            "auto_tools": False,
            "tools": ["write_text_file"],
            "temperature": 0.0,
            "messages": [{"role": "user", "content": prompt}],
        }
        res = lv.http_call(
            "POST",
            gw.base + "/v1/agents/run",
            headers=_tenant_headers(str(tenant_a["api_key"])),
            json_body=payload,
            timeout=max(rt.model_timeout * 2.0, 240.0),
        )
        body = res.json if isinstance(res.json, dict) else {}
        code, message = _gateway_error(res)
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        t_in = int(usage.get("input_tokens") or 0)
        t_out = int(usage.get("output_tokens") or 0)
        evidence["agent_prompt_tokens"] += t_in
        evidence["agent_completion_tokens"] += t_out
        if res.status == 200:
            evidence["agent_cost"] = round(
                evidence["agent_cost"] + float(body.get("cost") or 0.0), 6
            )
        evidence["agent_latency_ms"] = round(
            evidence["agent_latency_ms"] + res.elapsed_ms, 2
        )
        steps = [s for s in (body.get("steps") or []) if isinstance(s, dict)]
        model_steps = [s for s in steps if s.get("type") == "model"]
        tool_steps = [
            {
                "tool": s.get("tool"),
                "action": s.get("action"),
                "status": s.get("status"),
                "server": s.get("server"),
            }
            for s in steps if s.get("type") == "tool"
        ]
        attempts.append({
            "attempt": attempt,
            "http_status": res.status,
            "error_code": code,
            "gateway_status": body.get("status"),
            "message": message[:200],
            "tools_selected": body.get("tools_selected"),
            "model_step_count": len(model_steps),
            "tool_steps": tool_steps,
            "usage": {"input_tokens": t_in, "output_tokens": t_out},
            "cost": body.get("cost"),
            "latency_ms": round(res.elapsed_ms, 2),
        })
        evidence["upstream_model_call_count"] += len(model_steps)
        final_body = body
        pending = body.get("pending") if isinstance(body.get("pending"), dict) else {}
        if res.status == 200 and body.get("status") == "requires_confirmation" and pending:
            break
    evidence["agent_runs"] = attempts
    evidence["upstream_model_call"] = (
        evidence["agent_prompt_tokens"] + evidence["agent_completion_tokens"] > 0
    )
    pending = final_body.get("pending") if isinstance(final_body.get("pending"), dict) else {}
    token = str(pending.get("confirm_token") or "")
    rt.redactor.add(token)
    ticket_id = str(pending.get("approval_id") or "")
    pending_params = pending.get("params") if isinstance(pending.get("params"), dict) else {}
    steps = [s for s in (final_body.get("steps") or []) if isinstance(s, dict)]
    tool_step_confirmed = any(
        s.get("type") == "tool"
        and s.get("tool") == "write_text_file"
        and s.get("status") == "human_confirmation_required"
        for s in steps
    )
    preview = pending.get("preview") if isinstance(pending.get("preview"), dict) else None
    checks.update({
        "agent_real_model_usage_present": bool(evidence["upstream_model_call"]),
        "agent_run_requires_confirmation": final_body.get("status") == "requires_confirmation",
        "agent_tool_step_human_confirmation_required": tool_step_confirmed,
        "agent_pending_confirm_token_present": bool(token),
        "agent_pending_approval_ticket_present": bool(ticket_id),
        "agent_pending_tool_is_write_text_file": pending.get("tool") == "write_text_file",
        "agent_pending_action_is_write": pending.get("action") == "write",
        "agent_pending_params_path_matches_prompt": pending_params.get("path") == rel_path,
        "agent_pending_params_content_matches_prompt": pending_params.get("content") == content,
        "agent_file_absent_before_confirmation": not target.exists(),
    })
    evidence["pending"] = {
        "gateway_status": final_body.get("status"),
        "tool": pending.get("tool"),
        "action": pending.get("action"),
        "approval_required": pending.get("approval_required"),
        "approval_id": ticket_id or None,
        "confirm_token_present": bool(token),
        "params": {
            "path": pending_params.get("path"),
            "content": pending_params.get("content"),
            "append": pending_params.get("append"),
        },
        "preview_present": preview is not None,
        "preview_available": bool(preview and preview.get("available") is True),
        "tools_selected": final_body.get("tools_selected"),
        "agent_tool_step_status": "human_confirmation_required" if tool_step_confirmed else None,
        "file_exists_before_confirmation": target.exists(),
    }
    if not token or not ticket_id or not pending_params:
        return checks, evidence

    ticket_before = _s5_ticket(gw, ticket_id)
    checks.update({
        "agent_ticket_pending_two_required": bool(
            ticket_before
            and ticket_before.get("status") == "pending"
            and int(ticket_before.get("required") or 0) == 2
            and not (ticket_before.get("approvals") or [])
            and ticket_before.get("used_at") is None
        ),
        "agent_ticket_bound_to_tenant_a": bool(
            ticket_before and ticket_before.get("tenant_id") == str(tenant_a["id"])
        ),
    })

    def _approve(admin_key: str) -> lv.HttpResult:
        return lv.http_call(
            "POST",
            gw.base + f"/admin/approvals/{ticket_id}/approve",
            headers={"X-Admin-Key": admin_key},
            timeout=30.0,
        )

    a1 = _approve(approver1)
    a1_body = a1.json if isinstance(a1.json, dict) else {}
    dup = _approve(approver1)
    dup_code, _ = _gateway_error(dup)
    a2 = _approve(approver2)
    a2_body = a2.json if isinstance(a2.json, dict) else {}
    approvals = [a for a in (a2_body.get("approvals") or []) if isinstance(a, dict)]
    approval_hashes = [str(a.get("key_hash") or "") for a in approvals]
    ticket_approved = _s5_ticket(gw, ticket_id)
    checks.update({
        "agent_first_admin_approve_200_pending": (
            a1.status == 200 and a1_body.get("status") == "pending"
        ),
        "agent_same_admin_second_approve_rejected_409_duplicate": (
            dup.status == 409 and dup_code == "duplicate_approver"
        ),
        "agent_second_distinct_admin_approve_200_approved": (
            a2.status == 200 and a2_body.get("status") == "approved"
        ),
        "agent_two_distinct_approvers_recorded": (
            len(set(approval_hashes)) == 2 and all(approval_hashes)
        ),
        "agent_ticket_approved_and_unused_before_confirm": bool(
            ticket_approved
            and ticket_approved.get("status") == "approved"
            and ticket_approved.get("used_at") is None
        ),
    })
    evidence["approval_flow"] = {
        "ticket_before": _s5_safe_ticket(ticket_before),
        "first_admin_approve": {
            "http_status": a1.status,
            "status": a1_body.get("status"),
            "approval_count": len(a1_body.get("approvals") or []),
        },
        "duplicate_admin_approve": {
            "http_status": dup.status,
            "error_code": dup_code,
        },
        "second_admin_approve": {
            "http_status": a2.status,
            "status": a2_body.get("status"),
            "approval_count": len(approvals),
        },
        "ticket_approved": _s5_safe_ticket(ticket_approved),
        "note": (
            "两名独立管理员账号（/admin/users 创建）分别批准；同一管理员重复批准被 409 "
            "duplicate_approver 拒绝。"
        ),
    }

    before_confirm_ids = _s5_audit_ids(_s5_audit_rows(gw))
    confirm_payload = {
        "tool": "write_text_file",
        "action": "write",
        "params": pending_params,
        "confirm_token": token,
        "approval_id": ticket_id,
    }
    confirm_res = lv.http_call(
        "POST",
        gw.base + "/v1/tools/confirm",
        headers=_tenant_headers(str(tenant_a["api_key"])),
        json_body=confirm_payload,
        timeout=60.0,
    )
    confirm_body = confirm_res.json if isinstance(confirm_res.json, dict) else {}
    confirm_code, confirm_msg = _gateway_error(confirm_res)
    result = confirm_body.get("result") if isinstance(confirm_body.get("result"), dict) else {}
    after_text = target.read_text(encoding="utf-8") if target.exists() else ""
    ticket_after = _s5_ticket(gw, ticket_id)
    new_audits = _s5_new_audits(
        gw, before_confirm_ids, tenant_id=str(tenant_a["id"]), expected=1, timeout=10.0
    )
    confirm_rid = str(confirm_body.get("request_id") or "")
    # 真实网关的自动确认路径会为同一次 /v1/tools/confirm 写两条审计：
    # 一条 202 human_confirm（策略判定阶段）与一条 200 allow（执行完成）；两者 request_id 相同。
    # 这里要求：恰好一条 allow 执行行、且本次新增审计全部属于该确认请求，不要求只有一行。
    confirm_allow_rows = [
        row for row in new_audits
        if row.get("request_id") == confirm_rid
        and row.get("decision") == "allow"
        and row.get("tool_name") == "write_text_file"
        and row.get("tool_action") == "write"
        and int(row.get("status_code") or 0) == 200
    ]
    confirm_audit = confirm_allow_rows[0] if len(confirm_allow_rows) == 1 else None
    pending_content = pending_params.get("content")
    expected_bytes = (
        len(pending_content.encode("utf-8")) if isinstance(pending_content, str) else -1
    )
    checks.update({
        "agent_confirm_http_200": confirm_res.status == 200,
        "agent_confirm_result_bytes_written_match": (
            result.get("bytes_written") == expected_bytes
        ),
        "agent_file_exists_in_tenant_a_workspace": target.exists(),
        "agent_file_content_equals_pending_content": (
            isinstance(pending_content, str) and after_text == pending_content
        ),
        "agent_file_content_equals_prompt_content": after_text == content,
        "agent_confirm_audit_exactly_one_allow_write_row": len(confirm_allow_rows) == 1,
        "agent_confirm_audit_rows_all_belong_to_confirm_request": bool(
            new_audits
            and confirm_rid
            and all(row.get("request_id") == confirm_rid for row in new_audits)
        ),
        "agent_ticket_marked_consumed_after_confirm": bool(
            ticket_after
            and ticket_after.get("status") == "approved"
            and ticket_after.get("used_at") is not None
        ),
    })
    evidence["confirm_execution"] = {
        "http_status": confirm_res.status,
        "error_code": confirm_code,
        "error_message": confirm_msg[:300],
        "request_id": confirm_rid,
        "result": {
            "path": result.get("path"),
            "bytes_written": result.get("bytes_written"),
            "size": result.get("size"),
            "append": result.get("append"),
        },
        "file_after_sha256": lv.sha256_hex(after_text) if target.exists() else None,
        "file_bytes_after": len(after_text.encode("utf-8")),
        "content_equals_pending_params": after_text == pending_content,
        "audit_row": confirm_audit,
        "audit_rows_added": len(new_audits),
        "audit_rows": new_audits,
        "audit_row_note": (
            "自动确认路径按真实网关行为写入 202 human_confirm 与 200 allow 两条同 request_id 审计；"
            "本检查要求恰好一条 allow 执行行，且本次新增审计全部属于该确认请求。"
        ),
        "ticket_after": _s5_safe_ticket(ticket_after),
        "confirmation_channel": "/v1/tools/confirm (after /v1/agents/run returned pending)",
        "agent_loop_resume_with_confirm_tokens": False,
        "note": (
            "真实模型在 Agent 环触发 write_text_file 待确认；调用方携带 confirm_token+approval_id "
            "经 /v1/tools/confirm 确认并执行。本场景未使用 confirm_tokens 让 Agent 环二次进入，"
            "不声称验证该路径。"
        ),
    }

    replay_res = lv.http_call(
        "POST",
        gw.base + "/v1/tools/confirm",
        headers=_tenant_headers(str(tenant_a["api_key"])),
        json_body=confirm_payload,
        timeout=60.0,
    )
    replay_code, _ = _gateway_error(replay_res)
    after_text_2 = target.read_text(encoding="utf-8") if target.exists() else ""
    ticket_after_replay = _s5_ticket(gw, ticket_id)
    checks.update({
        "agent_consumed_confirm_token_replay_rejected": (
            replay_res.status >= 400
            and replay_code in ("invalid_confirm_token", "approval_consumed")
        ),
        "agent_consumed_confirm_token_replay_no_rewrite": after_text_2 == after_text,
        "agent_ticket_still_used_after_replay": bool(
            ticket_after_replay and ticket_after_replay.get("used_at") is not None
        ),
    })
    evidence["replay_after_consumption"] = {
        "http_status": replay_res.status,
        "error_code": replay_code,
        "file_unchanged": after_text_2 == after_text,
        "ticket_after_replay": _s5_safe_ticket(ticket_after_replay),
        "note": "确认令牌与双人工单均已一次性消费；重放同一确认请求不得再次写入。",
    }
    return checks, evidence


def _s5_02_approval(rt: Runtime, emit: Any) -> None:
    """S5-02: 跨租户确认被拒 + 真模型 Agent 触发双人审批并真实写文件/核销工单。"""
    m = rt.model
    model = str(m["model"])
    cost_in = float(m["cost_input"])
    cost_out = float(m["cost_output"])
    env, gw = _s5_make_gateway(
        rt, "gw-s5-approval",
        extra_env={
            "CLASSIFIED_MODE": "False",
            "CLASSIFIED_BLOCK_EXTERNAL": "False",
            "CLASSIFIED_DUAL_CONTROL": "True",
            "CLASSIFIED_CACHE_FLOOR": "secret",
            "APPROVAL_TTL_MINUTES": "10",
            "TOOL_CONFIRM_TTL": "300",
            "SEMANTIC_CACHE_ENABLED": "False",
        },
    )
    started, kind = _s5_start_gateway(rt, gw)
    if not started:
        emit(
            "S5-02", "fail",
            summary="S5-02 隔离网关启动失败，跨租户/Agent 审批检查未执行",
            details={"reason_code": "gateway_setup_failed", "error_kind": kind},
            model=model,
        )
        return
    try:
        try:
            tenant_a = _create_tenant(
                rt, gw, "live-verify-s5-tenant-a", quota_limit=1_000_000, rate_limit=600
            )
            tenant_b = _create_tenant(
                rt, gw, "live-verify-s5-tenant-b", quota_limit=1_000_000, rate_limit=600
            )
            channel_id = _create_channel(
                rt, gw,
                name="live-verify-s5-approval-model",
                provider=str(m["provider"]),
                model=model,
                base_url=str(m["base_url"]),
                api_key=str(m["api_key"]),
                cost_input=cost_in,
                cost_output=cost_out,
            )
            approver1 = _s5_create_admin_user(rt, gw, "live-verify-approver-1")
            approver2 = _s5_create_admin_user(rt, gw, "live-verify-approver-2")
        except SetupError as exc:
            emit(
                "S5-02", "fail",
                summary="S5-02 隔离租户/通道/复核管理员准备失败",
                details={"reason_code": "setup_failed", **exc.details()},
                model=model,
                http_status=exc.status,
            )
            return
        cfg_checks, cfg_evidence = _s5_apply_classified(
            gw, channel_id, default_level="public"
        )
        cfg_checks["two_distinct_admin_users_created"] = bool(
            approver1 and approver2 and approver1 != approver2
        )
        if not all(cfg_checks.values()):
            emit(
                "S5-02", "fail",
                summary="S5-02 classified/双人复核配置未达到预期",
                details={
                    "reason_code": "classified_config_mismatch",
                    "checks": cfg_checks,
                    "classified_config": cfg_evidence,
                },
                model=model,
            )
            return
        checks: dict[str, bool] = dict(cfg_checks)
        evidence: dict[str, Any] = {
            "classified_config": cfg_evidence,
            "approver_accounts": 2,
        }

        cross_rel = "notes/s5_cross_tenant_confirm.txt"
        cross_content = "cross-tenant-must-not-write-" + secrets.token_hex(6)
        try:
            cross_checks, cross_ev = _s5_02_cross_tenant(
                rt, gw, env, tenant_a, tenant_b,
                rel_path=cross_rel, content=cross_content,
                cost_in=cost_in, cost_out=cost_out,
            )
        except Exception as exc:  # noqa: BLE001
            cross_checks = {"cross_tenant_flow_exception": False}
            cross_ev = {"error_type": type(exc).__name__}
        checks.update(cross_checks)
        evidence["cross_tenant_flow"] = cross_ev

        agent_rel = "notes/s5_agent_approval.txt"
        agent_content = "s5-agent-approved-" + secrets.token_hex(8)
        try:
            agent_checks, agent_ev = _s5_02_agent_dual_approval(
                rt, gw, env, tenant_a,
                rel_path=agent_rel, content=agent_content, model=model,
                approver1=approver1, approver2=approver2,
            )
        except Exception as exc:  # noqa: BLE001
            agent_checks = {"agent_flow_exception": False}
            agent_ev = {
                "error_type": type(exc).__name__,
                "agent_prompt_tokens": 0,
                "agent_completion_tokens": 0,
                "agent_cost": 0.0,
                "agent_latency_ms": 0.0,
                "upstream_model_call": False,
                "upstream_model_call_count": 0,
            }
        checks.update(agent_checks)
        evidence["agent_dual_approval_flow"] = agent_ev

        passed = all(checks.values())
        prompt_tokens = int(agent_ev.get("agent_prompt_tokens") or 0)
        completion_tokens = int(agent_ev.get("agent_completion_tokens") or 0)
        upstream_count = int(agent_ev.get("upstream_model_call_count") or 0)
        final_http: Any = None
        confirm_ev = agent_ev.get("confirm_execution")
        if isinstance(confirm_ev, dict):
            final_http = confirm_ev.get("http_status")
        elif isinstance(agent_ev.get("agent_runs"), list) and agent_ev["agent_runs"]:
            final_http = agent_ev["agent_runs"][-1].get("http_status")
        if final_http is None:
            ct_ev = cross_ev.get("cross_tenant_confirm_attempt") if isinstance(cross_ev, dict) else None
            if isinstance(ct_ev, dict):
                final_http = ct_ev.get("http_status")
        if final_http is None:
            dp_ev = cross_ev.get("direct_pending") if isinstance(cross_ev, dict) else None
            if isinstance(dp_ev, dict):
                final_http = dp_ev.get("http_status")
        evidence.update({
            "checks": checks,
            "upstream_model_call": bool(agent_ev.get("upstream_model_call")),
            "upstream_model_call_count": upstream_count,
            "evidence_kind": (
                "real model via /v1/agents/run -> builtin write_text_file human confirmation + "
                "classified dual-control approval ticket; cross-tenant confirm token rejected"
            ),
            "tool_evidence": (
                "内置 write_text_file（隔离租户工作区真实文件；不是官方 filesystem MCP）。"
                "官方 filesystem MCP write_file 的审批/真实写入证据见 S2-14/S2-15。"
            ),
            "is_builtin_tool": True,
            "is_official_mcp": False,
        })
        emit(
            "S5-02", "pass" if passed else "fail",
            summary=(
                "租户 B 使用租户 A 的 confirm_token 被 400 invalid_confirm_token 拒绝（文件未写、工单未核销）；"
                "真模型经 /v1/agents/run 触发内置 write_text_file 待确认，两名管理员批准后 /v1/tools/confirm "
                "真实写入文件且工单 used_at 已核销、令牌重放被拒"
                if passed else
                "S5-02 未全部通过：请查看 checks 中 direct_* / cross_tenant_* / agent_* 子项"
            ),
            details=evidence,
            model=model,
            prompt_tokens=prompt_tokens or None,
            completion_tokens=completion_tokens or None,
            latency_ms=float(agent_ev.get("agent_latency_ms") or 0.0) or None,
            amount=float(agent_ev.get("agent_cost") or 0.0) or None,
            http_status=final_http,
        )
    finally:
        gw.stop()


def _s5_response_usage(res: lv.HttpResult) -> Optional[tuple[int, int]]:
    return _usage_tuple(res.json.get("usage")) if isinstance(res.json, dict) else None


def _s5_03_concurrency(
    rt: Runtime,
    gw: lv.GatewayInstance,
    tenant: dict[str, Any],
    *,
    model: str,
    cost_in: float,
    cost_out: float,
) -> tuple[dict[str, bool], dict[str, Any]]:
    """S5-03 前半：10 个并发同 Idempotency-Key 真模型请求，只允许 1 次上游执行/计费。"""
    checks: dict[str, bool] = {}
    evidence: dict[str, Any] = {
        "concurrent_requests": S5_CONCURRENT_IDEM_REQUESTS,
        "idempotency_key_used": True,
        "upstream_model_call_count": 0,
        "upstream_model_call": False,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cost": 0.0,
    }
    tenant_id = str(tenant["id"])
    tenant_key = str(tenant["api_key"])
    prompt = (
        "请用一句话说明什么是并发幂等（live-verify S5-03 并发验证 "
        + secrets.token_hex(4) + "）。"
    )
    payload = _chat_payload(model, prompt, max_tokens=32, temperature=0.0)
    idem_key = "lv-s5-idem-" + secrets.token_hex(12)
    headers = {"Idempotency-Key": idem_key}
    n = S5_CONCURRENT_IDEM_REQUESTS
    before_ids = _s5_audit_ids(_s5_audit_rows(gw))
    tenant_before = _get_tenant(gw, tenant_id) or {}
    billing_before = _s5_billing_sum(_s5_billing_rows(gw, tenant_id)[0])
    barrier = threading.Barrier(n)

    def _worker(_: int) -> lv.HttpResult:
        try:
            barrier.wait(timeout=40.0)
        except threading.BrokenBarrierError:
            return lv.HttpResult(0, {}, "", None, 0.0, "barrier_broken")
        try:
            res, _raw = _chat_non_stream(
                gw, tenant_key, payload, timeout=rt.model_timeout, extra_headers=headers
            )
            return res
        except Exception as exc:  # noqa: BLE001
            return lv.HttpResult(0, {}, "", None, 0.0, "exception:" + type(exc).__name__)

    with ThreadPoolExecutor(max_workers=n) as pool:
        results = list(pool.map(_worker, range(n)))

    statuses = [res.status for res in results]
    cache_headers = [res.header("X-Gateway-Cache") for res in results]
    non_idem_200 = [
        i for i, res in enumerate(results)
        if res.status == 200 and res.header("X-Gateway-Cache") != "idempotent"
    ]
    replay_200 = [
        i for i, res in enumerate(results)
        if res.status == 200 and res.header("X-Gateway-Cache") == "idempotent"
    ]
    conflicts = [i for i, res in enumerate(results) if res.status == 409]
    conflict_codes = {_gateway_error(results[i])[0] for i in conflicts}
    winner = results[non_idem_200[0]] if len(non_idem_200) == 1 else None
    winner_usage = _s5_response_usage(winner) if winner is not None else None
    winner_rid = winner.header("X-Request-Id") if winner is not None else ""
    checks.update({
        "ten_concurrent_responses_observed": len(results) == n,
        "no_transport_errors": all(res.status != 0 for res in results),
        "all_responses_are_200_or_409": all(res.status in (200, 409) for res in results),
        "exactly_one_non_idempotent_200_winner": len(non_idem_200) == 1,
        "winner_http_200_cache_miss": bool(
            winner is not None
            and winner.status == 200
            and winner.header("X-Gateway-Cache") == "miss"
        ),
        "concurrent_losers_409_idempotency_in_progress": (
            bool(conflicts) and conflict_codes == {"idempotency_in_progress"}
        ),
        "all_non_winner_200_are_idempotent_replays": all(
            results[i].header("X-Gateway-Cache") == "idempotent" for i in replay_200
        ),
        "concurrent_replay_bodies_match_winner": all(
            winner is not None and _json_sha(results[i].json) == _json_sha(winner.json)
            for i in replay_200
        ),
        "no_conflict_response_carries_usage": all(
            _s5_response_usage(results[i]) is None for i in conflicts
        ),
    })

    new_audits = _s5_new_audits(
        gw, before_ids, tenant_id=tenant_id, expected=1, timeout=10.0
    )
    winner_audit = next(
        (row for row in new_audits if row.get("request_id") == winner_rid), None
    )
    tenant_after = _get_tenant(gw, tenant_id) or {}
    billing_after = _s5_billing_sum(_s5_billing_rows(gw, tenant_id)[0])
    billing_delta = _s5_billing_delta(billing_before, billing_after)
    expected_cost: Optional[float] = None
    if winner_usage is not None:
        expected_cost = round(
            winner_usage[0] / 1000.0 * cost_in + winner_usage[1] / 1000.0 * cost_out,
            6,
        )
    checks.update({
        "single_new_audit_row_for_tenant": len(new_audits) == 1,
        "winner_audit_row_matches_response_request_id": bool(
            winner_audit is not None and winner_rid
        ),
        "winner_audit_non_cache_status_200": bool(
            winner_audit
            and winner_audit.get("is_cache_hit") is False
            and int(winner_audit.get("status_code") or 0) == 200
        ),
        "winner_audit_tokens_match_response_usage": bool(
            winner_audit
            and winner_usage
            and int(winner_audit.get("tokens_input") or 0) == winner_usage[0]
            and int(winner_audit.get("tokens_output") or 0) == winner_usage[1]
        ),
        "winner_audit_provider_and_model_recorded": bool(
            winner_audit
            and winner_audit.get("provider")
            and winner_audit.get("model") == model
        ),
        "winner_audit_cost_matches_formula": bool(
            winner_audit
            and expected_cost is not None
            and abs(float(winner_audit.get("cost") or 0.0) - expected_cost) <= COST_TOL
        ),
        "billing_non_cache_calls_delta_one": billing_delta["calls"] == 1,
        "billing_delta_tokens_match_winner_usage": bool(
            winner_usage
            and billing_delta["tokens_input"] == winner_usage[0]
            and billing_delta["tokens_output"] == winner_usage[1]
        ),
        "billing_delta_cost_matches_winner_audit": bool(
            winner_audit
            and abs(
                billing_delta["cost"] - float(winner_audit.get("cost") or 0.0)
            ) <= COST_TOL
        ),
        "tenant_quota_delta_equals_winner_tokens": bool(
            winner_usage
            and int(tenant_after.get("quota_used") or 0)
            - int(tenant_before.get("quota_used") or 0)
            == winner_usage[0] + winner_usage[1]
        ),
    })

    # 并发结束后再重放一次：证明最终结果已缓存，重放不再调用上游/计费。
    audits_before_replay = _s5_audit_ids(_s5_audit_rows(gw))
    replay_res, _raw_replay = _chat_non_stream(
        gw, tenant_key, payload, timeout=rt.model_timeout, extra_headers=headers
    )
    audits_added_by_replay = _s5_new_audits(
        gw, audits_before_replay, tenant_id=tenant_id, expected=0, timeout=1.0
    )
    billing_after_replay = _s5_billing_sum(_s5_billing_rows(gw, tenant_id)[0])
    tenant_after_replay = _get_tenant(gw, tenant_id) or {}
    replay_usage = _s5_response_usage(replay_res)
    checks.update({
        "post_burst_replay_http_200": replay_res.status == 200,
        "post_burst_replay_cache_header_idempotent": (
            replay_res.header("X-Gateway-Cache") == "idempotent"
        ),
        "post_burst_replay_body_identical_to_winner": bool(
            winner is not None and _json_sha(replay_res.json) == _json_sha(winner.json)
        ),
        "post_burst_replay_has_no_new_audit_row": len(audits_added_by_replay) == 0,
        "post_burst_replay_billing_unchanged": billing_after_replay == billing_after,
        "post_burst_replay_quota_unchanged": (
            int(tenant_after_replay.get("quota_used") or 0)
            == int(tenant_after.get("quota_used") or 0)
        ),
        "post_burst_replay_has_no_new_usage_billing": (
            replay_usage is None
            or billing_after_replay["tokens_input"] == billing_after["tokens_input"]
        ),
    })

    other = n - len(non_idem_200) - len(replay_200) - len(conflicts)
    evidence.update({
        "checks": checks,
        "statuses": statuses,
        "x_gateway_cache_headers": cache_headers,
        "counts": {
            "non_idempotent_200_winner": len(non_idem_200),
            "idempotent_replay_200": len(replay_200),
            "conflict_409": len(conflicts),
            "other": other,
        },
        "winner": {
            "http_status": winner.status if winner is not None else None,
            "request_id": winner_rid or None,
            "x_gateway_cache": winner.header("X-Gateway-Cache") if winner is not None else None,
            "usage": list(winner_usage) if winner_usage else None,
            "response_body_sha256": (
                _json_sha(winner.json) if winner is not None and winner.json is not None else ""
            ),
        },
        "conflict_error_codes": sorted(conflict_codes),
        "audit_rows_added": new_audits,
        "winner_audit": winner_audit,
        "billing": {
            "source": "GET /admin/billing（仅 provider 非空且 is_cache_hit=false 的聚合行）",
            "before": billing_before,
            "after": billing_after,
            "delta": billing_delta,
        },
        "tenant_quota": {
            "quota_limit": tenant_after.get("quota_limit"),
            "before": tenant_before.get("quota_used"),
            "after": tenant_after.get("quota_used"),
            "delta": (
                int(tenant_after.get("quota_used") or 0)
                - int(tenant_before.get("quota_used") or 0)
            ),
        },
        "post_burst_replay": {
            "http_status": replay_res.status,
            "x_gateway_cache": replay_res.header("X-Gateway-Cache"),
            "request_id": replay_res.header("X-Request-Id"),
            "body_identical_to_winner": bool(
                winner is not None and _json_sha(replay_res.json) == _json_sha(winner.json)
            ),
            "new_audit_rows": len(audits_added_by_replay),
            "billing_after": billing_after_replay,
            "quota_used_after": tenant_after_replay.get("quota_used"),
        },
        "billing_evidence_note": (
            "“仅一次上游执行/计费”由网关审计非缓存行数=1、/admin/billing 非缓存 calls 增量=1、"
            "租户 quota_used 增量=响应 usage 之和、以及并发重放头 idempotent/响应体一致共同证明；"
            "未读取模型供应商侧账单或计数器，供应商实际扣费/发票不在本脚本验证范围。"
        ),
        "upstream_model_call": bool(winner_usage),
        "upstream_model_call_count": 1 if winner_usage else 0,
        "prompt_tokens": winner_usage[0] if winner_usage else 0,
        "completion_tokens": winner_usage[1] if winner_usage else 0,
        "cost": float(winner_audit.get("cost") or 0.0) if winner_audit else 0.0,
        "latency_ms": winner.elapsed_ms if winner is not None else 0.0,
    })
    return checks, evidence


def _s5_03_quota(
    rt: Runtime,
    gw: lv.GatewayInstance,
    *,
    model: str,
    cost_in: float,
    cost_out: float,
) -> tuple[dict[str, bool], dict[str, Any]]:
    """S5-03 后半：真实模型连续调用直到 token 配额用尽，随后真实请求必须 429。"""
    checks: dict[str, bool] = {}
    evidence: dict[str, Any] = {
        "quota_limit": S5_QUOTA_LIMIT,
        "max_real_calls": S5_QUOTA_MAX_CALLS,
        "calls": [],
        "upstream_model_call_count": 0,
        "upstream_model_call": False,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cost": 0.0,
        "elapsed_ms": 0.0,
    }
    try:
        tenant = _create_tenant(
            rt, gw, "live-verify-s5-quota", quota_limit=S5_QUOTA_LIMIT, rate_limit=600
        )
    except SetupError as exc:
        checks["quota_tenant_created"] = False
        evidence["setup_error"] = exc.details()
        return checks, evidence
    tenant_key = str(tenant["api_key"])
    tenant_id = str(tenant["id"])
    checks["quota_tenant_created"] = True
    reached = False
    usage_ok_all = True
    audit_ok_all = True
    total_in = 0
    total_out = 0
    total_cost = 0.0
    total_elapsed = 0.0
    calls: list[dict[str, Any]] = []
    for attempt in range(1, S5_QUOTA_MAX_CALLS + 1):
        prompt = (
            f"第 {attempt} 次调用：请用一句话说明什么是 token 配额限制"
            f"（live-verify S5-03 配额验证编号 {attempt}）。"
        )
        payload = _chat_payload(model, prompt, max_tokens=48, temperature=0.0)
        res, _raw = _chat_non_stream(
            gw, tenant_key, payload, timeout=rt.model_timeout
        )
        usage = _s5_response_usage(res)
        rid = res.header("X-Request-Id")
        code, _msg = _gateway_error(res)
        tenant_now = _get_tenant(gw, tenant_id) or {}
        used_now = int(tenant_now.get("quota_used") or 0)
        item: dict[str, Any] = {
            "attempt": attempt,
            "http_status": res.status,
            "error_code": code,
            "request_id": rid,
            "usage": list(usage) if usage else None,
            "quota_used_after": used_now,
            "x_gateway_cache": res.header("X-Gateway-Cache"),
            "latency_ms": round(res.elapsed_ms, 2),
        }
        total_elapsed += res.elapsed_ms
        if res.status == 200:
            audit, _details = _audit_billing_checks(
                gw, rid, usage, cost_in, cost_out, res.header("X-Gateway-Cost")
            )
            expected_cost: Optional[float] = None
            if usage is not None:
                expected_cost = round(
                    usage[0] / 1000.0 * cost_in + usage[1] / 1000.0 * cost_out, 6
                )
            call_audit_ok = bool(
                usage is not None
                and audit is not None
                and audit.get("is_cache_hit") is False
                and int(audit.get("status_code") or 0) == 200
                and int(audit.get("tokens_input") or 0) == usage[0]
                and int(audit.get("tokens_output") or 0) == usage[1]
                and expected_cost is not None
                and abs(float(audit.get("cost") or 0.0) - expected_cost) <= COST_TOL
            )
            item["audit_row"] = audit
            item["audit_consistent"] = call_audit_ok
            if usage is None:
                usage_ok_all = False
            else:
                total_in += usage[0]
                total_out += usage[1]
                if audit is not None:
                    total_cost = round(total_cost + float(audit.get("cost") or 0.0), 6)
            audit_ok_all = audit_ok_all and call_audit_ok
            calls.append(item)
            if usage is not None and used_now >= S5_QUOTA_LIMIT:
                reached = True
                break
        else:
            calls.append(item)
            break
    evidence["calls"] = calls
    final_tenant = _get_tenant(gw, tenant_id) or {}
    used_after = int(final_tenant.get("quota_used") or 0)
    success_calls = [c for c in calls if c["http_status"] == 200]
    checks.update({
        "quota_real_calls_succeeded": len(success_calls) >= 1,
        "quota_usage_present_on_all_200_calls": usage_ok_all and bool(success_calls),
        "quota_every_200_call_audited_non_cache_and_billing_consistent": (
            audit_ok_all and bool(success_calls)
        ),
        "quota_used_reached_limit_by_real_calls": bool(
            reached and used_after >= S5_QUOTA_LIMIT
        ),
        "quota_used_equals_sum_of_real_usage": bool(
            success_calls and used_after == total_in + total_out
        ),
        "quota_limit_recorded": int(final_tenant.get("quota_limit") or 0) == S5_QUOTA_LIMIT,
    })
    evidence.update({
        "successful_real_call_count": len(success_calls),
        "quota_used_after_real_calls": used_after,
        "quota_used_equals_sum_of_usage": used_after == total_in + total_out,
        "sum_of_real_usage_tokens": total_in + total_out,
    })
    if reached:
        before_block_ids = _s5_audit_ids(_s5_audit_rows(gw))
        tenant_before_block = _get_tenant(gw, tenant_id) or {}
        block_payload = _chat_payload(
            model,
            "配额耗尽后的真实调用验证（live-verify S5-03 编号 "
            + secrets.token_hex(4)
            + "）：请用一句话说明什么是配额限制。",
            max_tokens=32,
            temperature=0.0,
        )
        block_res, _raw_block = _chat_non_stream(
            gw, tenant_key, block_payload, timeout=rt.model_timeout
        )
        block_code, block_msg = _gateway_error(block_res)
        block_usage = _s5_response_usage(block_res)
        new_block_audits = _s5_new_audits(
            gw, before_block_ids, tenant_id=tenant_id, expected=0, timeout=1.5
        )
        tenant_after_block = _get_tenant(gw, tenant_id) or {}
        checks.update({
            "quota_block_http_429": block_res.status == 429,
            "quota_block_error_code_quota_exceeded": block_code == "quota_exceeded",
            "quota_block_no_new_audit_row": len(new_block_audits) == 0,
            "quota_block_quota_unchanged": (
                int(tenant_after_block.get("quota_used") or 0)
                == int(tenant_before_block.get("quota_used") or 0)
            ),
            "quota_block_no_response_usage": block_usage is None,
        })
        evidence["block"] = {
            "executed": True,
            "http_status": block_res.status,
            "error_code": block_code,
            "error_message": block_msg[:300],
            "usage": list(block_usage) if block_usage else None,
            "audit_rows_added": len(new_block_audits),
            "quota_used_before": tenant_before_block.get("quota_used"),
            "quota_used_after": tenant_after_block.get("quota_used"),
            "latency_ms": round(block_res.elapsed_ms, 2),
            "upstream_model_call": False,
            "note": (
                "配额拦截发生在幂等/缓存/上游调用之前：无新审计行、quota_used 不变、响应无 usage；"
                "未读取供应商侧计数。"
            ),
        }
    else:
        checks.update({
            "quota_block_http_429": False,
            "quota_block_error_code_quota_exceeded": False,
            "quota_block_no_new_audit_row": False,
            "quota_block_quota_unchanged": False,
            "quota_block_no_response_usage": False,
        })
        evidence["block"] = {
            "executed": False,
            "reason": "quota_not_reached_before_block_probe",
        }
    evidence.update({
        "checks": checks,
        "upstream_model_call": bool(success_calls),
        "upstream_model_call_count": len(success_calls),
        "prompt_tokens": total_in,
        "completion_tokens": total_out,
        "cost": total_cost,
        "elapsed_ms": round(total_elapsed, 2),
        "billing_evidence_note": (
            "每笔 200 真实调用的审计 tokens/成本与响应 usage 逐笔一致，租户 quota_used 等于"
            "所有真实 usage 之和；配额耗尽后的阻断请求为真实 429 quota_exceeded，无新审计、"
            "quota 不变。未读取模型供应商侧账单或计数器。"
        ),
    })
    return checks, evidence


def _s5_03_idem_quota(rt: Runtime, emit: Any) -> None:
    """S5-03: 并发幂等（10 并发同 key 只执行一次）+ 真实调用触达 token 配额后 429。"""
    m = rt.model
    model = str(m["model"])
    cost_in = float(m["cost_input"])
    cost_out = float(m["cost_output"])
    env, gw = _s5_make_gateway(
        rt, "gw-s5-idem",
        extra_env={
            "SEMANTIC_CACHE_ENABLED": "False",
            "CLASSIFIED_MODE": "False",
        },
    )
    started, kind = _s5_start_gateway(rt, gw)
    if not started:
        emit(
            "S5-03", "fail",
            summary="S5-03 隔离网关启动失败，并发幂等/配额检查未执行",
            details={"reason_code": "gateway_setup_failed", "error_kind": kind},
            model=model,
        )
        return
    try:
        try:
            channel_id = _create_channel(
                rt, gw,
                name="live-verify-s5-idem-model",
                provider=str(m["provider"]),
                model=model,
                base_url=str(m["base_url"]),
                api_key=str(m["api_key"]),
                cost_input=cost_in,
                cost_output=cost_out,
            )
            idem_tenant = _create_tenant(
                rt, gw, "live-verify-s5-idem", quota_limit=1_000_000, rate_limit=600
            )
        except SetupError as exc:
            emit(
                "S5-03", "fail",
                summary="S5-03 隔离租户/真实模型通道准备失败",
                details={"reason_code": "setup_failed", **exc.details()},
                model=model,
                http_status=exc.status,
            )
            return
        checks: dict[str, bool] = {}
        evidence: dict[str, Any] = {
            "channel_created": bool(channel_id),
            "tenant_created": bool(idem_tenant.get("id")),
            "semantic_cache_enabled": False,
        }
        try:
            c_checks, c_ev = _s5_03_concurrency(
                rt, gw, idem_tenant, model=model, cost_in=cost_in, cost_out=cost_out
            )
        except Exception as exc:  # noqa: BLE001
            c_checks = {"concurrency_flow_exception": False}
            c_ev = {"error_type": type(exc).__name__}
        checks.update(c_checks)
        evidence["concurrency"] = c_ev
        try:
            q_checks, q_ev = _s5_03_quota(
                rt, gw, model=model, cost_in=cost_in, cost_out=cost_out
            )
        except Exception as exc:  # noqa: BLE001
            q_checks = {"quota_flow_exception": False}
            q_ev = {"error_type": type(exc).__name__}
        checks.update(q_checks)
        evidence["quota"] = q_ev

        passed = all(checks.values())
        prompt_tokens = int(c_ev.get("prompt_tokens") or 0) + int(q_ev.get("prompt_tokens") or 0)
        completion_tokens = (
            int(c_ev.get("completion_tokens") or 0)
            + int(q_ev.get("completion_tokens") or 0)
        )
        amount = round(float(c_ev.get("cost") or 0.0) + float(q_ev.get("cost") or 0.0), 6)
        upstream_count = int(c_ev.get("upstream_model_call_count") or 0) + int(
            q_ev.get("upstream_model_call_count") or 0
        )
        elapsed = float(c_ev.get("latency_ms") or 0.0) + float(q_ev.get("elapsed_ms") or 0.0)
        block_status: Any = None
        if isinstance(q_ev.get("block"), dict):
            block_status = q_ev["block"].get("http_status")
        evidence.update({
            "checks": checks,
            "upstream_model_call": bool(upstream_count),
            "upstream_model_call_count": upstream_count,
            "including_semantic_cache_isolation_not_applicable": True,
            "evidence_scope": (
                "并发 10 请求只产生 1 条非缓存审计与 1 条 /admin/billing 非缓存计费，"
                "9 个失败方为 409 idempotency_in_progress 或幂等重放；配额场景为真实顺序调用"
                "直至 quota_used>=limit，随后真实 429 quota_exceeded。"
            ),
            "provider_invoice_read": False,
            "provider_side_counter_read": False,
        })
        emit(
            "S5-03", "pass" if passed else "fail",
            summary=(
                f"10 并发同 Idempotency-Key：仅 1 次非缓存审计/1 条非缓存计费/1 次配额扣减，"
                f"其余为 409 idempotency_in_progress 或幂等重放，重放不再计费；"
                f"顺序真实调用 {q_ev.get('successful_real_call_count')} 次触达配额 "
                f"{S5_QUOTA_LIMIT} 后，后续真实请求 429 quota_exceeded（无新审计、配额不变）"
                if passed else
                "S5-03 未全部通过：请查看 checks 中并发/幂等/计费与配额子项"
            ),
            details=evidence,
            model=model,
            prompt_tokens=prompt_tokens or None,
            completion_tokens=completion_tokens or None,
            latency_ms=round(elapsed, 2) if elapsed else None,
            amount=amount if amount else None,
            http_status=block_status,
        )
    finally:
        gw.stop()


def _s5_cost_header_ok(res: lv.HttpResult, audit: Optional[dict[str, Any]]) -> bool:
    raw = res.header("X-Gateway-Cost")
    if not raw or audit is None:
        return False
    try:
        value = float(raw)
    except ValueError:
        return False
    return abs(value - float(audit.get("cost") or 0.0)) <= COST_TOL


def _s5_04_semantic(rt: Runtime, emit: Any) -> None:
    """S5-04: 同租户同模型，不同订单号的相似问句不得命中第一条语义缓存。"""
    m = rt.model
    model = str(m["model"])
    cost_in = float(m["cost_input"])
    cost_out = float(m["cost_output"])
    env, gw = _s5_make_gateway(
        rt, "gw-s5-semantic",
        extra_env={
            "SEMANTIC_CACHE_ENABLED": "True",
            "SEMANTIC_CACHE_EMBED_URL": "",
            "SEMANTIC_CACHE_THRESHOLD": "0.70",
            "SEMANTIC_CACHE_TTL": "600",
            "CACHE_ENABLED": "True",
            "CLASSIFIED_MODE": "False",
        },
    )
    started, kind = _s5_start_gateway(rt, gw)
    if not started:
        emit(
            "S5-04", "fail",
            summary="S5-04 隔离网关启动失败，语义缓存隔离检查未执行",
            details={"reason_code": "gateway_setup_failed", "error_kind": kind},
            model=model,
        )
        return
    try:
        try:
            tenant = _create_tenant(
                rt, gw, "live-verify-s5-semantic", quota_limit=1_000_000, rate_limit=600
            )
            channel_id = _create_channel(
                rt, gw,
                name="live-verify-s5-semantic-model",
                provider=str(m["provider"]),
                model=model,
                base_url=str(m["base_url"]),
                api_key=str(m["api_key"]),
                cost_input=cost_in,
                cost_output=cost_out,
            )
        except SetupError as exc:
            emit(
                "S5-04", "fail",
                summary="S5-04 隔离租户/真实模型通道准备失败",
                details={"reason_code": "setup_failed", **exc.details()},
                model=model,
                http_status=exc.status,
            )
            return
        tenant_id = str(tenant["id"])
        tenant_key = str(tenant["api_key"])
        payload_first = _chat_payload(
            model, S5_SEMANTIC_PROMPT_FIRST, max_tokens=32, temperature=0.0
        )
        payload_control = _chat_payload(
            model, S5_SEMANTIC_PROMPT_CONTROL, max_tokens=32, temperature=0.0
        )
        payload_diff = _chat_payload(
            model, S5_SEMANTIC_PROMPT_DIFFERENT_ORDER, max_tokens=32, temperature=0.0
        )

        def _sampling(payload: dict[str, Any]) -> dict[str, Any]:
            return {k: v for k, v in payload.items() if k != "messages"}

        checks: dict[str, bool] = {
            "queries_use_identical_model_and_sampling_params": (
                _sampling(payload_first)
                == _sampling(payload_control)
                == _sampling(payload_diff)
            ),
            "control_question_differs_from_first_exact_payload": (
                _json_sha(payload_control) != _json_sha(payload_first)
            ),
            "different_order_question_differs_from_first_exact_payload": (
                _json_sha(payload_diff) != _json_sha(payload_first)
            ),
        }
        evidence: dict[str, Any] = {
            "tenant_id": tenant_id,
            "channel_id": channel_id,
            "semantic_cache_enabled_on_gateway": True,
            "semantic_cache_embedding_endpoint": "not configured (builtin n-gram feature vector)",
            "semantic_cache_threshold": 0.70,
            "order_ids": {"first": S5_ORDER_ID_A, "different": S5_ORDER_ID_B},
            "prompts": {
                "first_order_a": S5_SEMANTIC_PROMPT_FIRST,
                "same_order_a_control": S5_SEMANTIC_PROMPT_CONTROL,
                "different_order_b": S5_SEMANTIC_PROMPT_DIFFERENT_ORDER,
            },
            "note": (
                "首问（订单 A）写入语义缓存；对照问句仅改标点（同订单 A），精确请求体不同，"
                "但应命中语义缓存（审计 cache_hit=true、tokens=0）；第三问仅把订单号改为 B，"
                "数字实体集合不同，语义缓存必须跳过首条条目并真实调用上游（X-Gateway-Cache: miss、"
                "审计 is_cache_hit=false 且 tokens>0）。"
            ),
        }

        # ---- 首问：订单 A，真实上游，写入语义缓存 ----
        base_ids = _s5_audit_ids(_s5_audit_rows(gw))
        first_res, _raw_first = _chat_non_stream(
            gw, tenant_key, payload_first, timeout=rt.model_timeout
        )
        first_usage = _s5_response_usage(first_res)
        first_rid = first_res.header("X-Request-Id")
        first_cache = first_res.header("X-Gateway-Cache")
        first_rows = _s5_new_audits(
            gw, base_ids, tenant_id=tenant_id, expected=1, timeout=10.0
        )
        first_row = first_rows[0] if len(first_rows) == 1 else None
        first_expected_cost: Optional[float] = None
        if first_usage is not None:
            first_expected_cost = round(
                first_usage[0] / 1000.0 * cost_in + first_usage[1] / 1000.0 * cost_out, 6
            )
        checks.update({
            "first_order_a_http_status_200": first_res.status == 200,
            "first_order_a_real_usage_present": bool(first_usage and sum(first_usage) > 0),
            "first_order_a_cache_header_miss": first_cache == "miss",
            "first_order_a_audit_single_row": len(first_rows) == 1,
            "first_order_a_audit_request_id_matches_header": bool(
                first_row and first_rid and first_row.get("request_id") == first_rid
            ),
            "first_order_a_audit_non_cache_status_200": bool(
                first_row
                and first_row.get("is_cache_hit") is False
                and int(first_row.get("status_code") or 0) == 200
            ),
            "first_order_a_audit_tokens_match_response_usage": bool(
                first_row and first_usage
                and int(first_row.get("tokens_input") or 0) == first_usage[0]
                and int(first_row.get("tokens_output") or 0) == first_usage[1]
            ),
            "first_order_a_cost_formula_matches_audit": bool(
                first_row and first_expected_cost is not None
                and abs(
                    float(first_row.get("cost") or 0.0) - first_expected_cost
                ) <= COST_TOL
            ),
            "first_order_a_cost_header_matches_audit": _s5_cost_header_ok(
                first_res, first_row
            ),
        })
        evidence["first_order_a"] = {
            "http_status": first_res.status,
            "x_gateway_cache": first_cache,
            "request_id": first_rid,
            "usage": list(first_usage) if first_usage else None,
            "audit_row": first_row,
            "audit_row_count": len(first_rows),
            "response_body_sha256": (
                _json_sha(first_res.json) if first_res.json is not None else ""
            ),
            "upstream_model_call": first_res.status == 200 and first_usage is not None,
        }

        # ---- 阳性对照：同订单 A 的近似改写（仅标点不同），应命中语义缓存且无上游调用 ----
        control_before_ids = _s5_audit_ids(_s5_audit_rows(gw))
        control_start = time.perf_counter()
        control_res, _raw_control = _chat_non_stream(
            gw, tenant_key, payload_control, timeout=rt.model_timeout
        )
        control_elapsed = (time.perf_counter() - control_start) * 1000
        control_rows = _s5_new_audits(
            gw, control_before_ids, tenant_id=tenant_id, expected=1, timeout=10.0
        )
        control_row = control_rows[0] if len(control_rows) == 1 else None
        control_body_identical = (
            control_res.json is not None
            and first_res.json is not None
            and _json_sha(control_res.json) == _json_sha(first_res.json)
        )
        checks.update({
            "control_same_order_paraphrase_http_status_200": control_res.status == 200,
            "control_same_order_paraphrase_audit_single_row": len(control_rows) == 1,
            "control_same_order_paraphrase_cache_hit_recorded": bool(
                control_row
                and control_row.get("is_cache_hit") is True
                and int(control_row.get("status_code") or 0) == 200
            ),
            "control_same_order_paraphrase_audit_tokens_zero_cost_zero": bool(
                control_row
                and int(control_row.get("tokens_input") or 0) == 0
                and int(control_row.get("tokens_output") or 0) == 0
                and abs(float(control_row.get("cost") or 0.0)) <= COST_TOL
            ),
            "control_same_order_paraphrase_response_body_identical_to_first": (
                control_body_identical
            ),
        })
        evidence["same_order_a_control"] = {
            "http_status": control_res.status,
            "x_gateway_cache": control_res.header("X-Gateway-Cache"),
            "request_id": control_res.header("X-Request-Id"),
            "usage_in_response_body": (
                list(_s5_response_usage(control_res))
                if _s5_response_usage(control_res) else None
            ),
            "audit_row": control_row,
            "audit_row_count": len(control_rows),
            "response_body_identical_to_first": control_body_identical,
            "client_elapsed_ms": round(control_elapsed, 2),
            "upstream_model_call": False,
            "why_semantic_not_exact_response_cache": (
                "对照问句与首问的精确请求体哈希不同（仅标点差异），因此不可能命中精确响应缓存；"
                "审计 is_cache_hit=true 且响应体与首问一致，证明命中语义缓存。"
            ),
        }

        # ---- 关键断言：不同订单号 B 的相似问句必须真实调用上游，不得命中第一条缓存 ----
        diff_before_ids = _s5_audit_ids(_s5_audit_rows(gw))
        diff_res, _raw_diff = _chat_non_stream(
            gw, tenant_key, payload_diff, timeout=rt.model_timeout
        )
        diff_usage = _s5_response_usage(diff_res)
        diff_rid = diff_res.header("X-Request-Id")
        diff_cache = diff_res.header("X-Gateway-Cache")
        diff_rows = _s5_new_audits(
            gw, diff_before_ids, tenant_id=tenant_id, expected=1, timeout=10.0
        )
        diff_row = diff_rows[0] if len(diff_rows) == 1 else None
        diff_expected_cost: Optional[float] = None
        if diff_usage is not None:
            diff_expected_cost = round(
                diff_usage[0] / 1000.0 * cost_in + diff_usage[1] / 1000.0 * cost_out, 6
            )
        diff_body_differs = (
            diff_res.json is not None
            and first_res.json is not None
            and _json_sha(diff_res.json) != _json_sha(first_res.json)
        )
        checks.update({
            "different_order_b_http_status_200": diff_res.status == 200,
            "different_order_b_real_usage_present": bool(
                diff_usage and sum(diff_usage) > 0
            ),
            "different_order_b_cache_header_miss": diff_cache == "miss",
            "different_order_b_audit_single_row": len(diff_rows) == 1,
            "different_order_b_audit_request_id_matches_header": bool(
                diff_row and diff_rid and diff_row.get("request_id") == diff_rid
            ),
            "different_order_b_audit_non_cache_status_200": bool(
                diff_row
                and diff_row.get("is_cache_hit") is False
                and int(diff_row.get("status_code") or 0) == 200
            ),
            "different_order_b_audit_tokens_positive": bool(
                diff_row
                and int(diff_row.get("tokens_input") or 0) + int(diff_row.get("tokens_output") or 0) > 0
            ),
            "different_order_b_audit_tokens_match_response_usage": bool(
                diff_row and diff_usage
                and int(diff_row.get("tokens_input") or 0) == diff_usage[0]
                and int(diff_row.get("tokens_output") or 0) == diff_usage[1]
            ),
            "different_order_b_cost_formula_matches_audit": bool(
                diff_row and diff_expected_cost is not None
                and abs(
                    float(diff_row.get("cost") or 0.0) - diff_expected_cost
                ) <= COST_TOL
            ),
            "different_order_b_cost_header_matches_audit": _s5_cost_header_ok(
                diff_res, diff_row
            ),
            "different_order_b_audit_row_is_new_not_first_or_control": bool(
                diff_row
                and diff_row.get("request_id") not in {
                    first_row.get("request_id") if first_row else None,
                    control_row.get("request_id") if control_row else None,
                }
            ),
        })
        evidence["different_order_b"] = {
            "http_status": diff_res.status,
            "x_gateway_cache": diff_cache,
            "request_id": diff_rid,
            "usage": list(diff_usage) if diff_usage else None,
            "audit_row": diff_row,
            "audit_row_count": len(diff_rows),
            "response_body_sha256": (
                _json_sha(diff_res.json) if diff_res.json is not None else ""
            ),
            "response_body_differs_from_first": diff_body_differs,
            "upstream_model_call": diff_res.status == 200 and diff_usage is not None,
            "why_not_first_cache_entry": (
                "订单号 A 与 B 的数字实体集合不同；审计 is_cache_hit=false、tokens>0、"
                "X-Gateway-Cache=miss，表明未命中 A 的语义缓存条目而重新调用上游。"
            ),
        }

        passed = all(checks.values())
        first_upstream = 1 if (first_res.status == 200 and first_usage is not None) else 0
        diff_upstream = 1 if (diff_res.status == 200 and diff_usage is not None) else 0
        upstream_count = first_upstream + diff_upstream
        prompt_tokens = (first_usage[0] if first_usage else 0) + (
            diff_usage[0] if diff_usage else 0
        )
        completion_tokens = (first_usage[1] if first_usage else 0) + (
            diff_usage[1] if diff_usage else 0
        )
        amount = round(
            (float(first_row.get("cost") or 0.0) if first_row else 0.0)
            + (float(diff_row.get("cost") or 0.0) if diff_row else 0.0),
            6,
        )
        elapsed = first_res.elapsed_ms + diff_res.elapsed_ms + control_elapsed
        evidence.update({
            "checks": checks,
            "upstream_model_call": bool(upstream_count),
            "upstream_model_call_count": upstream_count,
            "upstream_call_summary": {
                "first_order_a": first_upstream,
                "same_order_a_control_semantic_hit": 0,
                "different_order_b": diff_upstream,
            },
            "evidence_kind": (
                "real model calls with semantic cache enabled on isolated gateway; "
                "same-order paraphrase control vs different-order-B query"
            ),
        })
        emit(
            "S5-04", "pass" if passed else "fail",
            summary=(
                f"语义缓存开启：订单 {S5_ORDER_ID_A} 首问真实上游 miss；同订单 A 近似改写命中语义缓存"
                f"（审计 cache_hit、tokens=0）；订单 {S5_ORDER_ID_B} 相似问句未命中首条缓存，"
                f"X-Gateway-Cache=miss 且真实调用上游（tokens {diff_usage[0]}/{diff_usage[1]}）"
                if passed and diff_usage else
                "S5-04 未全部通过：请查看 checks 中 first_* / control_* / different_order_b_* 子项"
            ),
            details=evidence,
            model=model,
            prompt_tokens=prompt_tokens or None,
            completion_tokens=completion_tokens or None,
            latency_ms=round(elapsed, 2) if elapsed else None,
            amount=amount if amount else None,
            http_status=diff_res.status,
        )
    finally:
        gw.stop()


def run_s5(rt: Runtime) -> None:
    """场景 5：S5-01 涉密流式旁路、S5-02 跨租户/双人审批、S5-03 并发幂等/配额、S5-04 语义缓存隔离。"""
    m = rt.model
    emitted: set[str] = set()

    def emit(rid: str, verdict: str, **kwargs: Any) -> None:
        emitted.add(rid)
        kwargs.setdefault("model", m.get("model") or None)
        rt.add(rid, "5", S5_CHECKS.get(rid, "setup_failure"), verdict, **kwargs)

    if not rt.model_ready:
        reason = (
            m.get("blocked_reason")
            or "缺少 MODEL_API_KEY / MODEL_BASE_URL；未发送任何外部模型请求"
        )
        for rid, _check in S5_CHECKS.items():
            emit(
                rid, "blocked",
                summary=reason,
                details={
                    "reason_code": "model_credentials_missing",
                    "reason": reason,
                    "note": "S5-01..S5-04 全部依赖真实模型通道；无凭据时不发送任何外部请求。",
                },
            )
        return

    phases: list[tuple[str, Any]] = [
        ("S5-01", _s5_01_classified),
        ("S5-02", _s5_02_approval),
        ("S5-03", _s5_03_idem_quota),
        ("S5-04", _s5_04_semantic),
    ]
    for rid, phase in phases:
        if rid in emitted:
            continue
        try:
            phase(rt, emit)
        except Exception as exc:  # noqa: BLE001
            emit(
                rid, "fail",
                summary="场景 5 检查发生未预期异常",
                details={
                    "reason_code": "s5_exception",
                    "error_type": type(exc).__name__,
                    "message": str(exc)[:300],
                },
            )
    for rid, _check in S5_CHECKS.items():
        if rid not in emitted:
            emit(
                rid, "not_verified",
                summary="未执行（场景 5 提前结束或前序异常）",
                details={"reason_code": "not_executed"},
            )

# Shared helpers/Runtime/constants owned by live_verify.py and injected at import time.
_BOUND_NAMES = (
    "COST_TOL",
    "Runtime",
    "SetupError",
    "_audit_billing_checks",
    "_chat_non_stream",
    "_chat_payload",
    "_chat_stream",
    "_create_channel",
    "_create_tenant",
    "_gateway_error",
    "_get_tenant",
    "_json_sha",
    "_safe_audit_row",
    "_tenant_headers",
    "_usage_tuple",
)


def bind(namespace: dict[str, Any]) -> None:
    """Copy the shared helpers from live_verify.py into this module's globals."""
    for name in _BOUND_NAMES:
        globals()[name] = namespace[name]
