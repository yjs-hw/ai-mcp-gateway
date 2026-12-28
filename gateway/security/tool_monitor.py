"""MCP 工具运行时异常监控：静态可信分级之外的动态行为漂移检测。

对每次工具响应计算运行时异常指标：
  1) 响应体量偏离历史基线（EWMA 基线 + 偏离倍数）
  2) Schema 外字段出现率（注册输入/输出 Schema 之外的新字段占比）
  3) 错误码分布变化（返回错误码集合与历史分布的偏移）

静态分级决定默认信任程度，运行时监控捕捉行为漂移，两者叠加后对异常工具
动态降权或建议人工复核，避免工具投毒后仅靠注册时标签无法感知的问题。
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from typing import Optional

# 异常等级
NORMAL = "normal"
WARNING = "warning"
CRITICAL = "critical"

_locks: dict[str, threading.Lock] = {}


@dataclass
class ToolProfile:
    """单工具运行时画像（进程内维护，可按需持久化）。"""
    tool: str
    baseline_body_bytes: float = 0.0      # 体量基线（EWMA）
    sample_count: int = 0
    schema_fields: set = field(default_factory=set)   # 已知 Schema 字段
    error_codes: dict = field(default_factory=dict)   # 错误码 -> 次数
    anomaly_score: float = 0.0            # 0-1 漂移得分


_profiles: dict[str, ToolProfile] = {}

# 参数
BODY_ALPHA = 0.3          # 体量基线 EWMA 平滑系数
BODY_DRIFT_WARNING = 1.5  # 偏离基线倍数 -> warning
BODY_DRIFT_CRITICAL = 2.5 # 偏离基线倍数 -> critical
SCHEMA_UNKNOWN_WARNING = 0.3   # Schema 外字段占比 -> warning
SCHEMA_UNKNOWN_CRITICAL = 0.6  # Schema 外字段占比 -> critical
ERROR_DIST_SHIFT = 0.5         # 错误码分布偏移幅度 -> warning


def _lock_for(tool: str) -> threading.Lock:
    return _locks.setdefault(tool, threading.Lock())


def _body_bytes(result) -> int:
    try:
        if isinstance(result, str):
            return len(result.encode("utf-8"))
        return len(json.dumps(result, ensure_ascii=False, default=str).encode("utf-8"))
    except Exception:
        return 0


def _schema_fields_of(tool) -> set:
    # 优先读取注册表输入 Schema；无则回退工具对象字段
    try:
        from gateway.mcp import get_registry
        from gateway.database import get_db

        db = next(get_db())
        reg = get_registry(db).list(db)
        db.close()
        for t in reg:
            if t.name == tool:
                schema = t.input_schema or {}
                fields = set(schema.get("properties", {}).keys())
                out = schema.get("output", {})
                if isinstance(out, dict):
                    fields |= set(out.get("properties", {}).keys())
                return fields
    except Exception:
        pass
    return set()


def _extract_fields(result) -> set:
    if isinstance(result, dict):
        return set(result.keys())
    return set()


def _error_codes_of(result) -> list[str]:
    if isinstance(result, dict):
        if result.get("error") or result.get("errors"):
            return [f"err:{result.get('code', 'unknown')}"]
        if result.get("status") and result.get("status") != "ok":
            return [f"status:{result.get('status')}"]
    return []


def observe(tool: str, result) -> tuple[str, float, ToolProfile]:
    """观察一次工具响应，更新画像并返回 (异常等级, 漂移得分, 画像)。"""
    body = _body_bytes(result)
    fields = _extract_fields(result)
    errors = _error_codes_of(result)

    with _lock_for(tool):
        prof = _profiles.setdefault(tool, ToolProfile(tool=tool))
        if prof.sample_count == 0:
            prof.baseline_body_bytes = float(body)
        else:
            prof.baseline_body_bytes = (
                BODY_ALPHA * body + (1 - BODY_ALPHA) * prof.baseline_body_bytes
            )
        prof.sample_count += 1
        if not prof.schema_fields:
            known = _schema_fields_of(tool)
            if known:
                prof.schema_fields = known
        prof.schema_fields |= fields
        for err in errors:
            prof.error_codes[err] = prof.error_codes.get(err, 0) + 1

        # 体量漂移：相对基线（首个样本不判）
        body_score = 0.0
        if prof.sample_count > 3 and prof.baseline_body_bytes > 0:
            ratio = body / prof.baseline_body_bytes
            if ratio >= BODY_DRIFT_CRITICAL or ratio <= 1 / BODY_DRIFT_CRITICAL:
                body_score = 1.0
            elif ratio >= BODY_DRIFT_WARNING or ratio <= 1 / BODY_DRIFT_WARNING:
                body_score = 0.6

        # Schema 外字段率
        schema_score = 0.0
        if prof.schema_fields and fields:
            unknown = len(fields - prof.schema_fields)
            rate = unknown / max(len(fields), 1)
            if rate >= SCHEMA_UNKNOWN_CRITICAL:
                schema_score = 1.0
            elif rate >= SCHEMA_UNKNOWN_WARNING:
                schema_score = 0.6

        # 错误码分布变化：本次出现但历史未出现/占比骤增的错误码
        err_score = 0.0
        if errors:
            total = sum(prof.error_codes.values())
            if total > 3:
                new_errs = [e for e in errors if prof.error_codes.get(e, 0) <= 1]
                if new_errs and len(errors) / max(len(prof.error_codes), 1) >= 0.5:
                    err_score = 0.7

        prof.anomaly_score = max(body_score, schema_score, err_score)
        if prof.anomaly_score >= 0.8:
            level = CRITICAL
        elif prof.anomaly_score >= 0.5:
            level = WARNING
        else:
            level = NORMAL
        return level, round(prof.anomaly_score, 2), prof


def degrade(level: str, risk_level: str) -> str:
    """静态分级 + 运行时监控叠加：返回建议处置（trusted / review / degraded）。"""
    if level == CRITICAL:
        return "degraded"
    if level == WARNING and str(risk_level).lower() in ("medium", "high"):
        return "review"
    return "trusted"


def profile(tool: str) -> Optional[ToolProfile]:
    return _profiles.get(tool)


def reset() -> None:
    _profiles.clear()


def snapshot() -> list[dict]:
    return [
        {
            "tool": p.tool,
            "baseline_body_bytes": round(p.baseline_body_bytes, 1),
            "sample_count": p.sample_count,
            "schema_fields": sorted(p.schema_fields)[:8],
            "error_codes": p.error_codes,
            "anomaly_score": p.anomaly_score,
        }
        for p in _profiles.values()
    ]
