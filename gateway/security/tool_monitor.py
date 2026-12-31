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
import time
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
    critical_since: float = 0.0            # 首次进入 critical 的 monotonic 时间
    updated_at: float = 0.0


_profiles: dict[str, ToolProfile] = {}

# 参数
BODY_ALPHA = 0.3          # 体量基线 EWMA 平滑系数
BODY_DRIFT_WARNING = 1.5  # 偏离基线倍数 -> warning
BODY_DRIFT_CRITICAL = 2.5 # 偏离基线倍数 -> critical
SCHEMA_UNKNOWN_WARNING = 0.3   # Schema 外字段占比 -> warning
SCHEMA_UNKNOWN_CRITICAL = 0.6  # Schema 外字段占比 -> critical
ERROR_DIST_SHIFT = 0.5         # 错误码分布偏移幅度 -> warning
QUARANTINE_TTL = 300.0         # critical 隔离的最长时间，之后放行一次探测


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
    """读取工具**输出** Schema 字段名；没有显式输出 Schema 时返回空集。

    注意：工具入参字段（input_schema.properties）不能拿来和响应键比较，
    否则内置 read_text_file 等正常返回会被误判为 100% 未知字段漂移。
    """
    try:
        from gateway.database import SessionLocal
        from gateway.models import ToolRegistry

        db = SessionLocal()
        try:
            t = db.query(ToolRegistry).filter(ToolRegistry.name == tool).first()
            if t is None:
                return set()
            raw = getattr(t, "output_schema", "") or "{}"
            if not raw:
                return set()
            schema = json.loads(raw) if isinstance(raw, str) else raw
            if not isinstance(schema, dict):
                return set()
            props = schema.get("properties")
            return set(props.keys()) if isinstance(props, dict) else set()
        finally:
            db.close()
    except Exception:  # noqa: BLE001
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
        old_baseline = prof.baseline_body_bytes
        old_samples = prof.sample_count
        if not prof.schema_fields:
            prof.schema_fields = _schema_fields_of(tool)
        unknown = fields - prof.schema_fields if prof.schema_fields else set()

        # 体量漂移：用更新前的基线计算，避免大漂移被自身 EWMA 稀释
        body_score = 0.0
        if old_samples > 3 and old_baseline > 0:
            ratio = body / old_baseline
            if ratio >= BODY_DRIFT_CRITICAL or ratio <= 1 / BODY_DRIFT_CRITICAL:
                body_score = 1.0
            elif ratio >= BODY_DRIFT_WARNING or ratio <= 1 / BODY_DRIFT_WARNING:
                body_score = 0.6
        if prof.sample_count == 0:
            prof.baseline_body_bytes = float(body)
        else:
            prof.baseline_body_bytes = (
                BODY_ALPHA * body + (1 - BODY_ALPHA) * prof.baseline_body_bytes
            )
        prof.sample_count += 1
        for err in errors:
            prof.error_codes[err] = prof.error_codes.get(err, 0) + 1

        # Schema 外字段率
        schema_score = 0.0
        if unknown and fields:
            rate = len(unknown) / max(len(fields), 1)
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
        now = time.monotonic()
        prof.updated_at = now
        if level == CRITICAL:
            if prof.critical_since == 0.0 or now - prof.critical_since >= QUARANTINE_TTL:
                prof.critical_since = now
        else:
            prof.critical_since = 0.0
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


def is_quarantined(tool: str, ttl: float = QUARANTINE_TTL) -> bool:
    """critical 画像在 TTL 内隔离该工具；超时后放行一次探测以验证是否恢复。"""
    prof = _profiles.get(tool)
    if prof is None or prof.anomaly_score < 0.8 or prof.critical_since <= 0:
        return False
    return (time.monotonic() - prof.critical_since) < ttl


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
