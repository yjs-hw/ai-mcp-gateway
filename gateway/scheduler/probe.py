"""主动健康探测：定时/手动向上游发送极小请求，提前发现故障并触发恢复。

被动 EMA 只能等业务请求失败后学习；主动探针用于：
- 后台定时探测（默认关闭，避免对上游产生额外成本）；
- 管理员一键探测（``POST /admin/channels/{id}/probe``）；
- 探测成功会累计成功观测，帮助熔断器在冷却后恢复。
"""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime

from sqlalchemy.orm import Session

from gateway.adapters import get_adapter
from gateway.adapters.base import AdapterError
from gateway.config import settings
from gateway.governance import circuit_breaker
from gateway.governance.adaptive_timeout import record_latency
from gateway.models import ModelChannel
from gateway.monitor import probe_metrics
from gateway.scheduler.health import update_observations

logger = logging.getLogger(__name__)

_task: asyncio.Task | None = None


async def probe_channel(db: Session, channel: ModelChannel) -> dict:
    """对单个通道发送最小 chat 请求并更新健康观测。"""
    adapter = get_adapter(channel)
    prompt = settings.health_probe_prompt or "ping"
    payload = {
        "model": channel.model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 1,
        "temperature": 0,
        "stream": False,
    }
    timeout = float(settings.health_probe_timeout or 8.0)
    start = time.perf_counter()
    ok = False
    error = ""
    latency = 0.0
    try:
        data = await adapter.chat(payload, timeout)
        latency = (time.perf_counter() - start) * 1000
        ok = isinstance(data, dict) and not data.get("error")
        if not ok:
            error = str((data or {}).get("error") or "empty response")
    except AdapterError as exc:
        latency = (time.perf_counter() - start) * 1000
        error = str(exc)
    except Exception as exc:  # noqa: BLE001
        latency = (time.perf_counter() - start) * 1000
        error = f"probe error: {exc}"

    if ok:
        circuit_breaker.record_success(channel.id)
        update_observations(channel, True, latency)
        probe_metrics.record(channel.provider, True, latency)
    else:
        circuit_breaker.record_failure(channel.id)
        update_observations(channel, False, latency)
        probe_metrics.record(channel.provider, False, latency)
    record_latency(channel.id, latency)
    channel.last_probe_at = datetime.utcnow()
    channel.last_probe_ok = bool(ok)
    try:
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
    return {
        "channel_id": channel.id,
        "name": channel.name,
        "ok": bool(ok),
        "latency_ms": round(latency, 2),
        "error": error,
        "probed_at": channel.last_probe_at.isoformat() if channel.last_probe_at else None,
    }


async def probe_all(db: Session) -> list[dict]:
    channels = (
        db.query(ModelChannel)
        .filter(
            ModelChannel.enabled.is_(True),
            ModelChannel.capabilities.contains("chat"),
        )
        .all()
    )
    out: list[dict] = []
    for channel in channels:
        out.append(await probe_channel(db, channel))
    return out


async def probe_loop() -> None:
    """后台周期探测任务。"""
    from gateway.database import SessionLocal

    while True:
        try:
            await asyncio.sleep(max(10, int(settings.health_probe_interval or 60)))
            db = SessionLocal()
            try:
                await probe_all(db)
            finally:
                db.close()
        except asyncio.CancelledError:
            break
        except Exception as exc:  # noqa: BLE001
            logger.warning("[probe] loop error: %s", exc)


def start_probe_task() -> asyncio.Task | None:
    global _task
    if not settings.health_probe_enabled:
        return None
    if _task is None or _task.done():
        _task = asyncio.create_task(probe_loop())
    return _task


async def stop_probe_task() -> None:
    global _task
    if _task is not None and not _task.done():
        _task.cancel()
        try:
            await _task
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass
    _task = None
