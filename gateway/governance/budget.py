"""Agent 会话级预算熔断。

为每次会话（Session-ID）在共享存储中累计调用成本，达到阈值后熔断
后续请求，从成本维度硬性兜底。核心防护场景：Agent 逻辑死循环导致
的调用成本雪崩（在 Redis 场景下多副本共享同一累计计数）。
"""

from gateway.config import settings
from gateway.store import kv_store


def _key(session_id: str) -> str:
    return f"session_budget:{session_id}"


async def check_budget(session_id: str) -> tuple[bool, float]:
    """检查会话累计成本是否已达熔断阈值。返回 (是否可继续, 已累计成本)。"""
    if not settings.session_budget_enabled or not session_id:
        return True, 0.0
    used = float(await kv_store.get(_key(session_id)) or 0.0)
    if used >= settings.session_budget_limit:
        return False, used
    return True, used


async def charge_budget(session_id: str, cost: float) -> float:
    """在会话累计成本上增加一次调用成本，返回累计值。"""
    if not session_id or cost <= 0:
        return float(await kv_store.get(_key(session_id)) or 0.0)
    return await kv_store.incrbyfloat(_key(session_id), cost)


def extract_session_id(payload: dict, headers=None) -> str:
    """从请求中提取会话标识：优先 X-Session-Id 头，其次 payload.session_id。"""
    if headers is not None:
        sid = headers.get("X-Session-Id") or headers.get("x-session-id")
        if sid:
            return str(sid)
    sid = payload.get("session_id") or payload.get("sessionId")
    if sid:
        return str(sid)
    return ""


def budget_state(session_id: str) -> dict:
    """导出会话预算状态（用于监控与实验）。"""
    return {
        "session_id": session_id,
        "limit": settings.session_budget_limit,
        "key": _key(session_id),
    }


# ----------------------------------------------------------------------
# 任务维度预算（A2A Task 扩展）
# ----------------------------------------------------------------------
def task_budget_key(task_id: str) -> str:
    return f"task_budget:{task_id}"


async def check_task_budget(task_id: str) -> tuple[bool, float]:
    """任务累计成本熔断检查（与 session 共用阈值）。"""
    if not settings.session_budget_enabled or not task_id:
        return True, 0.0
    used = float(await kv_store.get(task_budget_key(task_id)) or 0.0)
    if used >= settings.session_budget_limit:
        return False, used
    return True, used


async def charge_task_budget(task_id: str, cost: float) -> float:
    if not task_id or cost <= 0:
        return float(await kv_store.get(task_budget_key(task_id)) or 0.0)
    return await kv_store.incrbyfloat(task_budget_key(task_id), cost)


def extract_task_id(payload: dict, headers=None, sctx=None) -> str:
    """从请求中提取任务标识：StatelessContext.task_id 优先，回退头/载荷。"""
    if sctx is not None and getattr(sctx, "task_id", ""):
        return str(sctx.task_id)
    if headers is not None:
        h = {k.lower(): v for k, v in headers.items()}
        tid = h.get("mcp-task-id") or h.get("x-task-id")
        if tid:
            return str(tid)
    if payload:
        tid = payload.get("taskId") or payload.get("task_id")
        if tid:
            return str(tid)
    return ""


async def charge_budget_smart(
    task_id: str, session_id: str, cost: float
) -> None:
    """统一计费入口：有 task_id 走任务维度（生命周期内不重复释放），
    无 task_id 回退到会话维度。"""
    if task_id:
        await charge_task_budget(task_id, cost)
    elif session_id:
        await charge_budget(session_id, cost)


async def check_budget_smart(
    task_id: str, session_id: str
) -> tuple[bool, float, str]:
    """统一检查入口：返回 (ok, used, dimension)。"""
    if task_id:
        ok, used = await check_task_budget(task_id)
        return ok, used, "task"
    if session_id:
        ok, used = await check_budget(session_id)
        return ok, used, "session"
    return True, 0.0, "none"


if __name__ == "__main__":  # pragma: no cover
    import asyncio

    async def t() -> None:
        print(await check_budget("s1"))
        print(await charge_budget("s1", 0.3))
        print(await charge_budget("s1", 0.3))
        ok, used = await check_budget("s1")
        print("after limit:", ok, used)

    asyncio.run(t())
