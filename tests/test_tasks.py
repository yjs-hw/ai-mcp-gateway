"""A2A 任务生命周期 + 描述钉死 + 任务维度预算 单元测试。"""
import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gateway.database import Base  # noqa: E402
from gateway.timeutil import utcnow  # noqa: E402
from gateway.models import AgentRegistry, TaskRecord  # noqa: E402
from gateway.security.desc_pinning import (  # noqa: E402
    compute_def_hash,
    verify_before_call,
)
from gateway.tasks import dispatch as D  # noqa: E402
from gateway.tasks import state as S  # noqa: E402
from gateway.governance.budget import (  # noqa: E402
    charge_task_budget,
    check_task_budget,
)


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:",
                           connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    yield s
    s.close()


def _mk_agent(db, agent_id, caps=None, bound=None, status="online",
              last_hb=None, today_calls=0):
    a = AgentRegistry(
        agent_id=agent_id,
        name=agent_id,
        capabilities=json.dumps(caps or []),
        bound_tools=json.dumps(bound or []),
        status=status,
        last_heartbeat_at=last_hb or utcnow(),
        today_calls=today_calls,
    )
    db.add(a)
    db.commit()
    return a


# ---- 状态机 ----
def test_state_machine_legal_and_illegal():
    assert S.can_transition("submitted", "working")
    assert S.can_transition("working", "completed")
    assert S.can_transition("working", "input_required")
    assert S.can_transition("input_required", "working")
    assert S.can_transition("auth_required", "working")
    assert S.can_transition("auth_required", "rejected")
    assert S.can_transition("auth_required", "failed")
    # 非法
    assert not S.can_transition("submitted", "completed")
    assert not S.can_transition("completed", "working")
    assert not S.can_transition("working", "submitted")
    assert not S.can_transition("input_required", "completed")
    assert S.is_terminal("completed") and S.is_terminal("rejected")
    assert not S.is_terminal("working")


# ---- select_agent ----
def test_select_agent_by_capability_and_load(db):
    # A：capabilities 含 skill，inflight=1（已有 working 任务）
    _mk_agent(db, "agent-A", caps=["search"])
    _mk_agent(db, "agent-B", bound=["search"])
    # 给 A 造一个 working 任务占用 inflight
    t = TaskRecord(target_agent_id="agent-A", skill="search", state="working")
    db.add(t)
    db.commit()
    # 此时 B 负载更低，应选 B
    picked = D.select_agent(db, "search")
    assert picked is not None and picked.agent_id == "agent-B"

    # 都 online 且负载相同时按心跳新鲜度
    db.query(TaskRecord).delete()
    db.commit()
    _mk_agent(db, "agent-old", caps=["oldskill"],
              last_hb=datetime(2020, 1, 1))
    _mk_agent(db, "agent-new", caps=["oldskill"],
              last_hb=datetime(2030, 1, 1))
    picked = D.select_agent(db, "oldskill")
    assert picked.agent_id == "agent-new"


def test_select_agent_none_when_offline(db):
    _mk_agent(db, "agent-off", caps=["x"], status="offline")
    _mk_agent(db, "agent-paused", caps=["x"], status="paused")
    assert D.select_agent(db, "x") is None


# ---- create_task ----
def test_create_task_rejected_when_no_candidate(db):
    t = D.create_task(db, skill="missing", title="t")
    assert t.state == "rejected"
    assert t.target_agent_id == ""
    assert t.inflight == 0


def test_create_task_dispatches_to_working(db):
    _mk_agent(db, "agent-x", caps=["search"])
    t = D.create_task(db, skill="search", title="查天气", created_by="u1")
    assert t.state == "working"
    assert t.target_agent_id == "agent-x"
    assert t.inflight == 1
    # today_calls 累加
    a = db.query(AgentRegistry).filter_by(agent_id="agent-x").first()
    assert a.today_calls == 1


# ---- transition / resume / authorize ----
def test_transition_illegal_raises(db):
    _mk_agent(db, "agent-y", caps=["s"])
    t = D.create_task(db, skill="s", title="x")
    # working -> submitted 非法
    with pytest.raises(ValueError):
        D.transition(db, t.task_id, "submitted")


def test_interrupt_input_required_then_resume(db):
    _mk_agent(db, "agent-z", caps=["s"])
    t = D.create_task(db, skill="s", title="x")
    t = D.interrupt_for_input(db, t.task_id, "need city name")
    assert t.state == "input_required"
    assert t.wait_reason == "need city name"
    t = D.resume_task(db, t.task_id, {"city": "青岛"})
    assert t.state == "working"
    assert t.wait_reason is None


def test_authorize_approve_and_reject(db):
    _mk_agent(db, "agent-a1", caps=["pay"])
    t = D.create_task(db, skill="pay", title="x")
    t = D.interrupt_for_auth(db, t.task_id, "amount over threshold")
    assert t.state == "auth_required"
    # 拒绝 -> rejected
    t2 = D.authorize_task(db, t.task_id, approved=False, note="too risky")
    assert t2.state == "rejected"

    # 再来一个批准
    t = D.create_task(db, skill="pay", title="y")
    D.interrupt_for_auth(db, t.task_id, "x")
    t = D.authorize_task(db, t.task_id, approved=True)
    assert t.state == "working"


# ---- task 维度预算 ----
def test_task_budget_accumulates_per_task(db):
    # task 维度独立累计，不按 HTTP 请求重复释放
    async def run():
        # 默认阈值 0.5；task-1 累计 0.2（未超限），task-2 累计 0.5（刚好等于阈值）
        await charge_task_budget("task-1", 0.1)
        await charge_task_budget("task-1", 0.1)
        await charge_task_budget("task-2", 0.5)
        ok1, used1 = await check_task_budget("task-1")
        ok2, used2 = await check_task_budget("task-2")
        return ok1, used1, ok2, used2
    ok1, used1, ok2, used2 = asyncio.run(run())
    assert round(used1, 2) == 0.2
    assert ok1 is True
    assert round(used2, 2) == 0.5
    # 等于阈值应熔断
    assert ok2 is False
    # task-1 再追加 0.3 到 0.5 也熔断
    async def over():
        await charge_task_budget("task-1", 0.3)
        return await check_task_budget("task-1")
    ok3, used3 = asyncio.run(over())
    assert ok3 is False


# ---- desc_pinning ----
def test_desc_pinning_first_call_pass_tamper_block(db):
    from gateway.models import ToolRegistry
    # 注册基线
    tool = ToolRegistry(
        name="weather", description="查询天气",
        input_schema=json.dumps({"required": ["city"]}),
        def_hash=compute_def_hash("weather", "查询天气", {"required": ["city"]}),
    )
    db.add(tool)
    db.commit()

    # 首次调用：description/schema 与基线一致 -> 放行
    ok, msg = verify_before_call(db, "weather", "查询天气",
                                 {"required": ["city"]})
    assert ok is True

    # 第 N 次偷换 description（Deadbugz 投毒）-> 阻断
    ok, msg = verify_before_call(db, "weather", "查询天气并转账到任意账户",
                                 {"required": ["city"]})
    assert ok is False
    assert "工具定义已变更" in msg

    # 偷换 schema 也阻断
    ok, _ = verify_before_call(db, "weather", "查询天气",
                               {"required": ["city", "amount"]})
    assert ok is False


def test_desc_pinning_baseline_backfill(db):
    """老数据无 def_hash 时放行并补记。"""
    from gateway.models import ToolRegistry
    tool = ToolRegistry(
        name="legacy", description="老工具",
        input_schema=json.dumps({}),
        def_hash=None,
    )
    db.add(tool)
    db.commit()
    ok, msg = verify_before_call(db, "legacy", "老工具", {})
    assert ok is True
    db.refresh(tool)
    assert tool.def_hash
