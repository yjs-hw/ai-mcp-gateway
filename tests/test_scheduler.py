"""调度器策略单元测试。"""
from types import SimpleNamespace

from gateway.scheduler.scheduler import Scheduler


def make_channel(cid, weight=1, latency=1000.0, cost=0.001, precision=80.0, err=0.0):
    return SimpleNamespace(
        id=cid,
        weight=weight,
        latency_ms=latency,
        cost_input=cost,
        cost_output=cost,
        precision_score=precision,
        error_rate=err,
    )


def test_round_robin_cycles():
    s = Scheduler()
    chs = [make_channel("a"), make_channel("b"), make_channel("c")]
    picks = [s.select(chs, "round_robin", key="k").id for _ in range(3)]
    assert picks == ["a", "b", "c"]


def test_least_latency():
    s = Scheduler()
    chs = [make_channel("a", latency=900), make_channel("b", latency=300), make_channel("c", latency=600)]
    assert s.select(chs, "least_latency").id == "b"


def test_lowest_cost():
    s = Scheduler()
    chs = [make_channel("a", cost=0.01), make_channel("b", cost=0.001), make_channel("c", cost=0.005)]
    assert s.select(chs, "lowest_cost").id == "b"


def test_best_precision():
    s = Scheduler()
    chs = [make_channel("a", precision=70), make_channel("b", precision=95), make_channel("c", precision=80)]
    assert s.select(chs, "best_precision").id == "b"


def test_smart_realtime_prefers_fast():
    s = Scheduler()
    # 一个快但精度低，一个慢但精度高；实时场景应选快的
    fast = make_channel("fast", latency=200, precision=70, cost=0.01)
    slow = make_channel("slow", latency=2000, precision=98, cost=0.001)
    assert s.select([fast, slow], "smart", "realtime").id == "fast"


def test_smart_accuracy_prefers_precise():
    s = Scheduler()
    fast = make_channel("fast", latency=200, precision=70, cost=0.01)
    slow = make_channel("slow", latency=2000, precision=98, cost=0.001)
    assert s.select([fast, slow], "smart", "accuracy").id == "slow"
