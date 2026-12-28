"""多副本一致性模拟基准（fakeredis 共享后端）。

诚实标注：本脚本用 fakeredis 在进程内模拟“两个副本共享同一存储后端”，
验证分布式限流、task 维度预算、一致性哈希与事件总线的**逻辑正确性**；
不包含真实 Redis 网络往返，真实 Redis 多副本性能基准仍属论文 7.2 所列后续工作。

运行：python docs/benchmark_redis_replicas.py
输出：docs/data/bench_redis_sim.json
"""
import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    import fakeredis.aioredis as fakeredis
except ImportError:  # pragma: no cover
    print("缺少 fakeredis：pip install fakeredis lupa 后重试（本脚本不进测试套件）")
    sys.exit(0)

from gateway.store import kv_store, RedisBackend  # noqa: E402
from gateway.governance.distributed_ratelimit import DistributedRateLimiter  # noqa: E402
from gateway.governance import budget as budget_mod  # noqa: E402
from gateway.tasks.distributed import ConsistentHashRing, event_bus  # noqa: E402

OUT = Path(__file__).resolve().parent / "data" / "bench_redis_sim.json"


async def main() -> dict:
    shared = fakeredis.FakeRedis(decode_responses=True)
    kv_store.backend = RedisBackend.from_client(shared)  # 全部模块共享同一后端

    result: dict = {
        "label": "fakeredis 进程内模拟共享存储（非真实 Redis 网络往返）",
        "date": time.strftime("%Y-%m-%d"),
        "sections": {},
    }

    # ---- 1. 分布式滑动窗口限流：双副本合计 0 超发 ----
    limit, total = 100, 400
    repl_a = DistributedRateLimiter()
    repl_b = DistributedRateLimiter()
    allowed = 0
    t0 = time.perf_counter()
    for i in range(total):
        limiter = repl_a if i % 2 == 0 else repl_b  # 交替由两个副本处理
        ok, _ = await limiter.check("bench:redis_sim", limit)
        if ok:
            allowed += 1
    rl_ms = (time.perf_counter() - t0) * 1000
    result["sections"]["rate_limit"] = {
        "limit_per_sec": limit,
        "total_requests": total,
        "allowed": allowed,
        "over_release": max(0, allowed - limit),
        "elapsed_ms": round(rl_ms, 2),
        "note": "两个限流器实例共享同一后端，任意窗口放行量不超过全局限额",
    }

    # ---- 2. task 维度预算：跨副本累计一致 + 超限熔断 ----
    task_id = "bench:task:001"
    for cost in (0.15, 0.15, 0.15):          # 副本 A 侧累计
        await budget_mod.charge_task_budget(task_id, cost)
    used_b = float(await kv_store.get(budget_mod.task_budget_key(task_id)) or 0.0)
    await budget_mod.charge_task_budget(task_id, 0.2)  # 第四笔越过 0.5 阈值
    ok_c, used_c = await budget_mod.check_task_budget(task_id)
    result["sections"]["task_budget"] = {
        "task_id": task_id,
        "accumulated_yuan": round(used_b, 4),
        "limit_yuan": 0.5,
        "blocked_after_limit": not ok_c,
        "blocked_at_yuan": round(used_c, 4),
        "note": "副本 B 直接读共享后端可见副本 A 的累计；跨请求/跨副本不重复释放",
    }

    # ---- 3. 一致性哈希：路由稳定 + 节点摘除迁移比例 ----
    ring = ConsistentHashRing(vnodes=150)
    for n in ("agent-1", "agent-2", "agent-3"):
        ring.add_node(n)
    keys = [f"task:{i:04d}" for i in range(1000)]
    before = {k: ring.get_node(k) for k in keys}
    ring.remove_node("agent-1")
    after = {k: ring.get_node(k) for k in keys}
    migrated = sum(1 for k in keys if before[k] != after[k])
    result["sections"]["consistent_hash"] = {
        "keys": len(keys),
        "nodes_before": 3,
        "removed_node": "agent-1",
        "migrated_keys": migrated,
        "migration_ratio": round(migrated / len(keys), 4),
        "note": "仅被摘除节点名下的键需要迁移，其余键路由不变（150 虚拟节点）",
    }

    # ---- 4. 任务事件总线：publish/subscribe 顺序一致 ----
    received = []
    iterator = event_bus.subscribe()
    for i in range(3):
        await event_bus.publish_update(f"bench:task:{i}", "working", f"step{i}")
    async def _drain():
        for _ in range(3):
            received.append(await iterator.__anext__())
    await _drain()
    result["sections"]["event_bus"] = {
        "published": 3,
        "received": len(received),
        "order_ok": [r["task_id"] for r in received] == [f"bench:task:{i}" for i in range(3)],
        "note": "RedisBackend 下走 Streams xadd/xread；无 Redis 环境自动降级进程内多播",
    }

    result["honest_note"] = (
        "本数据仅证明多副本共享存储下的逻辑正确性；真实 Redis 多副本的吞吐与长尾延迟"
        "未实测（本机无 Redis），对应论文 7.2 第三条展望。"
    )
    return result


if __name__ == "__main__":
    data = asyncio.run(main())
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved:", OUT)
    print(json.dumps(data, ensure_ascii=False, indent=2))
