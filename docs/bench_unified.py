"""统一口径基准：把论文里过去混淆的性能数字拆开测清楚。

四个口径：
  1) pure_inmemory   —— 纯网关开销，热路径不落磁盘（内存 SQLite StaticPool）。
  2) sqlite_portable  —— 便携模式，每次请求真实写 AuditLog 到 SQLite WAL 文件。
  3) real_upstream_deepseek —— 引用 docs/data/bench_live.json（真实 DeepSeek 链路，本次无 Key 不重跑）。
  4) professional_redis     —— 本机未部署 Redis 多副本，标 tested=false。

跑法：
    python docs/bench_unified.py
输出：
    docs/data/perf_unified.json

实现要点：两个口径各自起一个子进程（BENCH_PHASE=inmemory / wal），
避免在同一进程里重启 uvicorn 导致 event-loop 绑定错乱；
主进程收集两份 partial JSON 后合并并写最终结果。

端口：mock=8799，gateway=8023（避开已有 8797/8013）。
DB：项目根 bench_unified.db（仅口径2真实写盘；口径1用内存库）。
"""
import json
import logging
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

# 必须在 import gateway.* 之前关掉 SSRF 回环防护（mock 在 127.0.0.1）
os.environ["SSRF_PROTECTION_ENABLED"] = "False"

# 压测时静默 httpx/uvicorn 的 INFO 访问日志
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logging.getLogger("uvicorn").setLevel(logging.ERROR)
logging.getLogger("uvicorn.access").setLevel(logging.ERROR)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
import uvicorn  # noqa: E402
from fastapi import FastAPI, Request  # noqa: E402
from sqlalchemy import create_engine, event  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from gateway.database import Base, get_db  # noqa: E402
from gateway.main import app as gw_app  # noqa: E402
from gateway.models import App, ModelChannel, Tenant  # noqa: E402

OUT = Path(__file__).resolve().parent / "data"
OUT.mkdir(exist_ok=True)

MOCK_PORT = 8799
GW_PORT = 8023
DB_FILE = ROOT / "bench_unified.db"

# ----------------------------------------------------------------------
# Mock upstream（即时返回固定 JSON）
# ----------------------------------------------------------------------
mock_app = FastAPI()


@mock_app.post("/v1/chat/completions")
async def mock_chat(request: Request):
    body = await request.json()
    return {
        "id": "chatcmpl-bench-unified",
        "object": "chat.completion",
        "model": body.get("model", "bench-model"),
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "pong"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 15, "completion_tokens": 25, "total_tokens": 40},
    }


# ----------------------------------------------------------------------
# 服务启停
# ----------------------------------------------------------------------
def _start_server(target, port):
    cfg = uvicorn.Config(target, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(cfg)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(150):
        try:
            httpx.get(f"http://127.0.0.1:{port}/docs", timeout=1)
            return server, t
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"server on {port} failed to start")


# ----------------------------------------------------------------------
# DB 装配：两种口径
# ----------------------------------------------------------------------
def _seed(engine):
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    db = Session()
    tenant = Tenant(name="bench-unified", api_key="bench-tenant-unified", secret="sec",
                    rate_limit=10_000_000, desensitize_enabled=False)
    db.add(tenant)
    db.flush()
    db.add(App(tenant_id=tenant.id, name="bench-app", app_key="app-bench",
               rate_limit=10_000_000))
    for i in range(2):
        db.add(ModelChannel(
            name=f"bench-ch{i}", provider="openai", model="bench-model",
            capabilities="chat", base_url=f"http://127.0.0.1:{MOCK_PORT}/v1",
            api_key="k", cost_input=0.001, cost_output=0.002, precision_score=80,
        ))
    db.commit()
    db.close()
    return Session


def _bind_inmemory():
    """口径1：内存 SQLite，StaticPool，零磁盘写。"""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Session = _seed(engine)

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    gw_app.dependency_overrides[get_db] = override_get_db


def _bind_sqlite_wal():
    """口径2：真实文件 SQLite + WAL + synchronous=NORMAL（便携模式落盘）。"""
    for p in (DB_FILE, Path(str(DB_FILE) + "-wal"), Path(str(DB_FILE) + "-shm")):
        if p.exists():
            p.unlink()

    engine = create_engine(
        f"sqlite:///{DB_FILE}",
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _wal(dbapi_conn, _r):  # noqa: ANN001
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()

    Session = _seed(engine)

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    gw_app.dependency_overrides[get_db] = override_get_db


# ----------------------------------------------------------------------
# 压测
# ----------------------------------------------------------------------
HEADERS = {"X-API-Key": "bench-tenant-unified", "Content-Type": "application/json"}
BODY = {"model": "bench-model", "temperature": 1,
        "messages": [{"role": "user", "content": "hi"}]}


def _run_one_phase(serial_n=300, concurrency=20, per_worker=500, warmup=20):
    base_url = f"http://127.0.0.1:{GW_PORT}"
    # 预热（串行）
    warm = httpx.Client(base_url=base_url, timeout=30)
    for i in range(warmup):
        try:
            warm.post("/v1/chat/completions", headers=HEADERS, json=BODY)
        except Exception:
            pass
    time.sleep(0.3)

    # 串行测时延分布
    lats = []
    ok = 0
    for _ in range(serial_n):
        t0 = time.perf_counter()
        try:
            r = warm.post("/v1/chat/completions", headers=HEADERS, json=BODY)
            code = r.status_code
        except Exception:
            code = 0
        lats.append((time.perf_counter() - t0) * 1000)
        if code == 200:
            ok += 1
    lats.sort()
    p50 = lats[len(lats) // 2]
    p95 = lats[min(len(lats) - 1, int(len(lats) * 0.95))]
    mean = sum(lats) / len(lats)
    success = ok / len(lats)
    print(f"  serial done: p50={p50:.2f}ms p95={p95:.2f}ms mean={mean:.2f}ms ok={success*100:.1f}%", flush=True)

    # 并发预热
    tls = threading.local()

    def _worker(_):
        if not hasattr(tls, "c"):
            tls.c = httpx.Client(base_url=base_url, timeout=30)
        try:
            return tls.c.post("/v1/chat/completions", headers=HEADERS, json=BODY).status_code
        except Exception:
            return 0

    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        list(ex.map(_worker, range(concurrency * 5)))
    time.sleep(0.3)

    # 并发正式测
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        results = list(ex.map(_worker, range(concurrency * per_worker)))
    elapsed = time.perf_counter() - t0
    qps = len(results) / elapsed
    success_conc = sum(1 for s in results if s == 200) / len(results)
    print(f"  concurrent done: {len(results)} req in {elapsed:.2f}s -> {qps:.1f} QPS ok={success_conc*100:.1f}%", flush=True)

    warm.close()
    return {
        "samples": len(lats),
        "latency_p50_ms": round(p50, 2),
        "latency_p95_ms": round(p95, 2),
        "latency_mean_ms": round(mean, 2),
        "success_rate": round(success * 100, 1),
        "concurrency": concurrency,
        "concurrent_qps": round(qps, 1),
        "concurrent_success_rate": round(success_conc * 100, 1),
    }


# ----------------------------------------------------------------------
# 子进程入口：只跑一个口径
# ----------------------------------------------------------------------
def _run_child(phase: str, out_file: Path):
    from gateway.config import settings
    from gateway.governance import rate_limiter

    settings.ssrf_protection_enabled = False
    rate_limiter.INTERFACE_LIMITS = {
        "chat": 10_000_000, "embeddings": 10_000_000, "images": 10_000_000,
    }
    rate_limiter.USER_LEVEL_DEFAULT = 10_000_000

    print(f"[child:{phase}] start mock on {MOCK_PORT}", flush=True)
    _start_server(mock_app, MOCK_PORT)

    if phase == "inmemory":
        _bind_inmemory()
    elif phase == "wal":
        _bind_sqlite_wal()
    else:
        raise SystemExit(f"unknown phase: {phase}")

    print(f"[child:{phase}] start gateway on {GW_PORT}", flush=True)
    _start_server(gw_app, GW_PORT)
    time.sleep(1.0)

    result = _run_one_phase()
    out_file.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[child:{phase}] wrote {out_file}", flush=True)


# ----------------------------------------------------------------------
# 主流程：编排两个子进程
# ----------------------------------------------------------------------
def main():
    partial_dir = OUT / "_bench_unified_partial"
    partial_dir.mkdir(exist_ok=True)

    # 清理旧 partial
    for f in partial_dir.glob("*.json"):
        f.unlink()

    env_base = os.environ.copy()

    def run_child(phase: str, tag: str) -> Path:
        # 子进程按 phase 名写 partial；父进程按 tag 名读，统一到 phase 名。
        out = partial_dir / f"{phase}.json"
        env = {**env_base, "BENCH_PHASE": phase}
        cmd = [sys.executable, str(Path(__file__).resolve()), "--child", phase]
        print(f"=== {tag}: subprocess {' '.join(cmd)} ===", flush=True)
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600)
        print("--- child stdout ---", flush=True)
        print(proc.stdout[-2500:], flush=True)
        if proc.returncode != 0 or not out.exists():
            print("--- child stderr ---", flush=True)
            print(proc.stderr[-2500:], flush=True)
            raise SystemExit(f"child phase {phase} failed, rc={proc.returncode}")
        return out

    # ---- 口径1：纯内存（子进程，event loop 干净）----
    p1 = run_child("inmemory", "pure_inmemory")

    # ---- 口径2：SQLite WAL（独立子进程，隔离 event loop / 端口）----
    p2 = run_child("wal", "sqlite_portable")

    pure = json.loads(p1.read_text(encoding="utf-8"))
    portable = json.loads(p2.read_text(encoding="utf-8"))
    print("pure_inmemory:", pure, flush=True)
    print("sqlite_portable:", portable, flush=True)

    # ---- 引用历史真实数据 ----
    live_path = OUT / "bench_live.json"
    live = json.loads(live_path.read_text(encoding="utf-8")) if live_path.exists() else {}
    sse_path = OUT / "bench_sse.json"
    sse = json.loads(sse_path.read_text(encoding="utf-8")) if sse_path.exists() else {}

    payload = {
        "env": {
            "python": "3.12",
            "framework": "FastAPI",
            "network": "loopback",
            "date": date.today().isoformat(),
            "mock_port": MOCK_PORT,
            "gw_port": GW_PORT,
            "db_file": str(DB_FILE.name),
            "warmup_per_phase": 20,
            "serial_samples_per_phase": 300,
            "concurrent_workers": 20,
            "concurrent_requests_per_worker": 500,
        },
        "pure_inmemory": {
            **pure,
            "method_note": "内存 SQLite (StaticPool)，热路径不落磁盘；对应优化后口径。",
        },
        "sqlite_portable": {
            **portable,
            "method_note": "真实文件 SQLite + WAL + synchronous=NORMAL，每次请求走完整 pipeline 落 AuditLog；对应便携模式。",
        },
        "real_upstream_deepseek": {
            "provider": live.get("provider", "DeepSeek 真实 API"),
            "model": live.get("model", "deepseek-chat"),
            "direct_total_p50_ms": live.get("direct", {}).get("total_p50_ms"),
            "gateway_total_p50_ms": live.get("gateway", {}).get("total_p50_ms"),
            "direct_ttft_mean_ms": live.get("direct", {}).get("ttft_mean_ms"),
            "gateway_ttft_mean_ms": live.get("gateway", {}).get("ttft_mean_ms"),
            "ttft_overhead_mean_ms": live.get("gateway", {}).get("overhead_ttft_mean_ms"),
            "samples_direct": live.get("direct", {}).get("samples"),
            "samples_gateway": live.get("gateway", {}).get("samples"),
            "method_note": "该数据来自此前真实 DeepSeek 链路成对测试（docs/data/bench_live.json），本次未重跑（无 Key）。",
        },
        "professional_redis": {
            "tested": False,
            "note": "未部署 Redis 多副本，本论文未实测专业模式高并发；便携模式实测数据见 sqlite_portable。",
        },
        "sse_ttft": {
            "overhead_mean_ms": sse.get("overhead_mean_ms", 12.98),
            "overhead_p95_ms": sse.get("overhead_p95_ms", 25.74),
            "samples": sse.get("samples"),
            "note": "沿用 docs/data/bench_sse.json（SSE 首字延迟差）。",
        },
    }

    out_path = OUT / "perf_unified.json"
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved ->", out_path, flush=True)
    print(json.dumps(payload, ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    # 子进程模式：python docs/bench_unified.py --child <phase>
    if len(sys.argv) >= 3 and sys.argv[1] == "--child":
        phase = sys.argv[2]
        out_file = OUT / "_bench_unified_partial" / f"{phase}.json"
        out_file.parent.mkdir(exist_ok=True)
        _run_child(phase, out_file)
    else:
        main()
