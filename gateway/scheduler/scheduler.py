"""调度器：实现多种基础策略与五维加权混合调度算法。

策略：
  round_robin / weighted_round_robin / least_latency /
  lowest_cost / best_precision / smart / auto

五维：时延、成本、精度、健康度（EMA 平滑错误率）、语义缓存命中率。
smart 策略引入健康惩罚系数：通道错误率飙升时，其得分指数衰减，
流量平滑转移至健康通道，实现毫秒级故障剔除。
auto 策略由 pipeline 驱动 gateway.router 完成任务意图预判与级联升配。
"""
import random
import threading
from typing import Optional

from gateway.config import settings

# 业务场景 -> (时延, 成本, 精度, 健康, 缓存命中率) 权重
SCENARIO_WEIGHTS: dict[str, tuple[float, float, float, float, float]] = {
    "realtime": (0.40, 0.15, 0.15, 0.20, 0.10),   # 实时交互：时延优先
    "batch":    (0.10, 0.35, 0.20, 0.15, 0.20),   # 批量处理：成本优先
    "accuracy": (0.10, 0.15, 0.40, 0.20, 0.15),   # 高精度计算：精度优先
    "balanced": (0.20, 0.20, 0.20, 0.20, 0.20),   # 均衡
}


class Scheduler:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rr_index: dict[str, int] = {}
        # 平滑加权轮询的当前权重（Nginx SWRR）
        self._current_weight: dict[str, int] = {}

    # ------------------------------------------------------------------
    def select(
        self,
        channels: list,
        strategy: str = "smart",
        scenario: str = "balanced",
        key: str = "default",
    ) -> Optional[object]:
        """从候选通道中选择一个。channels 为已启用且熔断放行的通道。"""
        # 碎片化完整性校验点（调度决策处）
        try:
            from gateway.security.integrity import scattered_check
            scattered_check("scheduler")
        except Exception:  # noqa: BLE001
            pass

        if not channels:
            return None
        if len(channels) == 1:
            return channels[0]

        if strategy == "round_robin":
            return self._round_robin(channels, key)
        if strategy == "weighted_round_robin":
            return self._weighted_round_robin(channels, key)
        if strategy == "least_latency":
            return min(channels, key=lambda c: c.latency_ms)
        if strategy == "lowest_cost":
            return min(channels, key=lambda c: c.cost_input + c.cost_output)
        if strategy == "best_precision":
            return max(channels, key=lambda c: c.precision_score)
        if strategy == "auto":
            # 任务意图预判自动化路由：由 pipeline 调用 router 完成
            return None
        # 默认多维度加权混合调度
        return self._smart(channels, scenario)

    # ------------------------------------------------------------------
    def _round_robin(self, channels: list, key: str):
        with self._lock:
            idx = self._rr_index.get(key, 0)
            channel = channels[idx % len(channels)]
            self._rr_index[key] = idx + 1
            return channel

    def _weighted_round_robin(self, channels: list, key: str):
        """平滑加权轮询：避免权重高的节点被连续集中选中。"""
        with self._lock:
            cw = self._current_weight
            weights = {c.id: c.weight for c in channels}
            # 只清理/选择当前候选通道，已下线通道残留的高权重不能让 max 选中幽灵节点
            for cid in list(cw):
                if cid not in weights:
                    cw.pop(cid, None)
            for c in channels:
                cw[c.id] = cw.get(c.id, 0) + weights[c.id]
            total = sum(weights.values())
            best_id = max(weights, key=lambda cid: cw[cid])
            cw[best_id] -= total
            return next(c for c in channels if c.id == best_id)

    # ------------------------------------------------------------------
    def _smart_details(self, channels: list, scenario: str) -> list[dict]:
        """五维加权混合调度算法（EMA 健康惩罚）的明细打分。

        对时延、成本（越小越优），精度、健康度、缓存命中率（越大越优）
        分别归一化，再按场景权重加权求和；最后对 EMA 平滑错误率施加
        指数健康惩罚。返回按得分降序的明细，供路由解释与管理端诊断。
        """
        weights = SCENARIO_WEIGHTS.get(scenario, SCENARIO_WEIGHTS["balanced"])
        w_lat, w_cost, w_prec, w_health, w_cache = weights
        penalty = settings.health_penalty_factor

        latencies = [c.latency_ms for c in channels]
        costs = [c.cost_input + c.cost_output for c in channels]
        lat_max, lat_min = max(latencies), min(latencies)
        cost_max, cost_min = max(costs), min(costs)

        def norm_low(value: float, hi: float, lo: float) -> float:
            if hi == lo:
                return 1.0
            return (hi - value) / (hi - lo)

        scored: list[dict] = []
        for c in channels:
            n_lat = norm_low(c.latency_ms, lat_max, lat_min)
            n_cost = norm_low(c.cost_input + c.cost_output, cost_max, cost_min)
            n_prec = c.precision_score / 100.0
            ema_err = max(0.0, min(1.0, float(getattr(c, "error_rate", 0.0) or 0.0)))
            n_health = 1.0 - ema_err
            n_cache = max(0.0, min(1.0, getattr(c, "cache_hit_rate", 0.0)))
            score = (
                w_lat * n_lat
                + w_cost * n_cost
                + w_prec * n_prec
                + w_health * n_health
                + w_cache * n_cache
            )
            raw_score = score
            # 健康惩罚：错误率飙升时得分指数衰减（毫秒级流量转移）
            if ema_err > 0:
                score *= max(0.0, 1.0 - penalty * ema_err)
            # 微小随机扰动，避免同分时长期固定同一通道
            score += random.uniform(0, 1e-6)
            scored.append({
                "channel": c,
                "score": round(score, 4),
                "raw_score": round(raw_score, 4),
                "components": {
                    "latency": round(n_lat, 4),
                    "cost": round(n_cost, 4),
                    "precision": round(n_prec, 4),
                    "health": round(n_health, 4),
                    "cache_hit": round(n_cache, 4),
                },
                "weights": {
                    "latency": w_lat, "cost": w_cost, "precision": w_prec,
                    "health": w_health, "cache_hit": w_cache,
                },
                "error_rate": round(ema_err, 4),
                "health_penalty": round(
                    max(0.0, 1.0 - penalty * ema_err) if ema_err > 0 else 1.0, 4
                ),
            })
        scored.sort(key=lambda item: item["score"], reverse=True)
        return scored

    def _smart(self, channels: list, scenario: str):
        details = self._smart_details(channels, scenario)
        return details[0]["channel"] if details else None

    # ------------------------------------------------------------------
    def explain(
        self,
        channels: list,
        strategy: str = "smart",
        scenario: str = "balanced",
        key: str = "default",
    ) -> dict:
        """返回路由决策解释（不改变轮询状态；autonomous 路由供管理端诊断）。"""
        if not channels:
            return {"selected_channel_id": None, "reason": "无候选通道", "candidates": []}
        strategy = strategy or "smart"
        entries: list[dict] = []
        if strategy in ("smart", "auto"):
            details = self._smart_details(channels, scenario)
            selected = details[0]["channel"]
            reason = f"五维加权得分最高（场景={scenario}）"
            entries = [{
                "channel_id": d["channel"].id,
                "name": getattr(d["channel"], "name", ""),
                "model": getattr(d["channel"], "model", ""),
                "score": d["score"],
                "raw_score": d["raw_score"],
                "components": d["components"],
                "weights": d["weights"],
                "error_rate": d["error_rate"],
                "health_penalty": d["health_penalty"],
                "selected": d["channel"].id == selected.id,
            } for d in details]
        elif strategy == "least_latency":
            selected = min(channels, key=lambda c: c.latency_ms)
            reason = "选择历史时延最低的通道"
        elif strategy == "lowest_cost":
            selected = min(channels, key=lambda c: c.cost_input + c.cost_output)
            reason = "选择单价最低的通道"
        elif strategy == "best_precision":
            selected = max(channels, key=lambda c: c.precision_score)
            reason = "选择精度评分最高的通道"
        elif strategy == "round_robin":
            # 解释接口必须无副作用：只读模拟轮询游标，不推进生产轮询状态
            with self._lock:
                idx = self._rr_index.get(key, 0)
            selected = channels[idx % len(channels)]
            reason = "按轮询顺序模拟选择（不改变轮询状态）"
        elif strategy == "weighted_round_robin":
            with self._lock:
                cw = {c.id: self._current_weight.get(c.id, 0) + c.weight for c in channels}
            best_id = max(cw, key=lambda cid: cw[cid])
            selected = next(c for c in channels if c.id == best_id)
            reason = "按平滑加权轮询模拟选择（不改变权重状态）"
        else:
            selected = self.select(channels, strategy, scenario, key=key)
            reason = "按策略选择"
        if not entries:
            entries = [{
                "channel_id": c.id,
                "name": getattr(c, "name", ""),
                "model": getattr(c, "model", ""),
                "selected": c.id == selected.id,
                "latency_ms": float(getattr(c, "latency_ms", 0) or 0),
                "cost_input": float(getattr(c, "cost_input", 0) or 0),
                "cost_output": float(getattr(c, "cost_output", 0) or 0),
                "precision_score": float(getattr(c, "precision_score", 0) or 0),
                "error_rate": float(getattr(c, "error_rate", 0) or 0),
            } for c in channels]
        return {
            "strategy": strategy,
            "scenario": scenario,
            "selected_channel_id": selected.id,
            "selected_name": getattr(selected, "name", ""),
            "selected_model": getattr(selected, "model", ""),
            "reason": reason,
            "candidates": entries,
        }
