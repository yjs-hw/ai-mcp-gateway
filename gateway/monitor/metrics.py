"""运行时指标采集：进程内聚合，供监控大盘实时读取。"""
import threading
from collections import defaultdict


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_requests = 0
        self.success_requests = 0
        self.failed_requests = 0
        self.cache_hits = 0
        self.total_tokens_input = 0
        self.total_tokens_output = 0
        self.total_cost = 0.0
        self._latency_sum = 0.0
        self._latency_count = 0
        # 按 provider 维度统计
        self.by_provider: dict[str, dict[str, float]] = defaultdict(
            lambda: {"requests": 0, "errors": 0, "tokens": 0, "cost": 0.0}
        )

    def record(
        self,
        provider: str | None,
        success: bool,
        latency_ms: float,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost: float = 0.0,
        cache_hit: bool = False,
        ttft_ms: float | None = None,
    ) -> None:
        with self._lock:
            self.total_requests += 1
            self._latency_sum += latency_ms
            self._latency_count += 1
            if success:
                self.success_requests += 1
            else:
                self.failed_requests += 1
            if cache_hit:
                self.cache_hits += 1
            self.total_tokens_input += tokens_in
            self.total_tokens_output += tokens_out
            self.total_cost += cost
            if provider:
                stat = self.by_provider[provider]
                stat["requests"] += 1
                stat["tokens"] += tokens_in + tokens_out
                stat["cost"] += cost
                if not success:
                    stat["errors"] += 1

    @property
    def avg_latency_ms(self) -> float:
        return round(self._latency_sum / self._latency_count, 2) if self._latency_count else 0.0

    @property
    def success_rate(self) -> float:
        if not self.total_requests:
            return 0.0
        return round(self.success_requests / self.total_requests * 100, 2)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "total_requests": self.total_requests,
                "success_requests": self.success_requests,
                "failed_requests": self.failed_requests,
                "cache_hits": self.cache_hits,
                "success_rate": self.success_rate,
                "avg_latency_ms": self.avg_latency_ms,
                "total_tokens_input": self.total_tokens_input,
                "total_tokens_output": self.total_tokens_output,
                "total_cost": round(self.total_cost, 4),
                "by_provider": {k: dict(v) for k, v in self.by_provider.items()},
            }

    def to_prometheus(self) -> str:
        """导出 Prometheus 文本格式（供 Prometheus/Node Exporter 类系统抓取）。

        指标为进程内累计值（gateway_*_total）与即时均值（gateway_avg_latency_ms）。
        """
        s = self.snapshot()
        lines = [
            "# HELP gateway_requests_total 网关累计请求数（进程内累计）。",
            "# TYPE gateway_requests_total counter",
            f"gateway_requests_total {s['total_requests']}",
            "# HELP gateway_requests_success_total 网关累计成功请求数。",
            "# TYPE gateway_requests_success_total counter",
            f"gateway_requests_success_total {s['success_requests']}",
            "# HELP gateway_requests_failed_total 网关累计失败请求数。",
            "# TYPE gateway_requests_failed_total counter",
            f"gateway_requests_failed_total {s['failed_requests']}",
            "# HELP gateway_cache_hits_total 网关累计缓存命中数。",
            "# TYPE gateway_cache_hits_total counter",
            f"gateway_cache_hits_total {s['cache_hits']}",
            "# HELP gateway_tokens_input_total 累计输入 Token 数。",
            "# TYPE gateway_tokens_input_total counter",
            f"gateway_tokens_input_total {s['total_tokens_input']}",
            "# HELP gateway_tokens_output_total 累计输出 Token 数。",
            "# TYPE gateway_tokens_output_total counter",
            f"gateway_tokens_output_total {s['total_tokens_output']}",
            "# HELP gateway_cost_total 累计调用成本（元）。",
            "# TYPE gateway_cost_total counter",
            f"gateway_cost_total {s['total_cost']}",
            "# HELP gateway_avg_latency_ms 平均时延（毫秒，进程内均值）。",
            "# TYPE gateway_avg_latency_ms gauge",
            f"gateway_avg_latency_ms {s['avg_latency_ms']}",
            "# HELP gateway_success_rate 成功率（百分比）。",
            "# TYPE gateway_success_rate gauge",
            f"gateway_success_rate {s['success_rate']}",
        ]
        if s["by_provider"]:
            # Prometheus 文本格式要求每个 metric 的 HELP/TYPE 只出现一次
            lines += [
                "# HELP gateway_provider_requests_total 按厂商累计请求数。",
                "# TYPE gateway_provider_requests_total counter",
                "# HELP gateway_provider_errors_total 按厂商累计失败数。",
                "# TYPE gateway_provider_errors_total counter",
                "# HELP gateway_provider_tokens_total 按厂商累计 Token 数。",
                "# TYPE gateway_provider_tokens_total counter",
                "# HELP gateway_provider_cost_total 按厂商累计成本（元）。",
                "# TYPE gateway_provider_cost_total counter",
            ]
        for provider, stat in sorted(s["by_provider"].items()):
            label = f'provider="{provider}"'
            lines += [
                f"gateway_provider_requests_total{{{label}}} {int(stat['requests'])}",
                f"gateway_provider_errors_total{{{label}}} {int(stat['errors'])}",
                f"gateway_provider_tokens_total{{{label}}} {int(stat['tokens'])}",
                f"gateway_provider_cost_total{{{label}}} {stat['cost']}",
            ]
        return "\n".join(lines) + "\n"
