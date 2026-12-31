"""全链路监控与计费。"""
from gateway.monitor.metrics import Metrics
from gateway.monitor.billing import calc_cost

metrics = Metrics()

# 健康探测独立指标实例：避免把主动探针计入业务请求成功率
probe_metrics = Metrics()

__all__ = ["metrics", "probe_metrics", "Metrics", "calc_cost"]
