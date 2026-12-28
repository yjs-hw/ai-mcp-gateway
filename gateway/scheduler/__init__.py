"""多维度智能负载均衡与调度系统。"""
from gateway.scheduler.scheduler import Scheduler, SCENARIO_WEIGHTS

scheduler = Scheduler()

__all__ = ["scheduler", "SCENARIO_WEIGHTS"]
