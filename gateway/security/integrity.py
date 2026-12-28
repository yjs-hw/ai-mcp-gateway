"""核心文件碎片化完整性校验。

启动时对核心文件计算 SHA256，与内置基线 baseline.json 比对。
分散校验点：authenticate() / policy_engine 决策 / scheduler.select() 处
用轻量计数器 + 随机采样触发，避免每次请求全量算哈希拖慢性能。

校验失败：生产模式 random.uniform(0,3) 秒延迟后 os._exit(1)；
dev 模式（非 Windows / GATEWAY_DEV_BYPASS=1）只打日志不退出。
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import time
from pathlib import Path

from gateway.security.machine_id import is_dev_mode

logger = logging.getLogger(__name__)

# 核心受保护文件（相对工程根）
CORE_FILES: list[str] = [
    "gateway/main.py",
    "gateway/pipeline.py",
    "gateway/agent_loop.py",
    "gateway/profiles.py",
    "gateway/mcp/recommend.py",
    "gateway/security/auth.py",
    "gateway/security/crypto.py",
    "gateway/security/policy_engine.py",
    "gateway/security/signature.py",
    "gateway/security/ssrf.py",
    "gateway/security/machine_id.py",
    "gateway/security/license.py",
    "gateway/security/integrity.py",
    "gateway/scheduler/scheduler.py",
]

# 采样率：每 N 次调用触发一次全量校验；同时按 RANDOM_SAMPLE 概率随机触发
SAMPLE_EVERY_N = 200
RANDOM_SAMPLE = 0.01  # 1%

_counter = 0
_counter_lock_seeded = False


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _baseline_path() -> Path:
    return Path(__file__).resolve().parent / "baseline.json"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_current_hashes() -> dict[str, str]:
    root = _project_root()
    out: dict[str, str] = {}
    for rel in CORE_FILES:
        p = root / rel
        if p.exists():
            out[rel] = _sha256_file(p)
        else:
            out[rel] = "<missing>"
    return out


def load_baseline() -> dict[str, str]:
    bp = _baseline_path()
    if not bp.exists():
        return {}
    try:
        return json.loads(bp.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        logger.warning("[integrity] baseline 读取失败: %s", e)
        return {}


def write_baseline(hashes: dict[str, str] | None = None) -> Path:
    hashes = hashes or compute_current_hashes()
    bp = _baseline_path()
    bp.write_text(json.dumps(hashes, indent=2, sort_keys=True), encoding="utf-8")
    return bp


def verify_integrity() -> tuple[bool, list[str]]:
    """比对当前哈希与基线。返回 (ok, mismatches)。"""
    baseline = load_baseline()
    if not baseline:
        # 无基线：dev 模式自动写入基线；生产模式下视为通过（首次启动）
        if is_dev_mode():
            write_baseline()
            logger.info("[integrity] dev 模式自动生成完整性基线")
        return True, []
    current = compute_current_hashes()
    mismatches = []
    for rel, expected in baseline.items():
        actual = current.get(rel, "<missing>")
        if actual != expected:
            mismatches.append(f"{rel}: expected={expected[:12]} actual={actual[:12]}")
    return (len(mismatches) == 0), mismatches


def _on_integrity_failure(reason: list[str]) -> None:
    logger.error("[integrity] 完整性校验失败: %s", reason)
    if is_dev_mode():
        logger.warning("[integrity] dev 模式：仅记录日志，不退出")
        return
    # 生产：随机延迟后静默退出，增加逆向难度
    time.sleep(random.uniform(0, 3))
    os._exit(1)


def scattered_check(tag: str = "") -> None:
    """分散校验点：由计数器 + 随机采样触发；dev 模式只在计数器到点时 log。

    在 authenticate() / policy_engine 决策 / scheduler.select() 中调用。
    该函数本身不抛异常、不阻塞业务路径。
    """
    global _counter
    _counter += 1
    trigger = (_counter % SAMPLE_EVERY_N == 0) or (random.random() < RANDOM_SAMPLE)
    if not trigger:
        return
    try:
        ok, mismatches = verify_integrity()
    except Exception as e:  # noqa: BLE001
        logger.warning("[integrity] check error @%s: %s", tag, e)
        return
    if not ok:
        _on_integrity_failure([f"@{tag}"] + mismatches)
    else:
        logger.debug("[integrity] ok @%s", tag)


if __name__ == "__main__":
    # 手动生成基线：python -m gateway.security.integrity --generate
    import sys
    if "--generate" in sys.argv:
        p = write_baseline()
        print(f"baseline written to {p}")
    else:
        ok, mm = verify_integrity()
        print("ok" if ok else "MISMATCH")
        for m in mm:
            print(" -", m)
