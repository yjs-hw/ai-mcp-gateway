"""可选的启动期完整性自检（仅告警；不是 DRM、授权或防篡改产品）。

MIT 开源版本明确不包含商业授权校验、机器码绑定、运行时随机自毁或任何
DRM/防篡改强制机制。本模块只在应用启动时（``gateway.main.on_startup``）
运行一次只读检查：对 ``CORE_FILES`` 计算 SHA-256，与
``gateway/security/baseline.json`` 中记录的哈希比对；不一致时由启动代码
记录一条 warning，仅此而已。

行为约定（有意保持“软”约束）：
  - 不在请求路径采样，不加锁、不延迟、不强制终止进程、不拒绝启动；
  - 用户可以自由修改源码；告警只提示“核心文件相对基线有改动”，
    重新生成基线即可消除：``python -m gateway.security.integrity --generate``；
  - 基线缺失/损坏或文件读取失败时跳过检查并返回 ``(True, [])``，
    新克隆或本地裁剪过的源码树也能正常启动。

这不是安全边界：能改源码的人同样能改 baseline.json。真正需要防篡改的部署
应依赖代码签名、只读镜像、文件完整性监控等外部机制。
"""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

# 参与启动自检的核心源码文件（相对工程根）。
# 仅为开发期“核心文件是否有改动”的提示，不是安全边界；已移除商业授权/机器码模块。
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
    "gateway/security/integrity.py",
    "gateway/scheduler/scheduler.py",
]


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
        data = json.loads(bp.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        logger.warning("[integrity] baseline 读取失败: %s", e)
        return {}
    if not isinstance(data, dict):
        logger.warning("[integrity] baseline 格式无效，已忽略")
        return {}
    return {str(k): str(v) for k, v in data.items()}


def write_baseline(hashes: dict[str, str] | None = None) -> Path:
    """写入基线文件（显式调用才会写盘；启动自检从不自动改写）。"""
    hashes = hashes or compute_current_hashes()
    bp = _baseline_path()
    bp.write_text(json.dumps(hashes, indent=2, sort_keys=True), encoding="utf-8")
    return bp


def verify_integrity() -> tuple[bool, list[str]]:
    """只读比对当前哈希与基线，返回 ``(ok, mismatches)``。

    仅做提示：不写基线、不退出、不抛异常。基线缺失或读取失败时返回
    ``(True, [])``；有差异时由调用方（启动流程）决定如何告警。
    """
    baseline = load_baseline()
    if not baseline:
        logger.info("[integrity] 未找到基线，跳过启动期完整性自检")
        return True, []
    try:
        current = compute_current_hashes()
    except Exception as e:  # noqa: BLE001
        logger.warning("[integrity] 自检计算失败，已跳过: %s", e)
        return True, []
    mismatches = []
    for rel, expected in baseline.items():
        actual = current.get(rel, "<missing>")
        if actual != expected:
            mismatches.append(f"{rel}: expected={expected[:12]} actual={actual[:12]}")
    return (len(mismatches) == 0), mismatches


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
