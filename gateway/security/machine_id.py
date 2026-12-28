"""跨平台机器码采集与生成。

生产（Windows）：优先用 wmic 采集 CPU ProcessorId / DiskDrive SerialNumber /
Baseboard SerialNumber，组合后 SHA256 取前 32 位十六进制。任一硬件源失败/无权限
则降级为 MAC 地址 + 计算机名再做 SHA256。
开发（Linux/macOS/非 Windows）：直接走降级路径（MAC + hostname），并允许
通过 GATEWAY_DEV_BYPASS=1 强制走 dev 模式（不阻断业务）。
"""
from __future__ import annotations

import hashlib
import logging
import os
import platform
import socket
import subprocess
import sys
import uuid

logger = logging.getLogger(__name__)

_machine_id_cache: str | None = None


def _is_windows() -> bool:
    return platform.system().lower().startswith("win")


def is_dev_mode() -> bool:
    """开发模式判定：非 Windows 平台，或显式 GATEWAY_DEV_BYPASS=1。

    开发模式下授权校验/完整性校验只打日志、不阻断、不退出。
    """
    if os.environ.get("GATEWAY_DEV_BYPASS", "").strip() in ("1", "true", "True"):
        return True
    return not _is_windows()


def is_release_mode() -> bool:
    """正式编译分发版判定：PyInstaller 等冻结打包的环境，或显式 GATEWAY_RELEASE_MODE=1。

    只有正式编译分发版才强制校验 license.dat；源码运行（python -m uvicorn /
    启动网关.bat / 诊断修复.bat）默认放行，作者与源码用户无需激活即可使用。
    """
    if os.environ.get("GATEWAY_RELEASE_MODE", "").strip().lower() in ("1", "true", "yes"):
        return True
    return bool(getattr(sys, "frozen", False))


def _run_wmic(args: list[str], timeout: float = 4.0) -> str:
    """调用 wmic 并返回剥离后的输出；失败返回空串。"""
    try:
        out = subprocess.run(
            ["wmic", *args],
            capture_output=True, text=True, timeout=timeout, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        lines = [ln.strip() for ln in (out.stdout or "").splitlines() if ln.strip()]
        # wmic 输出第一行是列名
        if len(lines) <= 1:
            return ""
        return lines[1].strip()
    except Exception as e:  # noqa: BLE001
        logger.debug("wmic %s failed: %s", args, e)
        return ""


def _collect_hardware_windows() -> str:
    """Windows 下采集硬件指纹；任意一项失败返回空串触发降级。"""
    parts: list[str] = []
    cpu = _run_wmic(["cpu", "get", "ProcessorId"])
    if not cpu:
        return ""
    parts.append(cpu)

    disk = _run_wmic(["diskdrive", "get", "SerialNumber"])
    if disk:
        parts.append(disk)

    board = _run_wmic(["baseboard", "get", "SerialNumber"])
    if board:
        parts.append(board)

    if len(parts) < 2:
        # 硬件源信息不足，降级
        return ""
    return "|".join(parts)


def _collect_linux_fingerprint() -> str:
    """Linux 下尝试读取 /proc/cpuinfo + /etc/machine-id；失败返回空串。"""
    parts: list[str] = []
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.lower().startswith("serial"):
                    parts.append(line.strip())
                    break
    except Exception:  # noqa: BLE001
        pass
    for p in ("/etc/machine-id", "/sys/class/dmi/id/product_uuid"):
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                v = f.read().strip()
                if v:
                    parts.append(v)
        except Exception:  # noqa: BLE001
            pass
    return "|".join(parts)


def _fallback_fingerprint() -> str:
    """降级指纹：MAC 地址 + 计算机名。"""
    mac = uuid.getnode()
    mac_hex = ":".join(f"{(mac >> (i * 8)) & 0xFF:02x}" for i in range(6))
    host = socket.gethostname()
    return f"{mac_hex}|{host}"


def compute_machine_id() -> str:
    """计算并返回机器码（SHA256 前 32 位十六进制）。"""
    raw = ""
    if _is_windows():
        raw = _collect_hardware_windows()
    else:
        # 开发/Linux：尝试读硬件源，但允许降级
        hw = _collect_linux_fingerprint()
        if hw:
            raw = hw

    # 硬件源不足/采集失败时统一降级为「MAC + 主机名」。
    # 注意：不能用 systeminfo 全文兜底——其输出含内存/网络计数等随运行变化的字段，
    # 会导致机器码每次运行都不稳定，破坏按机器码绑定的授权校验。
    if not raw:
        raw = _fallback_fingerprint()
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:32]


def get_machine_id() -> str:
    """带单例缓存的机器码获取。"""
    global _machine_id_cache
    if _machine_id_cache is None:
        _machine_id_cache = compute_machine_id()
    return _machine_id_cache


def reset_machine_id_cache() -> None:
    """测试用：清空缓存强制重算。"""
    global _machine_id_cache
    _machine_id_cache = None
