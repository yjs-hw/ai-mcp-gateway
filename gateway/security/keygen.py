"""管理员密钥首次启动自动生成。

设计目标（对应论文 5.12「随机管理员密钥生成与加密保存」）：
- 已显式配置非默认密钥（.env / 环境变量）→ 原样生效，不覆盖；
- 项目根存在 admin_key.txt 且内容非默认值 → 读取并生效（跨重启稳定）；
- 二者皆无 → 生成 gw- + 32 位十六进制随机串，写入 admin_key.txt 并生效。

开发/测试模式（GATEWAY_DEV_BYPASS=1 或非 Windows）跳过，保持默认密钥便于联调；
正式编译版与源码版（Windows）首次启动都会执行。
"""
from __future__ import annotations

import logging
import os
import secrets
import subprocess
from pathlib import Path

from gateway.config import settings

logger = logging.getLogger(__name__)

DEFAULT_ADMIN_KEY = "gw-admin-master-key"
DEFAULT_AUDITOR_KEY = "gw-admin-auditor-key"


def is_dev_mode() -> bool:
    """管理员密钥生成是否跳过：只认显式 GATEWAY_DEV_BYPASS=1。

    注意：不复用 machine_id.is_dev_mode（非 Windows 自动为开发模式），
    否则 Docker / Linux 部署会静默沿用默认口令。
    """
    return os.environ.get("GATEWAY_DEV_BYPASS", "").strip() in ("1", "true", "True")


def _key_file() -> Path:
    p = Path(settings.admin_key_file)
    if not p.is_absolute():
        p = Path(__file__).resolve().parents[2] / p
    return p


def _auditor_key_file() -> Path:
    p = Path(settings.admin_auditor_key_file)
    if not p.is_absolute():
        p = Path(__file__).resolve().parents[2] / p
    return p


def _restrict_key_file(path: Path) -> None:
    """密钥文件落盘后收紧权限（POSIX 0600；Windows 用 icacls 仅保留当前用户）。"""
    if os.name == "nt":
        user = os.environ.get("USERNAME", "").strip()
        if user:
            try:
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                return
            except (OSError, subprocess.SubprocessError):
                pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_admin_key() -> tuple[str, bool]:
    """确保管理员密钥安全。返回 (当前生效密钥, 是否本次新生成)。"""
    # 只有显式声明开发/测试（GATEWAY_DEV_BYPASS=1）才保留默认密钥；
    # 非 Windows 源码/容器部署同样必须生成随机密钥，避免默认口令暴露。
    if is_dev_mode():
        return settings.admin_master_key, False

    if settings.admin_master_key != DEFAULT_ADMIN_KEY:
        # 已显式配置自定义密钥，不动
        return settings.admin_master_key, False

    kf = _key_file()
    if kf.exists():
        stored = kf.read_text(encoding="utf-8").strip()
        if stored and stored != DEFAULT_ADMIN_KEY:
            settings.admin_master_key = stored
            return stored, False

    key = "gw-" + secrets.token_hex(16)
    try:
        kf.write_text(key, encoding="utf-8")
        _restrict_key_file(kf)
    except OSError as exc:  # noqa: BLE001
        logger.error("[admin-key] 无法写入 %s：%s", kf, exc)
    settings.admin_master_key = key
    logger.warning(
        "[admin-key] 已自动生成随机管理员密钥并保存到 %s，请妥善保管", kf
    )
    return key, True


def ensure_auditor_key() -> tuple[str, bool]:
    """确保审计员只读密钥不沿用公开默认值。返回 (当前生效密钥, 是否本次新生成)。

    - 开发/测试模式（GATEWAY_DEV_BYPASS=1）保留默认值便于测试；
    - 已显式配置非默认值 → 原样生效；
    - 否则读取/生成独立文件 admin_auditor_key.txt 中的随机密钥。
    """
    if is_dev_mode():
        return settings.admin_auditor_key, False

    if settings.admin_auditor_key and settings.admin_auditor_key != DEFAULT_AUDITOR_KEY:
        return settings.admin_auditor_key, False

    kf = _auditor_key_file()
    if kf.exists():
        stored = kf.read_text(encoding="utf-8").strip()
        if stored and stored != DEFAULT_AUDITOR_KEY:
            settings.admin_auditor_key = stored
            return stored, False

    key = "gw-aud-" + secrets.token_hex(16)
    try:
        kf.write_text(key, encoding="utf-8")
        _restrict_key_file(kf)
    except OSError as exc:  # noqa: BLE001
        logger.error("[auditor-key] 无法写入 %s：%s", kf, exc)
    settings.admin_auditor_key = key
    logger.warning(
        "[auditor-key] 已自动生成随机审计员只读密钥并保存到 %s，请妥善保管", kf
    )
    return key, True
