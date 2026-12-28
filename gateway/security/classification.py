"""涉密控制：数据密级、内网判定与比较工具。

密级从低到高：public(公开) < internal(内部) < secret(秘密) < confidential(机密)。
约定：资源的 `max_level` 表示它"最多可以承载/处理到哪一级"，请求声明的
数据密级只要不高于该等级即可放行；高于则拒绝（fail-closed）。
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

LEVELS: list[str] = ["public", "internal", "secret", "confidential"]
LEVEL_CN: dict[str, str] = {
    "public": "公开",
    "internal": "内部",
    "secret": "秘密",
    "confidential": "机密",
}
LEVEL_RANK: dict[str, int] = {name: idx for idx, name in enumerate(LEVELS)}
DEFAULT_LEVEL = "internal"

_INTERNAL_SUFFIXES = (".local", ".internal", ".lan", ".intra", ".corp")


def normalize(level: str | None, default: str = "public") -> str:
    """把任意输入归一化成合法密级；非法值落回 default。"""
    if not level:
        return default
    value = str(level).strip().lower()
    alias = {"公开": "public", "内部": "internal", "秘密": "secret", "机密": "confidential"}
    value = alias.get(value, value)
    return value if value in LEVEL_RANK else default


def rank(level: str | None) -> int:
    return LEVEL_RANK.get(normalize(level, "public"), 0)


def at_least(resource_level: str | None, data_level: str | None) -> bool:
    """资源授权等级是否足够承载 data_level 的数据。"""
    return rank(resource_level) >= rank(data_level)


def label(level: str | None) -> str:
    key = normalize(level, "public")
    return f"{LEVEL_CN[key]}（{key}）"


def level_options() -> list[dict]:
    return [{"id": key, "label": LEVEL_CN[key]} for key in LEVELS]


def is_internal_url(url: str | None) -> bool:
    """判断上游地址是否内网/本地。

    判定规则（命中即内网）：
    - 无主机名 或 localhost / *.localhost
    - IP 属于回环、私有网段、链路本地（含 IPv6 ULA / fe80）
    - 主机名以 .local/.internal/.lan/.intra/.corp 结尾
    - 不带点的主机名（容器名、内网单标签域名，如 ollama、gateway）
    其余一律视为外网（fail-closed）。
    """
    if not url:
        return False
    raw = str(url).strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        host = (urlparse(raw).hostname or "").strip().lower()
    except ValueError:
        return False
    if not host:
        return False
    if host in ("localhost",) or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return bool(ip.is_loopback or ip.is_private or ip.is_link_local)
    except ValueError:
        pass
    if host.endswith(_INTERNAL_SUFFIXES):
        return True
    if "." not in host:
        return True
    return False
