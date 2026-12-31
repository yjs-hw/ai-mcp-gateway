"""出站请求 SSRF 防护。

网关作为代理代为发起上游请求，若通道 base_url 被篡改为内网/元数据
地址，会被利用为探测内网的跳板。出站前强制解析目标 IP，阻断回环、
私网、链路本地（含云元数据 169.254.169.254）、CGNAT（100.64.0.0/10，
含阿里云元数据 100.100.100.200）以及一切非全局单播地址。
"""
import ipaddress
import socket
from urllib.parse import urlparse


class SsrfBlocked(Exception):
    """出站目标命中 SSRF 黑名单。"""

    def __init__(self, url: str, reason: str = "") -> None:
        super().__init__(f"SSRF blocked: {url} {reason}")


def _is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_loopback      # 127.0.0.0/8, ::1
        or ip.is_private    # 10/8, 172.16/12, 192.168/16, fc00::/7 等
        or ip.is_link_local # 169.254.0.0/16（含云元数据 169.254.169.254）, fe80::/10
        or ip.is_multicast
        or ip.is_unspecified
        # 100.64.0.0/10（CGNAT，含阿里云元数据 100.100.100.200）、保留段、
        # 基准测试段、文档段等 is_global=False 的地址一律拦截。
        # is_global 为 False 的地址不应作为公网模型/MCP 上游目标。
        or not ip.is_global
    )


def _allowlisted(host: str) -> bool:
    """显式白名单：本地/内网模型地址需要放行时用（SSRF_ALLOW_HOSTS）。"""
    try:
        from gateway.config import settings

        raw = getattr(settings, "ssrf_allow_hosts", "") or ""
    except Exception:  # noqa: BLE001
        return False
    names = {x.strip().lower() for x in raw.split(",") if x.strip()}
    return bool(names) and host.strip().lower() in names


def assert_url_allowed(url: str) -> None:
    """校验出站 URL；命中黑名单抛 SsrfBlocked。白名单主机直接放行。"""
    host = urlparse(url).hostname
    if not host:
        raise SsrfBlocked(url, "no host")
    if _allowlisted(host):
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SsrfBlocked(url, f"dns resolve failed: {exc}") from exc
    seen: set[str] = set()
    for info in infos:
        ip_str = info[4][0]
        if ip_str in seen:
            continue
        seen.add(ip_str)
        ip = ipaddress.ip_address(ip_str)
        if _is_blocked(ip):
            raise SsrfBlocked(url, f"target resolves to blocked address {ip_str}")


def resolve_allowed_ips(url: str) -> list[str]:
    """解析 URL 并返回全部非黑名单 IP（用于防 DNS 重绑定：连接时校验对端 IP 必须在此集合）。

    任一条解析结果命中黑名单即抛 SsrfBlocked。调用方在建立连接后应比对
    socket.getpeername() 返回的 IP 是否属于本列表，防止解析后被篡改重绑定。
    """
    host = urlparse(url).hostname
    if not host:
        raise SsrfBlocked(url, "no host")
    return resolve_host_allowed_ips(host, 0)


def assert_peer_ip_pinned(url: str, peer_ip: str) -> None:
    """连接建立后调用：校验实际对端 IP 与解析期一致，防 DNS 重绑定。"""
    allowed = set(resolve_allowed_ips(url))
    if peer_ip not in allowed:
        raise SsrfBlocked(url, f"peer ip {peer_ip} not in pinned resolve set {sorted(allowed)}")

def resolve_host_allowed_ips(host: str, port: int = 0) -> list[str]:
    """解析主机并返回全部非黑名单 IP；用于连接期固定解析结果，防 DNS 重绑定。"""
    host = str(host or "").strip()
    if not host:
        raise SsrfBlocked("", "no host")
    # IP 字面量不触发 DNS
    try:
        ip = ipaddress.ip_address(host)
        if _is_blocked(ip) and not _allowlisted(host):
            raise SsrfBlocked(host, f"target resolves to blocked address {host}")
        return [host]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port or None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SsrfBlocked(host, f"dns resolve failed: {exc}") from exc
    allowed: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if ip_str in allowed:
            continue
        ip = ipaddress.ip_address(ip_str)
        if _allowlisted(host):
            allowed.append(ip_str)
            continue
        if _is_blocked(ip):
            raise SsrfBlocked(host, f"target resolves to blocked address {ip_str}")
        allowed.append(ip_str)
    if not allowed:
        raise SsrfBlocked(host, "no usable address")
    return allowed
