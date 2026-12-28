"""L0 离线回归：gateway.security.ssrf 出站 SSRF 防护。

DNS 解析通过 monkeypatch 注入，不访问真实网络；白名单与解析结果均只走本地逻辑。
"""
import ipaddress
import socket
import sys

import pytest

from gateway.config import settings
from gateway.security import ssrf
from gateway.security.ssrf import (
    SsrfBlocked,
    _is_blocked,
    assert_peer_ip_pinned,
    assert_url_allowed,
    resolve_allowed_ips,
)


@pytest.fixture(autouse=True)
def _clear_allowlist(monkeypatch):
    monkeypatch.setattr(settings, "ssrf_allow_hosts", "")


def _infos(*ips):
    return [
        (
            socket.AF_INET6 if ":" in ip else socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            (ip, 0),
        )
        for ip in ips
    ]


def _set_dns(monkeypatch, *ips):
    calls = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        calls.append((host, port))
        return _infos(*ips)

    monkeypatch.setattr(ssrf.socket, "getaddrinfo", fake_getaddrinfo)
    return calls


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.1.2.3",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
    ],
)
def test_blocked_ranges_include_loopback_private_link_local_multicast(ip):
    assert _is_blocked(ipaddress.ip_address(ip)) is True


@pytest.mark.parametrize(
    "ip",
    [
        "8.8.8.8",
        "1.1.1.1",
        "93.184.216.34",
        "172.32.0.1",
        "2606:4700:4700::1111",
    ],
)
def test_public_addresses_are_not_blocked(ip):
    assert _is_blocked(ipaddress.ip_address(ip)) is False


@pytest.mark.parametrize(
    "url", ["", "not-a-url", "http://", "127.0.0.1:8080", "http:///path"]
)
@pytest.mark.parametrize("func", [assert_url_allowed, resolve_allowed_ips])
def test_url_without_host_is_blocked(url, func):
    with pytest.raises(SsrfBlocked) as excinfo:
        func(url)
    assert "no host" in str(excinfo.value)
    assert str(excinfo.value).startswith(f"SSRF blocked: {url} ")


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "169.254.169.254",
        "10.1.2.3",
        "::1",
        "fe80::1",
        "224.0.0.1",
        "0.0.0.0",
    ],
)
@pytest.mark.parametrize("func", [assert_url_allowed, resolve_allowed_ips])
def test_host_resolving_to_blocked_ip_is_rejected(monkeypatch, ip, func):
    _set_dns(monkeypatch, ip)
    with pytest.raises(SsrfBlocked) as excinfo:
        func("http://rebind.example/v1")
    message = str(excinfo.value)
    assert "target resolves to blocked address" in message
    assert ip in message


def test_public_host_resolves_and_pins_peer(monkeypatch):
    calls = _set_dns(monkeypatch, "93.184.216.34", "2606:4700:4700::1111")

    assert assert_url_allowed("https://api.example.com/v1?q=1") is None
    assert calls[0] == ("api.example.com", None)
    assert resolve_allowed_ips("https://api.example.com/v1") == [
        "93.184.216.34",
        "2606:4700:4700::1111",
    ]
    assert assert_peer_ip_pinned("https://api.example.com/v1", "93.184.216.34") is None
    assert (
        assert_peer_ip_pinned("https://api.example.com/v1", "2606:4700:4700::1111")
        is None
    )


def test_one_blocked_answer_rejects_the_whole_resolution(monkeypatch):
    # 重复公网地址覆盖去重分支，随后的内网地址必须使整体拒绝
    _set_dns(monkeypatch, "93.184.216.34", "93.184.216.34", "10.0.0.5")

    with pytest.raises(SsrfBlocked, match="10.0.0.5"):
        assert_url_allowed("https://mixed.example/")
    with pytest.raises(SsrfBlocked, match="10.0.0.5"):
        resolve_allowed_ips("https://mixed.example/")


@pytest.mark.parametrize("func", [assert_url_allowed, resolve_allowed_ips])
def test_dns_failure_denies_by_default(monkeypatch, func):
    def boom(host, port, *args, **kwargs):
        raise socket.gaierror("simulated resolver outage")

    monkeypatch.setattr(ssrf.socket, "getaddrinfo", boom)
    with pytest.raises(SsrfBlocked, match="dns resolve failed"):
        func("https://unresolvable.example/")


def test_allowlisted_host_skips_dns_for_url_check(monkeypatch):
    monkeypatch.setattr(settings, "ssrf_allow_hosts", " 127.0.0.1, , LOCALHOST , ")

    def must_not_resolve(*args, **kwargs):
        raise AssertionError("allowlisted host must not be resolved by assert_url_allowed")

    monkeypatch.setattr(ssrf.socket, "getaddrinfo", must_not_resolve)

    assert assert_url_allowed("http://127.0.0.1:11434/v1/chat/completions") is None
    assert assert_url_allowed("http://localhost:11434/") is None
    assert assert_url_allowed("http://LocalHost:11434/") is None


def test_allowlisted_host_returns_resolved_loopback_ips(monkeypatch):
    monkeypatch.setattr(settings, "ssrf_allow_hosts", "127.0.0.1,localhost")
    _set_dns(monkeypatch, "127.0.0.1", "::1")

    assert resolve_allowed_ips("http://localhost:11434/") == ["127.0.0.1", "::1"]
    assert assert_peer_ip_pinned("http://localhost:11434/", "127.0.0.1") is None


def test_allowlisted_host_with_dns_failure_is_rejected(monkeypatch):
    monkeypatch.setattr(settings, "ssrf_allow_hosts", "localhost")

    def boom(*args, **kwargs):
        raise socket.gaierror("no answer")

    monkeypatch.setattr(ssrf.socket, "getaddrinfo", boom)

    # URL 预检对白名单直接放行，但需要真实对端 IP 的解析仍会失败并拒绝
    assert assert_url_allowed("http://localhost:11434/") is None
    with pytest.raises(SsrfBlocked, match="dns resolve failed"):
        resolve_allowed_ips("http://localhost:11434/")


def test_allowlist_does_not_cover_other_hosts(monkeypatch):
    monkeypatch.setattr(settings, "ssrf_allow_hosts", "localhost,ollama")
    _set_dns(monkeypatch, "127.0.0.1")

    with pytest.raises(SsrfBlocked, match="127.0.0.1"):
        assert_url_allowed("http://127.0.0.1:11434/")
    with pytest.raises(SsrfBlocked, match="127.0.0.1"):
        resolve_allowed_ips("http://127.0.0.1:11434/")


def test_allowlist_lookup_falls_back_to_deny_when_settings_unavailable(monkeypatch):
    monkeypatch.setitem(sys.modules, "gateway.config", None)

    assert ssrf._allowlisted("127.0.0.1") is False


def test_peer_ip_mismatch_is_rejected(monkeypatch):
    _set_dns(monkeypatch, "93.184.216.34", "8.8.4.4")
    url = "https://pinned.example:8443/v1"

    assert_peer_ip_pinned(url, "93.184.216.34")
    assert_peer_ip_pinned(url, "8.8.4.4")

    with pytest.raises(SsrfBlocked) as excinfo:
        assert_peer_ip_pinned(url, "127.0.0.1")
    message = str(excinfo.value)
    assert "peer ip 127.0.0.1 not in pinned resolve set" in message
    assert "8.8.4.4" in message and "93.184.216.34" in message


def test_peer_ip_pinning_rejects_when_host_now_resolves_to_blocked(monkeypatch):
    _set_dns(monkeypatch, "169.254.169.254")

    with pytest.raises(SsrfBlocked, match="blocked address"):
        assert_peer_ip_pinned("http://metadata.example/", "169.254.169.254")
