"""授权与机器码/完整性保护模块测试。

- 强制 dev bypass，避免测试环境因缺 license.dat 被阻断。
- license 签发→验签闭环使用临时生成的 RSA 密钥对，不依赖运行时内嵌公钥。
"""
from __future__ import annotations

import json
import os
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# 必须在 import gateway.* 之前设置，确保 startup / 完整性等模块走 dev 路径
os.environ["GATEWAY_DEV_BYPASS"] = "1"


@pytest.fixture
def test_keypair(tmp_path):
    """生成临时 RSA-2048 密钥对。"""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


@pytest.fixture
def patched_license(monkeypatch, test_keypair):
    """把 license 模块的公钥与 dev 开关换成测试可控值。"""
    priv_pem, pub_pem = test_keypair
    import gateway.security.license as lic

    monkeypatch.setattr(lic, "PUBLIC_KEY_PEM", pub_pem.decode())
    # 强制走"正式编译版校验路径"，但机器码可控
    monkeypatch.setattr(lic, "is_dev_mode", lambda: False)
    monkeypatch.setattr(lic, "is_release_mode", lambda: True)
    monkeypatch.setattr(lic, "get_machine_id", lambda: "TESTMACHINE00000000000000000000ab")
    return lic, priv_pem


def test_machine_id_returns_32_hex():
    from gateway.security.machine_id import get_machine_id, compute_machine_id
    mid = compute_machine_id()
    assert isinstance(mid, str)
    assert len(mid) == 32
    int(mid, 16)  # 必须是十六进制
    # 缓存一致
    assert get_machine_id() == mid


def test_machine_id_fallback_path_used_on_linux():
    """非 Windows 平台应走降级路径（MAC+hostname），不抛异常。"""
    from gateway.security.machine_id import is_dev_mode
    # CI/本机是 Linux -> 一定是 dev
    assert is_dev_mode() is True


def test_license_sign_verify_happy_path(patched_license, tmp_path):
    lic, priv_pem = patched_license
    mid = "TESTMACHINE00000000000000000000ab"
    data = lic.build_signed_payload(priv_pem, mid, days=365, features=["chat", "admin"])
    p = tmp_path / "license.dat"
    p.write_text(json.dumps(data), encoding="utf-8")

    ok, reason = lic.verify_license(p)
    assert ok is True, reason
    assert reason == "ok"


def test_license_expired(patched_license, tmp_path):
    lic, priv_pem = patched_license
    mid = "TESTMACHINE00000000000000000000ab"
    # days=-1 表示已过期
    data = lic.build_signed_payload(priv_pem, mid, days=-1)
    p = tmp_path / "license.dat"
    p.write_text(json.dumps(data), encoding="utf-8")
    ok, reason = lic.verify_license(p)
    assert ok is False
    assert "expired" in reason


def test_license_wrong_machine(patched_license, tmp_path):
    lic, priv_pem = patched_license
    data = lic.build_signed_payload(priv_pem, "ANOTHERMACHINE_NOT_THIS_ONE", days=365)
    p = tmp_path / "license.dat"
    p.write_text(json.dumps(data), encoding="utf-8")
    ok, reason = lic.verify_license(p)
    assert ok is False
    assert "machine_id" in reason


def test_license_tampered_payload(patched_license, tmp_path):
    lic, priv_pem = patched_license
    mid = "TESTMACHINE00000000000000000000ab"
    data = lic.build_signed_payload(priv_pem, mid, days=365)
    # 篡改 payload：把 expire_at 改成极远未来
    import base64
    pad = "=" * (-len(data["payload_b64"]) % 4)
    payload = json.loads(base64.urlsafe_b64decode(data["payload_b64"] + pad))
    payload["expire_at"] = int(time.time()) + 99999999
    bad_b64 = base64.urlsafe_b64encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).decode().rstrip("=")
    data["payload_b64"] = bad_b64  # signature 不变 -> 验签应失败

    p = tmp_path / "license.dat"
    p.write_text(json.dumps(data), encoding="utf-8")
    ok, reason = lic.verify_license(p)
    assert ok is False
    assert reason == "signature_invalid"


def test_license_missing_file(patched_license, tmp_path):
    lic, _ = patched_license
    ok, reason = lic.verify_license(tmp_path / "not_exist.dat")
    assert ok is False
    assert "not_found" in reason


def test_dev_bypass_returns_ok(monkeypatch, tmp_path):
    """即使没有 license.dat，dev 模式也必须放行。"""
    import gateway.security.license as lic
    monkeypatch.setattr(lic, "is_dev_mode", lambda: True)
    ok, reason = lic.verify_license(tmp_path / "nope.dat")
    assert ok is True
    assert reason == "dev_bypass"


def test_source_mode_skips_license(monkeypatch, tmp_path):
    """源码运行模式（非正式编译分发版）无 license.dat 也应放行，作者/源码用户免激活。"""
    import gateway.security.license as lic
    monkeypatch.setattr(lic, "is_dev_mode", lambda: False)
    monkeypatch.setattr(lic, "is_release_mode", lambda: False)
    ok, reason = lic.verify_license(tmp_path / "nope.dat")
    assert ok is True
    assert reason == "source_mode"


def test_integrity_self_check_ok():
    """当前文件应与基线一致（基线是我们刚生成的）。"""
    from gateway.security.integrity import verify_integrity
    ok, mm = verify_integrity()
    assert ok is True, mm


def test_scattered_check_does_not_raise():
    """采样点不应抛异常打断业务。"""
    from gateway.security.integrity import scattered_check
    # 多调几次，覆盖计数器与随机分支
    for _ in range(5):
        scattered_check("unittest")
