"""脱敏与安全工具测试。"""
import hashlib
import hmac

from gateway.security.desensitize import desensitize_payload, mask_text
from gateway.security.signature import _sign


def test_mask_phone():
    assert mask_text("我的手机号是13812345678哦") == "我的手机号是138****5678哦"


def test_mask_idcard():
    out = mask_text("身份证110101199003078517")
    assert out.startswith("身份证110101********")
    assert out.endswith("517")


def test_mask_email():
    assert mask_text("邮箱abcdef@qq.com") == "邮箱abc***@qq.com"


def test_desensitize_messages():
    payload = {
        "messages": [
            {"role": "user", "content": "联系我13812345678"},
            {"role": "user", "content": [{"type": "text", "text": "mail test@x.com"}]},
        ]
    }
    res = desensitize_payload(payload)
    assert "138****5678" in res["messages"][0]["content"]
    assert "***@x.com" in res["messages"][1]["content"][0]["text"]


def test_signature_match():
    secret = "secret"
    msg = "POST\n/v1/chat/completions\n100\nnonce\nbody"
    sig = _sign(secret, msg)
    assert hmac.compare_digest(sig, hmac.new(b"secret", msg.encode(), hashlib.sha256).hexdigest())


# ----------------------------------------------------------------------
# 首启随机管理员密钥
# ----------------------------------------------------------------------
def test_admin_key_generated_then_reused(monkeypatch, tmp_path):
    from gateway.security import keygen
    import gateway.config as cfg

    monkeypatch.setattr(keygen, "is_dev_mode", lambda: False)
    monkeypatch.setattr(cfg.settings, "admin_master_key", keygen.DEFAULT_ADMIN_KEY)
    monkeypatch.setattr(cfg.settings, "admin_key_file", str(tmp_path / "admin_key.txt"))

    key, generated = keygen.ensure_admin_key()
    assert generated is True
    assert key.startswith("gw-") and len(key) == 35  # gw- + 32 位十六进制
    assert (tmp_path / "admin_key.txt").read_text(encoding="utf-8") == key
    assert cfg.settings.admin_master_key == key

    # 二次启动：复用已保存的密钥，不再生成
    key2, generated2 = keygen.ensure_admin_key()
    assert key2 == key and generated2 is False


def test_admin_key_respects_custom_config(monkeypatch, tmp_path):
    from gateway.security import keygen
    import gateway.config as cfg

    monkeypatch.setattr(keygen, "is_dev_mode", lambda: False)
    monkeypatch.setattr(cfg.settings, "admin_master_key", "gw-custom-key")
    monkeypatch.setattr(cfg.settings, "admin_key_file", str(tmp_path / "admin_key.txt"))

    key, generated = keygen.ensure_admin_key()
    assert key == "gw-custom-key" and generated is False
    assert not (tmp_path / "admin_key.txt").exists()


# ----------------------------------------------------------------------
# Prometheus 导出
# ----------------------------------------------------------------------
def test_metrics_prometheus_format():
    from gateway.monitor.metrics import Metrics

    m = Metrics()
    m.record("deepseek", True, 12.5, tokens_in=10, tokens_out=5, cost=0.001)
    m.record("deepseek", False, 20.0)
    m.record(None, True, 0.0, cache_hit=True)
    text = m.to_prometheus()
    assert "gateway_requests_total 3" in text
    assert "gateway_requests_failed_total 1" in text
    assert "gateway_cache_hits_total 1" in text
    assert 'gateway_provider_requests_total{provider="deepseek"} 2' in text
    assert "gateway_avg_latency_ms" in text


# ----------------------------------------------------------------------
# 语义缓存：可选嵌入后端
# ----------------------------------------------------------------------
def test_semantic_cache_embed_backend_fallback():
    import asyncio

    import gateway.config as cfg
    from gateway.governance import semantic_cache as sc

    # 未配置嵌入后端：走内置轻量特征（128 维）
    assert sc.embedding_enabled() is False

    async def run():
        vec = await sc._vectorize("帮我推荐一款千元以内的跑鞋")
        assert len(vec) == sc._DIM
        # 嵌入服务不可用时回退轻量特征且不抛异常
        cfg.settings.semantic_cache_embed_url = "http://127.0.0.1:1"
        cfg.settings.semantic_cache_embed_timeout = 0.3
        vec2 = await sc._vectorize("帮我推荐一款一千元以内的跑步鞋")
        assert len(vec2) == sc._DIM
        cfg.settings.semantic_cache_embed_url = ""

    asyncio.run(run())
