"""涉密控制测试：密级体系、禁外联、后台开关与准入拦截。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app
from gateway.security import classification as cls

MASTER = {"X-Admin-Key": "gw-admin-master-key"}
AUDITOR = {"X-Admin-Key": "gw-admin-auditor-key"}


@pytest.fixture()
def ctx(tmp_path):
    db_url = f"sqlite:///{tmp_path}/test_classified.db"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, Session
    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 纯函数
# ---------------------------------------------------------------------------
def test_levels_order_and_normalize():
    assert cls.rank("confidential") > cls.rank("secret") > cls.rank("internal") > cls.rank("public")
    assert cls.normalize("秘密") == "secret"
    assert cls.normalize("机密") == "confidential"
    assert cls.normalize("bogus", "internal") == "internal"
    assert cls.at_least("secret", "internal") is True
    assert cls.at_least("internal", "secret") is False


def test_internal_url_detection():
    for url in (
        "http://127.0.0.1:11434/v1",
        "http://localhost:8000/v1",
        "http://10.0.0.5/v1",
        "http://172.16.3.9/v1",
        "http://192.168.1.5/v1",
        "http://ollama:11434/v1",
        "https://llm.corp/v1",
        "https://model.internal/v1",
    ):
        assert cls.is_internal_url(url) is True, url
    for url in ("https://api.deepseek.com", "https://dashscope.aliyuncs.com/compatible-mode/v1"):
        assert cls.is_internal_url(url) is False, url


def test_filter_channels_blocks_external_and_low_level():
    from types import SimpleNamespace as NS

    chans = [
        NS(name="公网", base_url="https://api.deepseek.com", max_level="confidential"),
        NS(name="内网低密", base_url="http://127.0.0.1:9/v1", max_level="internal"),
        NS(name="内网高密", base_url="http://127.0.0.1:10/v1", max_level="secret"),
    ]
    allowed, blocked = cls_filter(chans, "secret")
    assert [c.name for c in allowed] == ["内网高密"]
    assert {b["channel"] for b in blocked} == {"公网", "内网低密"}


def cls_filter(chans, level):
    from gateway import classified

    return classified.filter_channels(chans, level, block_external=True)


# ---------------------------------------------------------------------------
# 后台接口
# ---------------------------------------------------------------------------
def test_classified_admin_api(ctx):
    client, _ = ctx
    r = client.get("/admin/classified", headers=MASTER)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["enabled"] is False
    assert [x["id"] for x in data["levels"]] == ["public", "internal", "secret", "confidential"]
    assert data["channels"] == [] and data["tools"] == []

    r = client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "secret"})
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is True
    assert r.json()["default_level"] == "secret"

    r = client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "nope"})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "bad_level"

    # 审计员只读
    assert client.put("/admin/classified", headers=AUDITOR, json={"enabled": False}).status_code == 403

    # 关闭并复位默认密级
    r = client.put("/admin/classified", headers=MASTER, json={"enabled": False, "default_level": "internal"})
    assert r.json()["enabled"] is False and r.json()["default_level"] == "internal"


def test_channel_and_tool_level_update(ctx):
    client, _ = ctx
    ch = client.post("/admin/channels", headers=MASTER, json={
        "name": "内网vLLM", "provider": "openai", "model": "qwen-local",
        "base_url": "http://127.0.0.1:8000/v1", "api_key": "sk-test",
    }).json()
    r = client.put(f"/admin/classified/channel/{ch['id']}", headers=MASTER, json={"max_level": "confidential"})
    assert r.status_code == 200 and r.json()["max_level"] == "confidential"
    assert client.put(
        f"/admin/classified/channel/{ch['id']}", headers=MASTER, json={"max_level": "x"}
    ).status_code == 400

    tool = client.post("/admin/tools", headers=MASTER, json={"name": "secret_tool"}).json()
    r = client.put(f"/admin/classified/tool/{tool['id']}", headers=MASTER, json={"max_level": "secret"})
    assert r.status_code == 200 and r.json()["max_level"] == "secret"

    data = client.get("/admin/classified", headers=MASTER).json()
    ch_row = [c for c in data["channels"] if c["id"] == ch["id"]][0]
    assert ch_row["max_level"] == "confidential" and ch_row["internal"] is True


def test_chat_blocked_when_only_external_channel(ctx):
    """涉密模式 + 只有公网通道：对话请求应 403 classification_denied（禁外联）。"""
    client, _ = ctx
    client.post("/admin/channels", headers=MASTER, json={
        "name": "DeepSeek", "provider": "deepseek", "model": "deepseek-chat",
        "base_url": "https://api.deepseek.com", "api_key": "sk-x",
    })
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t1"}).json()
    client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "internal"})

    r = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": tenant["api_key"], "X-Data-Class": "internal"},
        json={"model": "auto", "messages": [{"role": "user", "content": "你好"}]},
    )
    assert r.status_code == 403, r.text
    body = r.json()
    assert body["error"]["code"] == "classification_denied"
    assert "intern" in body["error"]["message"] or "涉密" in body["error"]["message"]

    # 关闭涉密模式后不再因密级拦截（会去连公网，允许其返回非 403）
    client.put("/admin/classified", headers=MASTER, json={"enabled": False})
    r2 = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": tenant["api_key"]},
        json={"model": "auto", "messages": [{"role": "user", "content": "你好"}]},
    )
    assert not (r2.status_code == 403 and r2.json().get("error", {}).get("code") == "classification_denied")


def test_tool_blocked_by_level(ctx):
    client, _ = ctx
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t2"}).json()
    tool = client.post("/admin/tools", headers=MASTER, json={"name": "read_file"}).json()
    client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "internal"})

    r = client.post(
        "/v1/tools/call",
        headers={"X-API-Key": tenant["api_key"], "X-Data-Class": "secret"},
        json={"tool": "read_file", "action": "query", "params": {}},
    )
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "classification_denied"

    # 提升工具密级后，不再因密级被拦
    client.put(f"/admin/classified/tool/{tool['id']}", headers=MASTER, json={"max_level": "confidential"})
    r2 = client.post(
        "/v1/tools/call",
        headers={"X-API-Key": tenant["api_key"], "X-Data-Class": "secret"},
        json={"tool": "read_file", "action": "query", "params": {}},
    )
    assert not (r2.status_code == 403 and r2.json().get("error", {}).get("code") == "classification_denied"), r2.text
