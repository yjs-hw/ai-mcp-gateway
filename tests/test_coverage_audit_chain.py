"""L0 离线回归：gateway.security.audit_chain 决策事件哈希链、落库与锚定。

使用 tmp_path 下的真实 SQLite 文件、进程内 MemoryBackend 和本地假 KV；
锚定 HTTP 通过 monkeypatch 拦截，不访问外网。
"""
import asyncio
import hashlib
import hmac
import json
import uuid

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.config import settings
from gateway.database import Base
from gateway.models import AuditChainEntry
from gateway.security.audit_chain import (
    AuditChain,
    ChainRecord,
    compute_mac,
    event_payload,
    link_hash,
    sha256,
    verify_chain,
)
from gateway.security.policy_engine import Decision, DecisionEvent
from gateway.store import kv_store


@pytest.fixture(autouse=True)
def _audit_settings(monkeypatch):
    monkeypatch.setattr(settings, "audit_mac_key", "")
    monkeypatch.setattr(settings, "audit_chain_anchor_url", "")


def _event(stage="input", action="allow", rule="rule-a", payload_hash=""):
    return DecisionEvent(
        stage=stage,
        final_action=action,
        decisions=[Decision("detector-a", rule, 0.5, action)],
        payload_hash=payload_hash,
    )


class _SyncKV:
    def __init__(self, data=None):
        self.data = dict(data or {})
        self.ttls = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, ttl=None):
        self.data[key] = value
        self.ttls[key] = ttl


class _BrokenDB:
    def add(self, obj):
        raise RuntimeError("audit database unavailable")


def test_pure_hash_helpers_and_record_serialization():
    assert sha256("abc") == hashlib.sha256(b"abc").hexdigest()

    event = _event(payload_hash="0" * 32)
    serialized = event_payload(event)
    assert serialized == json.dumps(event.to_dict(), sort_keys=True, ensure_ascii=False)
    assert json.loads(serialized)["stage"] == "input"

    payload_hash = sha256(serialized)
    assert link_hash("genesis", payload_hash) == sha256("genesis|" + payload_hash)
    assert link_hash("genesis", payload_hash) != link_hash("other", payload_hash)

    record = ChainRecord(
        payload_hash=payload_hash,
        prev_hash="genesis",
        link_hash=link_hash("genesis", payload_hash),
        mac="mac-value",
    )
    assert record.to_dict() == {
        "payload_hash": payload_hash,
        "prev_hash": "genesis",
        "link_hash": link_hash("genesis", payload_hash),
        "mac": "mac-value",
    }


def test_compute_mac_is_empty_without_key_and_hmac_with_key(monkeypatch):
    args = ("req-1", 0, "genesis", "payload-hash", "link-hash")
    assert compute_mac(*args) == ""

    monkeypatch.setattr(settings, "audit_mac_key", "audit-mac-secret")
    mac = compute_mac(*args)
    expected = hmac.new(
        b"audit-mac-secret",
        b"req-1|0|genesis|payload-hash|link-hash",
        hashlib.sha256,
    ).hexdigest()
    assert mac == expected
    assert len(mac) == 64
    assert compute_mac("req-1", 1, "genesis", "payload-hash", "link-hash") != mac


def test_local_chain_links_events_and_returns_records_without_kv():
    chain = AuditChain("req-local")
    first_event = _event("input", "allow")
    second_event = _event("output", "flag", rule="rule-b")

    first = asyncio.run(chain.append(first_event))
    second = asyncio.run(chain.append(second_event))

    assert first.prev_hash == AuditChain.GENESIS == "genesis"
    assert first.payload_hash == sha256(event_payload(first_event))
    assert first.link_hash == link_hash("genesis", first.payload_hash)
    assert second.prev_hash == first.link_hash
    assert second.link_hash == link_hash(first.link_hash, second.payload_hash)
    assert second.payload_hash == sha256(event_payload(second_event))
    assert first.mac == second.mac == ""
    assert asyncio.run(chain.prev_hash()) == second.link_hash
    assert asyncio.run(chain.records()) == [first, second]
    assert verify_chain(asyncio.run(chain.records())) == (True, -1)


def test_sync_kv_persists_chain_and_new_instance_recovers_state():
    kv = _SyncKV()
    chain = AuditChain("req-sync", kv=kv)

    first = asyncio.run(chain.append(_event("input")))
    second = asyncio.run(chain.append(_event("output")))

    key = "audit:chain:req-sync"
    stored = json.loads(kv.data[key])
    assert [item["link_hash"] for item in stored] == [first.link_hash, second.link_hash]
    assert [item["prev_hash"] for item in stored] == ["genesis", first.link_hash]
    assert kv.ttls[key] == 86400

    restored = AuditChain("req-sync", kv=kv)
    assert asyncio.run(restored.prev_hash()) == second.link_hash
    records = asyncio.run(restored.records())
    assert [rec.link_hash for rec in records] == [first.link_hash, second.link_hash]
    assert verify_chain(records) == (True, -1)

    third = asyncio.run(restored.append(_event("tool")))
    assert third.prev_hash == second.link_hash
    assert len(json.loads(kv.data[key])) == 3


def test_empty_stored_chain_falls_back_to_genesis():
    kv = _SyncKV({"audit:chain:req-empty": "[]"})
    chain = AuditChain("req-empty", kv=kv)

    assert asyncio.run(chain.prev_hash()) == "genesis"
    assert asyncio.run(chain.records()) == []


def test_async_kv_persists_and_recovers_chain():
    request_id = "req-async-" + uuid.uuid4().hex
    key = f"audit:chain:{request_id}"
    chain = AuditChain(request_id, kv=kv_store)

    try:
        first = asyncio.run(chain.append(_event("input")))
        second = asyncio.run(chain.append(_event("output")))

        stored = json.loads(asyncio.run(kv_store.get(key)))
        assert [item["link_hash"] for item in stored] == [first.link_hash, second.link_hash]

        restored = AuditChain(request_id, kv=kv_store)
        assert asyncio.run(restored.prev_hash()) == second.link_hash
        records = asyncio.run(restored.records())
        assert [rec.link_hash for rec in records] == [first.link_hash, second.link_hash]
        assert verify_chain(records) == (True, -1)
    finally:
        asyncio.run(kv_store.delete(key))


def test_append_persists_rows_to_database_with_mac(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'audit.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    db = Session()
    try:
        monkeypatch.setattr(settings, "audit_mac_key", "db-audit-mac-key")
        chain = AuditChain("req-db", db=db)

        first = asyncio.run(chain.append(_event("input")))
        second = asyncio.run(chain.append(_event("output")))
        db.commit()

        rows = (
            db.query(AuditChainEntry)
            .filter_by(request_id="req-db")
            .order_by(AuditChainEntry.seq)
            .all()
        )
        assert [row.seq for row in rows] == [0, 1]
        assert [row.stage for row in rows] == ["input", "output"]
        assert [row.payload_hash for row in rows] == [first.payload_hash, second.payload_hash]
        assert [row.prev_hash for row in rows] == ["genesis", first.link_hash]
        assert [row.link_hash for row in rows] == [first.link_hash, second.link_hash]
        assert [row.mac for row in rows] == [first.mac, second.mac]
        assert all(len(row.mac) == 64 for row in rows)
    finally:
        db.close()
        engine.dispose()


def test_database_failure_does_not_break_append():
    chain = AuditChain("req-db-fail", db=_BrokenDB())

    record = asyncio.run(chain.append(_event("input")))

    assert record.link_hash == link_hash("genesis", record.payload_hash)
    assert asyncio.run(chain.prev_hash()) == record.link_hash


def test_anchor_is_not_called_when_url_is_empty(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("anchor HTTP call must not happen without configured URL")

    monkeypatch.setattr(httpx, "post", fail)
    chain = AuditChain("req-anchor-off")

    record = asyncio.run(chain.append(_event("input")))

    assert record.link_hash == link_hash("genesis", record.payload_hash)


def test_anchor_posts_link_hash_when_url_is_configured(monkeypatch):
    calls = []

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))

    monkeypatch.setattr(settings, "audit_chain_anchor_url", "http://anchor.invalid/ingest")
    monkeypatch.setattr(httpx, "post", fake_post)
    chain = AuditChain("req-anchor-on")

    record = asyncio.run(chain.append(_event("input")))

    assert calls == [
        (
            "http://anchor.invalid/ingest",
            {
                "timeout": 2.0,
                "json": {"request_id": "req-anchor-on", "link_hash": record.link_hash},
            },
        )
    ]


def test_anchor_failure_is_swallowed(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("anchor service unreachable")

    monkeypatch.setattr(settings, "audit_chain_anchor_url", "http://anchor.invalid/ingest")
    monkeypatch.setattr(httpx, "post", boom)
    chain = AuditChain("req-anchor-fail")

    record = asyncio.run(chain.append(_event("input")))

    assert asyncio.run(chain.prev_hash()) == record.link_hash
    assert asyncio.run(chain.records()) == [record]


def test_verify_chain_detects_tampered_payload_or_link():
    chain = AuditChain("req-verify")
    asyncio.run(chain.append(_event("input")))
    asyncio.run(chain.append(_event("output")))
    asyncio.run(chain.append(_event("tool")))
    records = asyncio.run(chain.records())

    assert verify_chain(records) == (True, -1)
    assert verify_chain([]) == (True, -1)

    tampered_payload = [
        records[0],
        records[1],
        ChainRecord(
            payload_hash="f" * 64,
            prev_hash=records[2].prev_hash,
            link_hash=records[2].link_hash,
            mac=records[2].mac,
        ),
    ]
    assert verify_chain(tampered_payload) == (False, 2)

    tampered_link = [
        records[0],
        ChainRecord(
            payload_hash=records[1].payload_hash,
            prev_hash=records[1].prev_hash,
            link_hash="0" * 64,
            mac=records[1].mac,
        ),
        records[2],
    ]
    assert verify_chain(tampered_link) == (False, 1)


def test_verify_chain_detects_broken_prev_link_even_when_link_is_self_consistent():
    first = ChainRecord(
        payload_hash="a" * 64,
        prev_hash="genesis",
        link_hash=link_hash("genesis", "a" * 64),
    )
    second = ChainRecord(
        payload_hash="b" * 64,
        prev_hash="not-first-link",
        link_hash=link_hash("not-first-link", "b" * 64),
    )

    assert verify_chain([first, second]) == (False, 1)
