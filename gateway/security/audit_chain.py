"""防篡改审计：结构化决策事件 + 载荷哈希 + 哈希链校验。

审计轨迹不存储原始敏感内容，仅保留事件载荷哈希与脱敏片段。每次调用
（输入阶段/输出阶段/工具阶段）产生决策事件，事件连同前一事件哈希计算
SHA-256 链式摘要，并保存 (payload_hash, prev, cur) 三元组；任一条事件
载荷或链节被修改，后续链节校验立即失败，实现可检测的防篡改。

存储：共享存储（Redis 可用时跨副本一致）+ 进程内内存兜底。
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass

from gateway.security.policy_engine import DecisionEvent


def sha256(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def event_payload(decision_event: DecisionEvent) -> str:
    """决策事件序列化载荷（用于哈希；不含原始敏感内容）。"""
    return json.dumps(decision_event.to_dict(), sort_keys=True, ensure_ascii=False)


def link_hash(prev_hash: str, payload_hash: str) -> str:
    """哈希链：sha256(prev_hash | payload_hash)。"""
    return sha256(f"{prev_hash}|{payload_hash}")


def _mac_key() -> bytes:
    from gateway.config import settings

    return (settings.audit_mac_key or "").encode("utf-8")


def compute_mac(request_id: str, seq: int, prev_hash: str, payload_hash: str, link: str) -> str:
    """链节 HMAC：配置了 audit_mac_key 时可用密钥证明链未被伪造。"""
    key = _mac_key()
    if not key:
        return ""
    msg = f"{request_id}|{seq}|{prev_hash}|{payload_hash}|{link}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


@dataclass
class ChainRecord:
    payload_hash: str
    prev_hash: str
    link_hash: str
    mac: str = ""

    def to_dict(self) -> dict:
        return {
            "payload_hash": self.payload_hash,
            "prev_hash": self.prev_hash,
            "link_hash": self.link_hash,
            "mac": self.mac,
        }


class AuditChain:
    """请求级哈希链（防篡改决策轨迹）。"""

    GENESIS = "genesis"

    def __init__(self, request_id: str, kv=None, db=None) -> None:
        self.request_id = request_id
        self._kv = kv
        self._db = db
        self._local: list[ChainRecord] = []

    async def _kv_get(self, key: str):
        if self._kv is None:
            return None
        val = self._kv.get(key)
        if hasattr(val, "__await__"):
            val = await val
        return val

    async def _kv_set(self, key: str, value: str, ttl: int) -> None:
        if self._kv is None:
            return
        val = self._kv.set(key, value, ttl)
        if hasattr(val, "__await__"):
            await val

    async def append(self, decision_event: DecisionEvent) -> ChainRecord:
        payload_hash = sha256(event_payload(decision_event))
        prev = await self.prev_hash()
        seq = len(self._local)
        link = link_hash(prev, payload_hash)
        rec = ChainRecord(payload_hash=payload_hash, prev_hash=prev,
                          link_hash=link,
                          mac=compute_mac(self.request_id, seq, prev, payload_hash, link))
        self._local.append(rec)
        # 落库：审计链离开进程内存/Redis TTL，事后仍可校验
        if self._db is not None:
            try:
                from gateway.models import AuditChainEntry

                self._db.add(AuditChainEntry(
                    request_id=self.request_id, seq=seq,
                    stage=str(getattr(decision_event, "stage", "") or ""),
                    payload_hash=payload_hash, prev_hash=prev,
                    link_hash=link, mac=rec.mac,
                ))
                self._db.flush()
            except Exception:  # noqa: BLE001 - 审计落库失败不阻断业务
                pass
        if self._kv is not None:
            key = f"audit:chain:{self.request_id}"
            stored = await self._kv_get(key)
            chain = json.loads(stored) if stored else []
            chain.append(rec.to_dict())
            await self._kv_set(key, json.dumps(chain, ensure_ascii=False), 86400)
        # 可选外部锚定：配置 audit_chain_anchor_url 时把最终 link_hash 提交到外部时间戳服务
        await self._anchor(rec)
        return rec

    async def _anchor(self, rec: ChainRecord) -> None:
        """外部锚定（best-effort）：空 URL 不启用；失败不影响主链。"""
        from gateway.config import settings
        url = (settings.audit_chain_anchor_url or "").strip()
        if not url:
            return
        try:
            import httpx as _hx
            _hx.post(url, timeout=2.0,
                     json={"request_id": self.request_id, "link_hash": rec.link_hash})
        except Exception:
            pass  # 锚定失败不阻断审计链主流程

    async def prev_hash(self) -> str:
        if self._local:
            return self._local[-1].link_hash
        if self._kv is not None:
            key = f"audit:chain:{self.request_id}"
            stored = await self._kv_get(key)
            if stored:
                chain = json.loads(stored)
                if chain:
                    return chain[-1]["link_hash"]
        return self.GENESIS

    async def records(self) -> list[ChainRecord]:
        if self._kv is not None:
            key = f"audit:chain:{self.request_id}"
            stored = await self._kv_get(key)
            if stored:
                chain = json.loads(stored)
                return [ChainRecord(**r) for r in chain]
        return list(self._local)


def verify_chain(records: list[ChainRecord]) -> tuple[bool, int]:
    """校验哈希链完整性：返回 (是否通过, 首个断链位置)。

    规则：records[i].link_hash == sha256(records[i].prev_hash | payload_hash)
          records[i].prev_hash == records[i-1].link_hash（i>0）
    任一条载荷或链节被修改，所在位置或其后续即断链。
    """
    for i, rec in enumerate(records):
        expected = link_hash(rec.prev_hash, rec.payload_hash)
        if rec.link_hash != expected:
            return False, i
        if i > 0 and rec.prev_hash != records[i - 1].link_hash:
            return False, i
    return True, -1
