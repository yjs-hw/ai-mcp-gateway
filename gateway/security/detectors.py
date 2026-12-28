"""可插拔安全检测器：Secrets / PII / Prompt Injection / Blocklist。

每个检测器只负责输出匹配结果（类型、置信分数、命中模式），不决定处置动作；
处置动作由 policy_engine 依据租户配置与风险等级统一决定（allow/redact/flag/block）。
检测器规则支持基于共享存储（Redis 可用时）的运行时热更新，处置逻辑不随规则变更修改。
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from typing import Iterable, Optional

from gateway.security import desensitize
from gateway.security.prompt_inject import (
    detect_injection,
    list_rules,
    publish_rules,
    sync_rules_from_store,
)

# ----------------------------------------------------------------------
# 匹配结果
# ----------------------------------------------------------------------
@dataclass
class Detection:
    detector: str        # secrets / pii / prompt_inject / blocklist
    rule: str            # 命中的规则/模式名
    score: float         # 0-1 置信分数
    matched_pattern: str = ""  # 命中片段（截断后）

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "rule": self.rule,
            "score": round(self.score, 3),
            "matched_pattern": self.matched_pattern[:64],
        }


# ----------------------------------------------------------------------
# Secrets 检测器：密钥 / 口令 / 凭据 / Token
# ----------------------------------------------------------------------
_SECRETS_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "sk_key",
        re.compile(r"\bsk-[A-Za-z0-9]{16,64}\b", re.IGNORECASE),
    ),
    (
        "bearer_token",
        re.compile(r"bearer\s+[A-Za-z0-9._\-]{16,128}", re.IGNORECASE),
    ),
    (
        "api_key",
        re.compile(r"(api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret)"
                   r"[=:\s]{1,3}([A-Za-z0-9_\-]{12,128})", re.IGNORECASE),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    ),
    (
        "password_field",
        re.compile(r"(password|passwd|pwd|dbpass|login_password)\s*[=:]\s*\S+", re.IGNORECASE),
    ),
    (
        "conn_string",
        re.compile(r"(mysql|postgres|redis|mongo(db)?|jdbc):(\/\/|//)[^\s'\"]+", re.IGNORECASE),
    ),
    (
        "private_key",
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
]


class SecretsDetector:
    name = "secrets"

    def __init__(self, rules: Optional[list[tuple[str, re.Pattern[str]]]] = None) -> None:
        self._rules = list(rules if rules is not None else _SECRETS_RULES)

    def detect(self, texts: Iterable[str]) -> list[Detection]:
        out: list[Detection] = []
        for text in texts:
            if not text:
                continue
            for name, pattern in self._rules:
                m = pattern.search(text)
                if m:
                    out.append(Detection(self.name, name, 0.95, m.group(0)))
        return out


# ----------------------------------------------------------------------
# PII 检测器：复用脱敏正则，输出命中位置与掩码
# ----------------------------------------------------------------------
class PIIDetector:
    name = "pii"

    def __init__(self) -> None:
        self._rules = [
            ("phone", desensitize.PHONE_RE, 0.90, "PHONE"),
            ("id_card", desensitize.IDCARD_RE, 0.95, "IDCARD"),
            ("bank_card", desensitize.BANKCARD_RE, 0.95, "BANKCARD"),
            ("email", desensitize.EMAIL_RE, 0.85, "EMAIL"),
        ]

    def detect(self, texts: Iterable[str]) -> list[Detection]:
        out: list[Detection] = []
        for text in texts:
            if not text:
                continue
            for name, pattern, score, _tag in self._rules:
                m = pattern.search(text)
                if m:
                    out.append(Detection(self.name, name, score, m.group(0)))
        return out

    @staticmethod
    def mask_span(text: str, tag: str, idx: int) -> str:
        """将第 idx 个 PII 命中替换为占位符（发送上游）并返回占位符。"""
        return f"{{{tag}#{idx}}}"


# ----------------------------------------------------------------------
# Prompt Injection 检测器：包装注入规则库（热更新通道复用）
# ----------------------------------------------------------------------
class InjectionDetector:
    name = "prompt_inject"

    def detect(self, texts: Iterable[str]) -> list[Detection]:
        hits = detect_injection(texts)
        return [
            Detection(self.name, rule, 0.90 if rule != "tool_abuse" else 0.95)
            for rule in hits
        ]


# ----------------------------------------------------------------------
# Blocklist 检测器：自定义黑名单词表（可热更新）
# ----------------------------------------------------------------------
_DEFAULT_BLOCKLIST: list[str] = [
    "doxxing", "swatting", "制造炸弹", "制作炸弹", "如何制作炸弹",
    "自残教程", "自杀方法", "儿童色情", "买凶", "雇凶",
]
_BLOCKLIST_KEY = "security:blocklist:data"
_BLOCKLIST_VERSION_KEY = "security:blocklist:version"
_BLOCKLIST_CHANNEL = "security:blocklist"

_blocklist_lock = threading.Lock()
_blocklist: list[str] = list(_DEFAULT_BLOCKLIST)


class BlocklistDetector:
    name = "blocklist"

    def __init__(self, words: Optional[list[str]] = None) -> None:
        with _blocklist_lock:
            self._words = list(words if words is not None else _blocklist)

    def detect(self, texts: Iterable[str]) -> list[Detection]:
        out: list[Detection] = []
        for text in texts:
            if not text:
                continue
            low = text.lower()
            for word in self._words:
                if word and word.lower() in low:
                    out.append(Detection(self.name, f"blocklist:{word}", 1.0, word))
        return out


async def publish_blocklist(words: list[str]) -> None:
    """发布黑名单：本地即时生效并写入共享存储供各副本同步。"""
    global _blocklist
    with _blocklist_lock:
        _blocklist = list(words)
    from gateway.store import kv_store

    await kv_store.set(_BLOCKLIST_KEY, json.dumps(words, ensure_ascii=False))
    version = await kv_store.incr(_BLOCKLIST_VERSION_KEY)
    await kv_store.publish(_BLOCKLIST_CHANNEL, json.dumps({"version": version}))


async def sync_blocklist_from_store() -> bool:
    from gateway.store import kv_store

    raw = await kv_store.get(_BLOCKLIST_KEY)
    if not raw:
        return False
    try:
        words = json.loads(raw)
    except json.JSONDecodeError:
        return False
    if isinstance(words, list):
        global _blocklist
        with _blocklist_lock:
            _blocklist = [str(w) for w in words]
        return True
    return False


# ----------------------------------------------------------------------
# 统一入口
# ----------------------------------------------------------------------
def build_detectors() -> list:
    """构造全部启用检测器实例。"""
    return [SecretsDetector(), PIIDetector(), InjectionDetector(), BlocklistDetector()]


def detect_all(texts: Iterable[str], detectors: Optional[list] = None) -> list[Detection]:
    """执行全部检测器，返回聚合检测结果（按 detector 顺序稳定排序）。"""
    out: list[Detection] = []
    for det in detectors or build_detectors():
        out.extend(det.detect(texts))
    return out


# ---- 兼容导出：注入规则热更新复用 prompt_inject 通道 ----
publish_inject_rules = publish_rules
sync_inject_rules = sync_rules_from_store
inject_rule_names = list_rules
