"""安全策略引擎：检测器只报告，策略引擎决定处置。

处置动作：allow 放行 / redact 脱敏后放行 / flag 标记放行 / block 拒绝。
默认策略：
  - secrets     -> block（密钥类命中直接拒绝）
  - pii         -> redact（脱敏后放行，发送上游用占位符、返回业务侧用掩码）
  - prompt_inject -> flag（默认标记放行并审计；策略收紧时切换为 block）
  - blocklist   -> block（黑名单直接拒绝）
租户可在策略配置中覆盖默认动作（如收紧 prompt_inject 为 block）。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from gateway.security.detectors import Detection

# 处置动作
ALLOW = "allow"
REDACT = "redact"
FLAG = "flag"
BLOCK = "block"

# 默认策略：检测器 -> 处置动作
DEFAULT_POLICY: dict[str, str] = {
    "secrets": BLOCK,
    "pii": REDACT,
    "prompt_inject": FLAG,
    "blocklist": BLOCK,
}

# 收紧策略：注入检测切换为直接拒绝
TIGHT_POLICY: dict[str, str] = {**DEFAULT_POLICY, "prompt_inject": BLOCK}


@dataclass
class Decision:
    detector: str
    rule: str
    score: float
    action: str          # 该条命中对应的处置
    redaction: str = ""  # 占位符（redact 时）

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "rule": self.rule,
            "score": round(self.score, 3),
            "action": self.action,
            "redaction": self.redaction,
        }


@dataclass
class DecisionEvent:
    stage: str                       # input / output / tool
    final_action: str                # allow/redact/flag/block
    decisions: list[Decision] = field(default_factory=list)
    redactions: list[str] = field(default_factory=list)  # 占位符清单
    mask_map: dict = field(default_factory=dict)         # 占位符 -> 掩码
    schema_valid: Optional[bool] = None
    payload_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "stage": self.stage,
            "final_action": self.final_action,
            "decisions": [d.to_dict() for d in self.decisions],
            "redactions": self.redactions[:20],
            "schema_valid": self.schema_valid,
            "payload_hash": self.payload_hash[:16],
        }


def evaluate_detections(
    detections: list[Detection],
    policy: Optional[dict[str, str]] = None,
    stage: str = "input",
) -> DecisionEvent:
    """对一组检测结果执行策略判定，返回决策事件。

    - 存在 secrets/blocklist 命中 -> block
    - 存在 pii 命中 -> redact（记录占位符，具体替换由调用方执行）
    - 存在注入命中 -> 按策略 flag 或 block
    - 无命中 -> allow
    动作优先级：block > redact > flag > allow（同一输入同时命中时取最高处置）。
    """
    # 碎片化完整性校验点（策略决策处）
    try:
        from gateway.security.integrity import scattered_check
        scattered_check("policy")
    except Exception:  # noqa: BLE001
        pass

    pol = policy or DEFAULT_POLICY
    decisions: list[Decision] = []
    redactions: list[str] = []
    seen_rules: set[tuple[str, str]] = set()
    final_action = ALLOW

    for det in detections:
        key = (det.detector, det.rule)
        if key in seen_rules:
            continue
        seen_rules.add(key)
        action = pol.get(det.detector, FLAG)
        redaction = ""
        if action == REDACT:
            redaction = f"{{{det.rule.upper()}#{len(redactions) + 1}}}"
            redactions.append(redaction)
        decisions.append(
            Decision(det.detector, det.rule, det.score, action, redaction)
        )
        # 动作优先级：block > redact > flag > allow
        if _priority(action) > _priority(final_action):
            final_action = action

    return DecisionEvent(stage=stage, final_action=final_action,
                         decisions=decisions, redactions=redactions)


def _priority(action: str) -> int:
    return {BLOCK: 3, REDACT: 2, FLAG: 1, ALLOW: 0}.get(action, 0)


def redact_text(text: str, mask_fn=None, counters: Optional[dict] = None) -> tuple[str, dict]:
    """把文本中的 PII 命中替换为占位符（发送上游），返回 (处理文本, 占位符->掩码映射)。

    占位符格式 {PHONE#1}/{IDCARD#1}/...，掩码由 mask_fn 生成；输出侧按映射还原为掩码，
    确保业务侧接收到的内容逻辑完整且敏感原始值不落库、不流转。

    counters 用于同一请求跨多段文本共享计数器，避免不同消息各自生成 {PHONE#1}
    导致 mask_map 相互覆盖（多消息脱敏还原错位）。
    """

    from gateway.security import desensitize

    if mask_fn is None:
        mask_fn = desensitize.mask_text
    if counters is None:
        counters = {}

    placeholder_map: dict[str, str] = {}
    rules = [
        ("PHONE", desensitize.PHONE_RE),
        ("IDCARD", desensitize.IDCARD_RE),
        ("BANKCARD", desensitize.BANKCARD_RE),
        ("EMAIL", desensitize.EMAIL_RE),
    ]
    for tag, pattern in rules:
        counters.setdefault(tag, 0)

        def _sub(m, tag=tag):
            counters[tag] += 1
            ph = f"{{{tag}#{counters[tag]}}}"
            placeholder_map[ph] = mask_fn(m.group(0))
            return ph

        text = pattern.sub(_sub, text)
    return text, placeholder_map


def apply_redaction(text: str, redactions: list[str], mask_fn) -> tuple[str, dict]:
    """兼容入口：按 redactions 顺序对 PII 命中做占位符替换（顺序无关，重新扫描）。"""
    return redact_text(text, mask_fn)
