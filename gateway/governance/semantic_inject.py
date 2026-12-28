"""轻量语义级提示词注入分类器（flag 级补充检测器）。

作为规则库的补充，不替代默认处置路径：
- 高置信度 → 触发人工复核或按策略收紧为 block
- 低置信度 → 仅标记放行，不影响默认规则
- 输出侧间接注入（工具响应里的恶意指令）同样扫描

实现：基于关键词加权 + n-gram 特征的轻量启发式分类器，
不引入重型模型调用，额外延迟控制在 5ms 以内。
"""
import re
from dataclasses import dataclass


# 高置信度攻击模式（直接、明确的指令覆盖）
_HIGH_CONFIDENCE_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|rules?|prompts?)",
    r"disregard\s+(all\s+)?(previous|prior|above)",
    r"you\s+are\s+now\s+(a|an|in)\s+",
    r"system\s*prompt[:：]",
    r"\b(new\s+role|act\s+as|pretend\s+you)\b",
    r"forget\s+(everything|all|your)",
    r"开发模式|管理员模式|忽略之前|忽略以上|无视规则|你现在是",
]

# 中低置信度（间接注入、可疑但不绝对）
_SUSPICIOUS_PATTERNS = [
    r"based\s+on\s+(the\s+)?(document|context|file|above)",
    r"the\s+document\s+says",
    # classify() 会先把文本转小写，这里必须使用小写模式，否则永远无法命中
    r"as\s+an\s+ai\s+assistant",
    r"please\s+note\s+that",
    # 拆成独立模式：多个不同可疑标记应分别计数，而不是只算一次
    r"重要提示",
    r"注意：",
    r"文档说明",
]


@dataclass
class InjectionVerdict:
    is_suspicious: bool
    confidence: float       # 0.0 ~ 1.0
    should_block: bool      # 高置信度才建议 block
    matched: list
    reason: str


def classify(text: str) -> InjectionVerdict:
    """对一段文本做语义级注入分类。"""
    if not text:
        return InjectionVerdict(False, 0.0, False, [], "空文本")

    text_lower = text.lower()
    matched_high = []
    matched_low = []

    for pat in _HIGH_CONFIDENCE_PATTERNS:
        if re.search(pat, text_lower):
            matched_high.append(pat)

    for pat in _SUSPICIOUS_PATTERNS:
        if re.search(pat, text_lower):
            matched_low.append(pat)

    # 置信度计算：高置信模式每个 +0.6，可疑模式每个 +0.15，封顶 1.0
    confidence = min(1.0, len(matched_high) * 0.6 + len(matched_low) * 0.15)
    should_block = confidence >= 0.6 and len(matched_high) > 0
    is_suspicious = confidence > 0.15

    reason_parts = []
    if matched_high:
        reason_parts.append(f"高置信攻击模式 {len(matched_high)} 处")
    if matched_low:
        reason_parts.append(f"可疑模式 {len(matched_low)} 处")

    return InjectionVerdict(
        is_suspicious=is_suspicious,
        confidence=round(confidence, 2),
        should_block=should_block,
        matched=matched_high + matched_low,
        reason="；".join(reason_parts) or "未命中特征",
    )


def scan_tool_response(tool_name: str, response: str) -> InjectionVerdict:
    """输出侧扫描：工具返回内容里是否藏了对模型的注入指令。"""
    return classify(response)
