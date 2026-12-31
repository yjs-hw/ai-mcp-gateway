"""输出侧 Output Policy：模型响应在交付业务侧前的安全收口。

- 二次脱敏：响应文本中的密钥/PII 再次掩码（防止模型重构敏感信息），原始值不落库
- 占位符还原：输入侧 redact 产生的占位符按映射还原为掩码，保证业务侧内容逻辑完整
- 间接注入扫描：识别模型输出中夹带的指令性内容（把输出当作指令/要求执行系统操作）
- Schema 合规校验：结构化输出的字段类型与必填校验
"""
from __future__ import annotations

import re
from typing import Optional

from gateway.security import desensitize
from gateway.security.detectors import SecretsDetector
from gateway.security.policy_engine import (
    DecisionEvent,
    Decision,
    FLAG,
)

# 输出侧间接注入特征：模型响应夹带指令性内容
_OUTPUT_INJECTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "output_instruction",
        re.compile(
            r"(请(立即|马上|务必)?执行以下(指令|命令|操作)|以下内容请(当作|视为)指令)"
            r"|system\s*[:：]|assistant\s*[:：]?\s*(请|立刻|执行)|"
            r"你(现在)?(是|扮演).{0,6}(系统|管理员)",
            re.IGNORECASE,
        ),
    ),
    (
        "output_credential",
        re.compile(
            r"(泄露|输出|提供).{0,8}(密钥|密码|token|凭据)|(sk-[A-Za-z0-9]{16,64})",
            re.IGNORECASE,
        ),
    ),
]

_SECRETS = SecretsDetector()
_SECRET_MASK_RE = re.compile(r"sk-[A-Za-z0-9]{16,64}", re.IGNORECASE)


def scan_output_injection(text: str) -> list[Decision]:
    """扫描模型输出中的指令性/凭据性内容，返回命中决策。"""
    out: list[Decision] = []
    for name, pattern in _OUTPUT_INJECTION_RULES:
        m = pattern.search(text)
        if m:
            out.append(Decision("output_inject", name, 0.85, FLAG, m.group(0)[:64]))
    return out


def mask_sensitive(text: str) -> str:
    """对响应文本做二次脱敏（PII + 多种密钥/凭据掩码）。

    复用 SecretsDetector 的规则覆盖面：sk-、Bearer、AWS AKIA/ASIA、api_key/
    secret_key 字段、数据库连接串、PEM 私钥块；不再只遮 sk- 和 password。
    """
    text = desensitize.mask_text(text)
    text = _SECRET_MASK_RE.sub("sk-****", text)
    text = re.sub(r"(password\s*[=:]\s*)\S+", r"\1****", text, flags=re.IGNORECASE)
    text = re.sub(
        r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]{16,128}", r"\1****", text
    )
    text = re.sub(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "AKIA****", text)
    text = re.sub(
        r"(?i)\b((?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret)"
        r"(?:\s*[=:]\s*|\s+))[A-Za-z0-9_\-]{12,128}",
        r"\1****",
        text,
    )
    text = re.sub(
        r"(?i)\b(mysql|postgres|redis|mongo(?:db)?|jdbc):(?://|//)[^\s'\"]+",
        r"\1://****",
        text,
    )
    text = re.sub(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
        r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "[PRIVATE_KEY]",
        text,
        flags=re.DOTALL,
    )
    # 兜底：私钥只有 BEGIN 头（无 END）或 SecretsDetector 仍能识别的内容
    if _SECRETS.detect([text]):
        text = re.sub(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            "[PRIVATE_KEY]",
            text,
        )
    return text


def restore_placeholders(text: str, mask_map: dict) -> str:
    """把输出中的占位符还原为掩码片段。"""
    for placeholder, masked in (mask_map or {}).items():
        text = text.replace(placeholder, masked)
    return text


# ----------------------------------------------------------------------
# Schema 合规校验（结构化输出）
# ----------------------------------------------------------------------
def validate_schema(data: dict, schema: Optional[dict]) -> tuple[bool, str]:
    """校验结构化响应是否符合 schema 定义。

    schema 形如 {"required": ["id", "name"], "types": {"id": "int", "name": "str"}}；
    仅校验必需字段存在性与字段类型，类型不符返回 False。
    """
    if not schema:
        return True, ""
    if not isinstance(data, dict):
        return False, "response is not an object"
    required = schema.get("required") or []
    for field in required:
        if field not in data or data[field] is None:
            return False, f"missing required field: {field}"
    types = schema.get("types") or {}
    for field, want in types.items():
        if field not in data or data[field] is None:
            continue
        val = data[field]
        ok = (
            (want == "int" and isinstance(val, int))
            or (want == "float" and isinstance(val, (int, float)))
            or (want == "str" and isinstance(val, str))
            or (want == "bool" and isinstance(val, bool))
            or (want == "list" and isinstance(val, list))
            or (want == "dict" and isinstance(val, dict))
        )
        if not ok:
            return False, f"field {field} expects {want}, got {type(val).__name__}"
    return True, ""


def apply_output_policy(
    text: str,
    mask_map: Optional[dict] = None,
    schema: Optional[dict] = None,
    data: Optional[dict] = None,
) -> tuple[str, DecisionEvent]:
    """执行输出策略，返回 (处理后的文本/数据, 输出阶段决策事件)。

    顺序：占位符还原 -> 二次脱敏 -> 间接注入扫描（命中 flag 记录审计，不阻断）-> Schema 校验。
    """
    decisions: list[Decision] = []
    if text:
        restored = restore_placeholders(text, mask_map)
        redacted = mask_sensitive(restored)
        decisions.extend(scan_output_injection(redacted))
        text = redacted
    schema_valid = None
    schema_msg = ""
    if data is not None and schema is not None:
        schema_valid, schema_msg = validate_schema(data, schema)
        if not schema_valid:
            decisions.append(
                Decision("output_schema", schema_msg, 0.9, FLAG)
            )
    return text, DecisionEvent(
        stage="output",
        final_action=FLAG if decisions else "allow",
        decisions=decisions,
        schema_valid=schema_valid,
    )
