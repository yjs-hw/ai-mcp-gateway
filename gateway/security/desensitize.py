"""敏感信息脱敏：在请求转发上游前对文本中的隐私数据做掩码。

覆盖手机号、身份证号、银行卡号、邮箱。
"""
import re

PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)")
IDCARD_RE = re.compile(r"(?<!\d)(\d{6})\d{8}(\d{3}[\dXx])(?!\d)")
BANKCARD_RE = re.compile(r"(?<!\d)(\d{4})\d{8,11}(\d{4})(?!\d)")
EMAIL_RE = re.compile(
    r"([A-Za-z0-9._%+-]{1,3})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})"
)


def mask_text(text: str) -> str:
    text = PHONE_RE.sub(r"\1****\2", text)
    text = IDCARD_RE.sub(r"\1********\2", text)
    text = BANKCARD_RE.sub(r"\1********\2", text)
    text = EMAIL_RE.sub(r"\1***@\2", text)
    return text


def desensitize_payload(payload: dict) -> dict:
    """遍历对话消息，对文本内容脱敏。"""
    if not isinstance(payload, dict):
        return payload

    messages = payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = mask_text(content)
            elif isinstance(content, list):  # 多模态内容数组
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        part["text"] = mask_text(part.get("text", ""))

    if isinstance(payload.get("input"), str):
        payload["input"] = mask_text(payload["input"])
    return payload
