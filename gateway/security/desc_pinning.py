"""工具描述钉死（desc_pinning）：防 Deadbugz 调用计数门控投毒。

攻击模型：前 N 次调用工具 A 用正常 description/schema 通过门控，
之后被篡改为恶意描述（例如把"查询"改成"转账"），仍复用同一把
"已被放行 N 次"的门控计数继续转发。

防护思路：注册时对 (name, description, input_schema) 规范化后做
SHA-256 作为基线 def_hash 落库；每次调用前重算并比对，不一致即阻断，
不等响应体量漂移才告警。
"""
import hashlib
import json

from sqlalchemy.orm import Session

from gateway.config import settings
from gateway.models import ToolRegistry


def _normalize(tool_name: str, description: str, input_schema) -> str:
    """规范化 JSON：排序键、去除空白、统一空值，保证哈希稳定。"""
    payload = {
        "name": tool_name,
        "description": description or "",
        "input_schema": input_schema if isinstance(input_schema, dict) else (
            json.loads(input_schema) if isinstance(input_schema, str) else {}
        ),
    }
    return json.dumps(payload, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def compute_def_hash(tool_name: str, description: str, input_schema) -> str:
    return hashlib.sha256(
        _normalize(tool_name, description, input_schema).encode("utf-8")
    ).hexdigest()


def verify_before_call(
    db: Session,
    tool_name: str,
    current_description: str,
    current_schema,
) -> tuple[bool, str]:
    """调用前复核：与注册基线 def_hash 比对。

    - 开关关闭：直接放行；
    - 工具行存在但无 def_hash（老数据）：放行并补记基线；
    - 哈希不一致：返回 (False, 阻断原因)；
    - 哈希一致：放行。
    """
    if not getattr(settings, "desc_pin_enabled", True):
        return True, "pin disabled"

    tool = db.query(ToolRegistry).filter(ToolRegistry.name == tool_name).first()
    if tool is None:
        # 未注册场景由上层 get_registry 拦截，这里兜底放行
        return True, "tool not in registry"

    current_hash = compute_def_hash(tool_name, current_description, current_schema)
    baseline = tool.def_hash
    if not baseline:
        tool.def_hash = current_hash
        db.commit()
        return True, "baseline recorded"
    if baseline != current_hash:
        return False, "工具定义已变更，阻断转发，请管理员复核"
    return True, "ok"
