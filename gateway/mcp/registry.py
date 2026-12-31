"""工具注册表：登记、发现与校验 Agent 可调用的工具。

工具注册信息持久化于 tool_registry 表（名称、所属 MCP Server、输入
Schema、风险等级、计费单价），模块内封装对注册表的查询与校验逻辑。
"""
import json
import re
from typing import Any, Optional

from sqlalchemy.orm import Session

from gateway.models import ToolRegistry
from gateway.security.desc_pinning import compute_def_hash


class ToolRegistryStore:
    """基于数据库的工具注册表。"""

    @staticmethod
    def get(db: Session, name: str) -> Optional[ToolRegistry]:
        return (
            db.query(ToolRegistry)
            .filter(ToolRegistry.name == name, ToolRegistry.enabled.is_(True))
            .first()
        )

    @staticmethod
    def list_all(db: Session) -> list[ToolRegistry]:
        return db.query(ToolRegistry).all()

    @staticmethod
    def register(
        db: Session,
        name: str,
        server: str = "local",
        description: str = "",
        input_schema: Optional[dict] = None,
        risk_level: str = "low",
        cost_per_call: float = 0.0,
        returns_task_handle: bool = False,
    ) -> ToolRegistry:
        if ToolRegistryStore.get(db, name):
            raise ValueError(f"工具已注册：{name}")
        schema = input_schema or {}
        tool = ToolRegistry(
            name=name,
            server=server,
            description=description,
            input_schema=json.dumps(schema, ensure_ascii=False),
            risk_level=risk_level,
            cost_per_call=cost_per_call,
            returns_task_handle=returns_task_handle,
            def_hash=compute_def_hash(name, description, schema),
        )
        db.add(tool)
        db.commit()
        return tool

    @staticmethod
    def validate_params(schema_json: str, params: dict) -> bool:
        """按注册的输入 Schema 做递归校验；非法/空 schema 保持宽松兼容。"""
        return ToolRegistryStore.validation_error(schema_json, params) is None

    @staticmethod
    def validation_error(schema_json: str, params: dict) -> Optional[str]:
        """返回首个校验错误；通过返回 None。非法 JSON 或空 schema 视为无约束。"""
        if not isinstance(params, dict):
            return "参数必须是 JSON 对象"
        try:
            schema = json.loads(schema_json or "{}")
        except json.JSONDecodeError:
            return None
        if not isinstance(schema, dict) or not schema:
            return None
        return _validate_schema(schema, params, "$")


def _type_ok(expected: Any, value: Any) -> bool:
    if isinstance(expected, list):
        return any(_type_ok(t, value) for t in expected)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    return True


def _validate_schema(schema: dict, value: Any, path: str) -> Optional[str]:
    """JSON Schema 子集校验：type/required/properties/additionalProperties/
    enum/const/items/min/max/pattern/anyOf/oneOf/allOf。"""
    if not isinstance(schema, dict):
        return None
    if value is None and schema.get("nullable") is True:
        return None
    expected = schema.get("type")
    if expected is not None and not _type_ok(expected, value):
        return f"{path} 类型不符合要求（期望 {expected}）"
    if "enum" in schema and value not in schema["enum"]:
        return f"{path} 不在允许的枚举值中"
    if "const" in schema and value != schema["const"]:
        return f"{path} 必须等于固定值"
    if isinstance(value, str):
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            return f"{path} 长度小于最小值"
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            return f"{path} 长度超过最大值"
        if schema.get("pattern"):
            try:
                if re.search(str(schema["pattern"]), value) is None:
                    return f"{path} 不匹配格式约束"
            except re.error:
                return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            return f"{path} 小于最小值"
        if "maximum" in schema and value > schema["maximum"]:
            return f"{path} 超过最大值"
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            return f"{path} 必须大于最小值"
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            return f"{path} 必须小于最大值"
    if isinstance(value, list):
        if "minItems" in schema and len(value) < int(schema["minItems"]):
            return f"{path} 元素数量过少"
        if "maxItems" in schema and len(value) > int(schema["maxItems"]):
            return f"{path} 元素数量过多"
        items = schema.get("items")
        if isinstance(items, dict):
            for idx, item in enumerate(value):
                err = _validate_schema(items, item, f"{path}[{idx}]")
                if err:
                    return err
    if isinstance(value, dict):
        required = schema.get("required") or []
        for field in required:
            if field not in value:
                return f"缺少必填参数：{field}"
        props = schema.get("properties") or {}
        for key, sub in props.items():
            if key in value:
                err = _validate_schema(sub, value[key], f"{path}.{key}")
                if err:
                    return err
        additional = schema.get("additionalProperties", True)
        if additional is False:
            extras = [k for k in value if k not in props]
            if extras:
                return f"不允许的额外参数：{extras[0]}"
        elif isinstance(additional, dict):
            for key in value:
                if key not in props:
                    err = _validate_schema(additional, value[key], f"{path}.{key}")
                    if err:
                        return err
    if "allOf" in schema:
        for sub in schema["allOf"]:
            err = _validate_schema(sub, value, path)
            if err:
                return err
    if "anyOf" in schema:
        if not any(_validate_schema(sub, value, path) is None for sub in schema["anyOf"]):
            return f"{path} 不满足任何候选约束"
    if "oneOf" in schema:
        matched = sum(_validate_schema(sub, value, path) is None for sub in schema["oneOf"])
        if matched != 1:
            return f"{path} 必须且只能满足一个候选约束"
    if "not" in schema and _validate_schema(schema["not"], value, path) is None:
        return f"{path} 命中禁止约束"
    return None

tool_registry = ToolRegistryStore()


def get_registry(db: Session) -> ToolRegistryStore:
    return tool_registry
