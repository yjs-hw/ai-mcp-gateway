"""工具注册表：登记、发现与校验 Agent 可调用的工具。

工具注册信息持久化于 tool_registry 表（名称、所属 MCP Server、输入
Schema、风险等级、计费单价），模块内封装对注册表的查询与校验逻辑。
"""
import json
from typing import Optional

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
        """按注册的输入 Schema 校验参数（宽松校验：仅校验必需字段类型）。"""
        try:
            schema = json.loads(schema_json or "{}")
        except json.JSONDecodeError:
            return True
        required = schema.get("required", [])
        properties = schema.get("properties", {})
        for field in required:
            if field not in params:
                return False
            expected = properties.get(field, {}).get("type")
            if expected == "number" and not isinstance(params[field], (int, float)):
                return False
            if expected == "string" and not isinstance(params[field], str):
                return False
        return True


tool_registry = ToolRegistryStore()


def get_registry(db: Session) -> ToolRegistryStore:
    return tool_registry
