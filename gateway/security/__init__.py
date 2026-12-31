"""纵深式 API 安全防护体系。

MIT 开源版不包含商业授权校验、机器码绑定或运行时自毁（DRM）机制；
完整性自检仅是启动期的可选告警，见 ``gateway.security.integrity``。
"""
from gateway.security.auth import authenticate
from gateway.security.signature import verify_request
from gateway.security.desensitize import desensitize_payload
from gateway.security.audit import record_audit

__all__ = [
    "authenticate",
    "verify_request",
    "desensitize_payload",
    "record_audit",
    "verify_integrity",
]


def __getattr__(name: str):
    """按需导出完整性自检入口，避免 ``python -m gateway.security.integrity`` 的导入告警。"""
    if name == "verify_integrity":
        from gateway.security.integrity import verify_integrity

        return verify_integrity
    raise AttributeError(name)
