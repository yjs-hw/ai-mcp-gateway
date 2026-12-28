"""纵深式 API 安全防护体系。"""
from gateway.security.auth import authenticate
from gateway.security.signature import verify_request
from gateway.security.desensitize import desensitize_payload
from gateway.security.audit import record_audit

__all__ = [
    "authenticate",
    "verify_request",
    "desensitize_payload",
    "record_audit",
    "get_machine_id",
    "verify_license",
    "verify_integrity",
    "scattered_check",
]


def __getattr__(name):
    """按需导出授权/机器码/完整性接口，避免循环依赖与启动开销。"""
    if name == "get_machine_id":
        from gateway.security.machine_id import get_machine_id
        return get_machine_id
    if name == "verify_license":
        from gateway.security.license import verify_license
        return verify_license
    if name == "verify_integrity":
        from gateway.security.integrity import verify_integrity
        return verify_integrity
    if name == "scattered_check":
        from gateway.security.integrity import scattered_check
        return scattered_check
    raise AttributeError(name)
