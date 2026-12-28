"""网关启动入口：支持一键 TLS（GATEWAY_TLS=1）。

默认行为与原命令 ``python -m uvicorn gateway.main:app`` 一致；
设置 ``GATEWAY_TLS=1`` 时自动生成/加载自签名证书并以 HTTPS 启动。
"""
from __future__ import annotations

import os


def _truthy(value: str) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def main() -> None:
    import uvicorn

    from gateway.config import settings

    host = os.environ.get("GATEWAY_HOST", settings.gateway_host)
    port_raw = (
        os.environ.get("GATEWAY_PORT")
        or os.environ.get("PORT")
        or str(settings.gateway_port)
    )
    try:
        port = int(port_raw)
    except ValueError:
        port = 8046
    tls_on = _truthy(os.environ.get("GATEWAY_TLS", "")) or bool(settings.tls_enabled)
    kwargs: dict = {
        "host": host,
        "port": port,
        "log_level": os.environ.get("GATEWAY_LOG_LEVEL", "info"),
    }
    scheme = "http"
    if tls_on:
        from gateway.security.tls import ensure_self_signed

        info = ensure_self_signed()
        kwargs["ssl_certfile"] = info["cert_file"]
        kwargs["ssl_keyfile"] = info["key_file"]
        scheme = "https"
        print(
            "[TLS] 已启用 HTTPS，证书指纹 SHA-256：%s" % info["fingerprint_sha256"],
            flush=True,
        )
    print(f"[启动] {scheme}://{host}:{port}", flush=True)
    uvicorn.run("gateway.main:app", **kwargs)


if __name__ == "__main__":
    main()
