"""一键 HTTPS：生成自签名 TLS 证书（本地/内网部署）。

生产公网请使用正规 CA 证书（Let's Encrypt / 云厂商）并设置
``GATEWAY_TLS_CERT_FILE`` / ``GATEWAY_TLS_KEY_FILE`` 指向已有文件；
本模块用于本地、内网与演示环境的一键加密传输。

用法::

    python -m gateway.security.tls ensure [--force] [--host name]

生成文件默认位于 ``certs/gateway.crt`` 与 ``certs/gateway.key``。
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import os
import socket
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from gateway.config import settings


def _cert_dir() -> Path:
    raw = (settings.tls_cert_dir or "certs").strip()
    p = Path(raw)
    if not p.is_absolute():
        p = Path(__file__).resolve().parents[2] / p
    return p


def ensure_self_signed(
    force: bool = False,
    extra_hosts: list[str] | None = None,
) -> dict:
    """确保自签名证书存在。返回证书/私钥路径、指纹与是否新建。"""
    cert_dir = _cert_dir()
    cert_path = cert_dir / (settings.tls_cert_file or "gateway.crt")
    key_path = cert_dir / (settings.tls_key_file or "gateway.key")
    if cert_path.exists() and key_path.exists() and not force:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return {
            "created": False,
            "cert_file": str(cert_path),
            "key_file": str(key_path),
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "not_after": cert.not_valid_after_utc.isoformat(),
        }

    cert_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    hostname = socket.gethostname() or "localhost"
    dns_names = {"localhost", hostname}
    for h in extra_hosts or []:
        if h:
            dns_names.add(h)
    ips = {ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}
    try:
        for info in socket.getaddrinfo(hostname, None):
            addr = info[4][0]
            try:
                ips.add(ipaddress.ip_address(addr.split("%")[0]))
            except ValueError:
                pass
    except OSError:
        pass

    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "AI Gateway Local CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AI Gateway"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(name) for name in sorted(dns_names)]
                + [x509.IPAddress(ip) for ip in sorted(ips, key=str)]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_encipherment=True,
                content_commitment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
    )
    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path.write_bytes(key_bytes)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return {
        "created": True,
        "cert_file": str(cert_path),
        "key_file": str(key_path),
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "hosts": sorted(dns_names),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AI Gateway TLS 证书工具")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("ensure", help="生成/读取自签名证书")
    p.add_argument("--force", action="store_true", help="强制重新生成")
    p.add_argument("--host", action="append", default=[], help="额外域名")
    args = parser.parse_args(argv)
    if args.command == "ensure":
        info = ensure_self_signed(force=args.force, extra_hosts=args.host)
        print("cert:", info["cert_file"])
        print("key:", info["key_file"])
        print("fingerprint_sha256:", info["fingerprint_sha256"])
        print("not_after:", info["not_after"])
        print("created:", info["created"])
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
