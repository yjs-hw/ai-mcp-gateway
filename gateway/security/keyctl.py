"""密钥运维 CLI：状态盘点 / 重加密 / 主密钥轮换。

用法（在工程根目录）::

    python -m gateway.security.keyctl status
    python -m gateway.security.keyctl rekey --apply
    python -m gateway.security.keyctl rotate --apply

``rotate --apply`` 会生成新的 master_key.txt、把旧密钥写入
master_key_history.txt 并把所有敏感字段重加密为新密钥。执行前建议停止网关
（多副本部署需全部停止或滚动重启并先共享新主密钥文件）。
"""
from __future__ import annotations

import argparse
import json
import sys

from gateway.database import SessionLocal, init_db
from gateway.security import crypto, keymgmt


def _print(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def cmd_status(_args) -> int:
    init_db()
    db = SessionLocal()
    try:
        _print(keymgmt.encryption_report(db))
    finally:
        db.close()
    return 0


def cmd_rekey(args) -> int:
    init_db()
    db = SessionLocal()
    try:
        report = keymgmt.rekey_database(db, apply=args.apply)
        _print(report)
        return 0 if not report.get("errors") else 1
    finally:
        db.close()


def cmd_rotate(args) -> int:
    init_db()
    try:
        rotation = crypto.rotate_master_key_file()
    except crypto.CryptoError as exc:
        print(f"rotation refused: {exc}", file=sys.stderr)
        return 2
    db = SessionLocal()
    try:
        report = keymgmt.rekey_database(db, apply=args.apply)
        _print({"rotation": rotation, "rekey": report})
        if not args.apply:
            print("dry-run only; 主密钥文件已更换但数据库未重加密，请随后用 --apply 再执行一次。",
                  file=sys.stderr)
        return 0 if not report.get("errors") else 1
    finally:
        db.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AI Gateway 加密密钥运维")
    sub = parser.add_subparsers(dest="command", required=True)
    p_status = sub.add_parser("status", help="查看加密状态与字段盘点")
    p_status.set_defaults(func=cmd_status)
    p_rekey = sub.add_parser("rekey", help="把敏感字段重加密为当前主密钥")
    p_rekey.add_argument("--apply", action="store_true", help="真正写库；默认 dry-run")
    p_rekey.set_defaults(func=cmd_rekey)
    p_rot = sub.add_parser("rotate", help="生成新主密钥并迁移旧密文")
    p_rot.add_argument("--apply", action="store_true", help="真正写库；默认 dry-run")
    p_rot.set_defaults(func=cmd_rotate)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
