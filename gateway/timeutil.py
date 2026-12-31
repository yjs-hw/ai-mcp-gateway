"""UTC 时间工具。

数据库列目前是 naive UTC（SQLite/PostgreSQL TIMESTAMP WITHOUT TIME ZONE），
因此统一返回 naive UTC，保留既有存储与比较语义，同时避免 Python 3.12+
弃用的 ``datetime.utcnow()``。
"""
from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
