"""async 路由中的同步 SQLAlchemy 会话分流工具。

SQLite 文件库、PostgreSQL、MySQL 等连接池支持跨线程借还，可将同步 Session 操作
放到工作线程执行，避免阻塞事件循环。``sqlite:///:memory:`` 的 SingletonThreadPool
把连接绑定在线程上，跨线程会看到另一份空库，此时自动回退为当前线程执行。
"""
import asyncio
from typing import Any, Callable

try:  # SQLAlchemy 2.x
    from sqlalchemy.pool import SingletonThreadPool
except Exception:  # pragma: no cover
    SingletonThreadPool = ()  # type: ignore


def _must_run_inline(db: Any) -> bool:
    bind = db.get_bind()
    pool = getattr(bind, "pool", None)
    return bool(SingletonThreadPool) and isinstance(pool, SingletonThreadPool)


async def run_db(db: Any, func: Callable, *args, **kwargs):
    """在工作线程执行同步 DB 调用；内存单线程池回退为直接调用。"""
    if _must_run_inline(db):
        return func(*args, **kwargs)
    return await asyncio.to_thread(func, *args, **kwargs)
