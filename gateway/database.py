"""数据库引擎与会话管理（SQLAlchemy 2.0 同步接口）。"""
import logging

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from gateway.config import settings

logger = logging.getLogger(__name__)

is_sqlite = settings.database_url.startswith("sqlite")
connect_args = (
    {"check_same_thread": False, "timeout": 30} if is_sqlite else {}
)

engine = create_engine(
    settings.database_url,
    connect_args=connect_args,
    pool_pre_ping=True,
    future=True,
)

if is_sqlite:
    # WAL 模式：允许读写并发、降低每次 commit 的 fsync 开销（SQLite 官方推荐）
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_conn, _record):  # noqa: ANN001
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


# 审计实名兜底：凡是通过 HTTP 会话/Key 进入的操作，新建的审计行自动带上操作人
@event.listens_for(Session, "before_flush")
def _fill_audit_operator(session, _flush_context, _instances):  # noqa: ANN001
    actor = (session.info or {}).get("actor") or {}
    name = actor.get("name", "")
    if not name:
        return
    from gateway.models import AuditLog

    for obj in session.new:
        if isinstance(obj, AuditLog) and not getattr(obj, "operator", ""):
            obj.operator = name


class Base(DeclarativeBase):
    pass


def get_db():
    """FastAPI 依赖：提供数据库会话并保证关闭。"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """创建所有表（首次启动调用），并对旧库执行轻量列迁移。"""
    from gateway import models  # noqa: F401  确保模型已注册

    Base.metadata.create_all(bind=engine)
    _lightweight_migrations()


def _lightweight_migrations() -> None:
    """对已存在的旧库补齐新增列（SQLite ALTER TABLE ADD COLUMN）。"""
    if not is_sqlite:
        _pg_migrations()
        return
    import sqlite3

    url = settings.database_url.replace("sqlite:///", "")
    conn = sqlite3.connect(url)
    try:
        # 通用补列：(表名, 列名, DDL 类型)
        wanted = [
            ("audit_logs", "ttft_ms", "FLOAT"),
            ("audit_logs", "decision_event", "TEXT"),
            ("audit_logs", "chain_hash", "TEXT"),
            ("audit_logs", "task_id", "VARCHAR(64)"),
            ("audit_logs", "parent_task_id", "VARCHAR(64)"),
            ("audit_logs", "result_type", "VARCHAR(16)"),
            ("tool_registry", "def_hash", "VARCHAR(64)"),
            ("tool_registry", "returns_task_handle", "BOOLEAN DEFAULT 0"),
            # 涉密控制：资源可承载密级
            ("tool_registry", "max_level", "VARCHAR(16) DEFAULT 'public'"),
            ("model_channels", "max_level", "VARCHAR(16) DEFAULT 'public'"),
            # 市场兼容层：模型别名（gpt-4o / claude-* -> 实际通道模型）
            ("model_channels", "aliases", "VARCHAR(255) DEFAULT ''"),
            # 智能健康探测：最近一次主动探针结果
            ("model_channels", "last_probe_at", "DATETIME"),
            ("model_channels", "last_probe_ok", "BOOLEAN"),
            # 旧库补齐运行时观测列（历史库可能缺列导致查询报错）
            ("model_channels", "cache_hit_rate", "FLOAT DEFAULT 0"),
            ("agent_registry", "bound_tools", "TEXT DEFAULT '[]'"),
            # v1.2 密钥哈希索引（密文落库 + 不可逆查找）
            ("tenants", "api_key_hash", "VARCHAR(64) DEFAULT ''"),
            ("apps", "app_key_hash", "VARCHAR(64) DEFAULT ''"),
            ("admin_users", "admin_key_hash", "VARCHAR(64) DEFAULT ''"),
            ("agent_registry", "auth_hash", "VARCHAR(64) DEFAULT ''"),
            ("agent_registry", "clearance", "VARCHAR(16) DEFAULT 'internal'"),
            ("admin_users", "password_hash", "VARCHAR(255) DEFAULT ''"),
            ("admin_users", "last_login_at", "DATETIME"),
            ("admin_users", "totp_secret", "VARCHAR(64) DEFAULT ''"),
            ("admin_users", "totp_enabled", "BOOLEAN DEFAULT 0"),
            ("admin_users", "tenant_id", "VARCHAR(32)"),
            ("audit_logs", "operator", "VARCHAR(64) DEFAULT ''"),
            # v1.4：演示数据标记（真实工作台默认隐藏）
            ("tool_registry", "is_demo", "BOOLEAN DEFAULT 0"),
            ("model_channels", "is_demo", "BOOLEAN DEFAULT 0"),
            ("tool_policies", "require_confirmation", "BOOLEAN DEFAULT 0"),
            ("tool_registry", "default_action", "VARCHAR(32) DEFAULT ''"),
            ("tool_registry", "remote_name", "VARCHAR(128)"),
            ("approval_tickets", "used_at", "DATETIME"),
            ("approval_tickets", "tenant_id", "VARCHAR(32) DEFAULT ''"),
            # v1.6：外部 MCP Server 支持 stdio 传输（旧数据默认仍为 http）
            ("mcp_servers", "transport", "VARCHAR(16) DEFAULT 'http'"),
            ("mcp_servers", "command", "VARCHAR(512) DEFAULT ''"),
            ("mcp_servers", "args_json", "TEXT DEFAULT '[]'"),
            ("mcp_servers", "env_json", "TEXT DEFAULT ''"),
            ("mcp_servers", "cwd", "VARCHAR(512) DEFAULT ''"),
        ]
        for table, col, ddl in wanted:
            cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
            if cols and col not in cols:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
                conn.commit()
        # v1.4：旧库里的本地桩工具与 mock 通道统一标记为演示数据。
        # 管理员仍可在控制台看到并显式启用；/mcp 与个人工作台默认不再展示。
        conn.execute(
            "UPDATE tool_registry SET is_demo=1 WHERE name IN "
            "('query_stock','create_order','search_docs','inventory_add','inventory_query',"
            "'classified_search','classified_summary')"
        )
        conn.execute(
            "UPDATE model_channels SET is_demo=1 WHERE lower(model) LIKE '%mock%' "
            "OR lower(name) LIKE '%mock%' OR base_url LIKE '%127.0.0.1:9000%'"
        )
        # v1.5：本地写文件默认走人工确认（审批卡可显示真实 diff）
        conn.execute(
            "UPDATE tool_policies SET require_confirmation=1 WHERE tenant_id IS NULL "
            "AND tool_id IN (SELECT id FROM tool_registry WHERE name='write_text_file')"
        )
        conn.commit()
    finally:
        conn.close()


def _pg_migrations() -> None:
    """PostgreSQL 旧库补列（v1.1 新增列；使用 IF NOT EXISTS 幂等）。"""
    from sqlalchemy import text

    wanted = [
        ("audit_logs", "ttft_ms", "FLOAT"),
        ("audit_logs", "decision_event", "TEXT"),
        ("audit_logs", "chain_hash", "TEXT"),
        ("audit_logs", "task_id", "VARCHAR(64)"),
        ("audit_logs", "parent_task_id", "VARCHAR(64)"),
        ("audit_logs", "result_type", "VARCHAR(16)"),
        ("audit_logs", "operator", "VARCHAR(64) DEFAULT ''"),
        ("tool_registry", "def_hash", "VARCHAR(64)"),
        ("tool_registry", "returns_task_handle", "BOOLEAN DEFAULT FALSE"),
        ("tool_registry", "max_level", "VARCHAR(16) DEFAULT 'public'"),
        ("model_channels", "max_level", "VARCHAR(16) DEFAULT 'public'"),
        ("model_channels", "aliases", "VARCHAR(255) DEFAULT ''"),
        ("model_channels", "cache_hit_rate", "FLOAT DEFAULT 0"),
        ("model_channels", "last_probe_at", "TIMESTAMP"),
        ("model_channels", "last_probe_ok", "BOOLEAN"),
        ("agent_registry", "bound_tools", "TEXT DEFAULT '[]'"),
        ("tenants", "api_key_hash", "VARCHAR(64) DEFAULT ''"),
        ("apps", "app_key_hash", "VARCHAR(64) DEFAULT ''"),
        ("admin_users", "admin_key_hash", "VARCHAR(64) DEFAULT ''"),
        ("agent_registry", "auth_hash", "VARCHAR(64) DEFAULT ''"),
        ("agent_registry", "clearance", "VARCHAR(16) DEFAULT 'internal'"),
        ("admin_users", "password_hash", "VARCHAR(255) DEFAULT ''"),
        ("admin_users", "last_login_at", "TIMESTAMP"),
        ("admin_users", "totp_secret", "VARCHAR(64) DEFAULT ''"),
        ("admin_users", "totp_enabled", "BOOLEAN DEFAULT FALSE"),
        ("admin_users", "tenant_id", "VARCHAR(32)"),
        ("tool_registry", "is_demo", "BOOLEAN DEFAULT FALSE"),
        ("model_channels", "is_demo", "BOOLEAN DEFAULT FALSE"),
        ("tool_policies", "require_confirmation", "BOOLEAN DEFAULT FALSE"),
        ("tool_registry", "default_action", "VARCHAR(32) DEFAULT ''"),
        ("tool_registry", "remote_name", "VARCHAR(128)"),
        ("approval_tickets", "used_at", "TIMESTAMP"),
        ("approval_tickets", "tenant_id", "VARCHAR(32) DEFAULT ''"),
        ("mcp_servers", "transport", "VARCHAR(16) DEFAULT 'http'"),
        ("mcp_servers", "command", "VARCHAR(512) DEFAULT ''"),
        ("mcp_servers", "args_json", "TEXT DEFAULT '[]'"),
        ("mcp_servers", "env_json", "TEXT DEFAULT ''"),
        ("mcp_servers", "cwd", "VARCHAR(512) DEFAULT ''"),
    ]
    for table, col, ddl in wanted:
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col} {ddl}"
                    )
                )
        except Exception as exc:  # noqa: BLE001 - 记录失败原因，避免静默缺列
            logger.error("[pg-migration] %s.%s 补列失败：%s", table, col, exc)
            continue
    # v2 密文比旧明文长：扩宽敏感字段列（PostgreSQL 旧库）
    widen = [
        ("tenants", "api_key"), ("tenants", "secret"),
        ("apps", "app_key"), ("admin_users", "admin_key"),
        ("agent_registry", "auth_credential"), ("mcp_servers", "auth_token"),
        ("model_channels", "api_key"),
    ]
    for table, col in widen:
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        f"ALTER TABLE {table} ALTER COLUMN {col} TYPE VARCHAR(512)"
                    )
                )
        except Exception:  # noqa: BLE001
            continue
    # 工具描述放宽为 TEXT：官方 MCP 工具描述可达数百字符（fetch / filesystem）
    for table, col in [("tool_registry", "description")]:
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(f"ALTER TABLE {table} ALTER COLUMN {col} TYPE TEXT")
                )
        except Exception:  # noqa: BLE001
            continue
    # 外部 MCP 前缀+工具名可能超过 64 字符；PostgreSQL 需扩宽工具名列及其审计/复核引用列
    widen_tool_names = [
        ("tool_registry", "name"),
        ("approval_tickets", "tool_name"),
        ("audit_logs", "tool_name"),
    ]
    for table, col in widen_tool_names:
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(f"ALTER TABLE {table} ALTER COLUMN {col} TYPE VARCHAR(128)")
                )
        except Exception as exc:  # noqa: BLE001
            logger.error("[pg-migration] %s.%s 扩宽失败：%s", table, col, exc)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE tool_registry SET is_demo=TRUE WHERE name IN "
                    "('query_stock','create_order','search_docs','inventory_add','inventory_query',"
                    "'classified_search','classified_summary')"
                )
            )
            conn.execute(
                text(
                    "UPDATE model_channels SET is_demo=TRUE WHERE lower(model) LIKE '%mock%' "
                    "OR lower(name) LIKE '%mock%' OR base_url LIKE '%127.0.0.1:9000%'"
                )
            )
            conn.execute(
                text(
                    "UPDATE tool_policies SET require_confirmation=TRUE WHERE tenant_id IS NULL "
                    "AND tool_id IN (SELECT id FROM tool_registry WHERE name='write_text_file')"
                )
            )
    except Exception:  # noqa: BLE001
        pass
