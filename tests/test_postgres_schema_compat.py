"""PostgreSQL schema regression: long external MCP tool names must fit audit/ticket columns."""
from types import SimpleNamespace

from gateway import database
from gateway.models import ApprovalTicket, AuditLog, ToolRegistry


def test_tool_name_references_match_registry_width():
    registry_len = ToolRegistry.__table__.c.name.type.length
    assert registry_len == 128
    assert ApprovalTicket.__table__.c.tool_name.type.length >= registry_len
    assert AuditLog.__table__.c.tool_name.type.length >= registry_len


def test_pg_migrations_widen_all_tool_name_columns(monkeypatch):
    executed: list[str] = []

    class _Conn:
        def execute(self, statement, *args, **kwargs):  # noqa: ANN001
            executed.append(str(statement))

    class _Ctx:
        def __enter__(self):
            return _Conn()

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(database, "engine", SimpleNamespace(begin=lambda: _Ctx()))
    database._pg_migrations()

    for table, column in (
        ("tool_registry", "name"),
        ("approval_tickets", "tool_name"),
        ("audit_logs", "tool_name"),
    ):
        expected = f"ALTER TABLE {table} ALTER COLUMN {column} TYPE VARCHAR(128)"
        assert expected in executed
