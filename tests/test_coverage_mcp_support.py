"""L0 离线回归：MCP 工具注册表、语义推荐与无状态协议适配。

只使用 tmp_path 下的真实 SQLite 文件与本机纯函数，不访问网络或外部 MCP 服务。
"""
import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base
from gateway.mcp import recommend, stateless
from gateway.mcp.registry import get_registry, tool_registry
from gateway.security.desc_pinning import compute_def_hash


@pytest.fixture
def db(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'mcp-support.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _seed_recommend_tools(db):
    weather = tool_registry.register(
        db,
        "weather_query",
        server="remote",
        description="city weather forecast 查询城市天气",
        input_schema={
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
        },
        risk_level="medium",
    )
    calculator = tool_registry.register(
        db,
        "calculator",
        description="math expression 计算数学表达式",
        input_schema={
            "type": "object",
            "properties": {"expression": {"type": "string"}},
        },
    )
    return weather, calculator


# ----------------------------------------------------------------------
# 工具注册表
# ----------------------------------------------------------------------
def test_register_persists_schema_def_hash_and_lookup(db):
    schema = {
        "type": "object",
        "properties": {"city": {"type": "string"}},
        "required": ["city"],
    }
    tool = tool_registry.register(
        db,
        "lookup_weather",
        server="remote",
        description="查询天气",
        input_schema=schema,
        risk_level="medium",
        cost_per_call=0.02,
        returns_task_handle=True,
    )

    assert tool.id
    assert tool.name == "lookup_weather"
    assert tool.server == "remote"
    assert tool.description == "查询天气"
    assert json.loads(tool.input_schema) == schema
    assert tool.risk_level == "medium"
    assert tool.cost_per_call == pytest.approx(0.02)
    assert tool.returns_task_handle is True
    assert tool.def_hash == compute_def_hash("lookup_weather", "查询天气", schema)

    row = tool_registry.get(db, "lookup_weather")
    assert row is not None and row.id == tool.id
    assert [t.name for t in tool_registry.list_all(db)] == ["lookup_weather"]
    assert get_registry(db) is tool_registry


def test_register_defaults_duplicate_rejection_and_disabled_lookup(db):
    tool = tool_registry.register(db, "plain_tool")

    assert tool.server == "local"
    assert tool.description == ""
    assert tool.input_schema == "{}"
    assert tool.risk_level == "low"
    assert tool.cost_per_call == 0.0
    assert tool.returns_task_handle is False
    assert tool.def_hash == compute_def_hash("plain_tool", "", {})

    with pytest.raises(ValueError, match="工具已注册：plain_tool"):
        tool_registry.register(db, "plain_tool")

    tool.enabled = False
    db.commit()
    assert tool_registry.get(db, "plain_tool") is None
    assert [t.name for t in tool_registry.list_all(db)] == ["plain_tool"]


@pytest.mark.parametrize(
    ("schema_json", "params", "expected"),
    [
        ("not-json", {}, True),
        ("{}", {"anything": 1}, True),
        ("", {}, True),
        (json.dumps({"required": ["city"], "properties": {"city": {"type": "string"}}}), {}, False),
        (
            json.dumps({"required": ["city"], "properties": {"city": {"type": "string"}}}),
            {"city": "上海"},
            True,
        ),
        (
            json.dumps({"required": ["city"], "properties": {"city": {"type": "string"}}}),
            {"city": 123},
            False,
        ),
        (
            json.dumps({"required": ["amount"], "properties": {"amount": {"type": "number"}}}),
            {"amount": 10},
            True,
        ),
        (
            json.dumps({"required": ["amount"], "properties": {"amount": {"type": "number"}}}),
            {"amount": 1.5},
            True,
        ),
        (
            json.dumps({"required": ["amount"], "properties": {"amount": {"type": "number"}}}),
            {"amount": "10"},
            False,
        ),
        (
            json.dumps({"required": ["city"], "properties": {"city": {"type": "string"}}}),
            {"city": None, "extra": "x"},
            False,
        ),
        (
            json.dumps({"required": ["flag"], "properties": {"flag": {"type": "boolean"}}}),
            {"flag": "not-checked"},
            False,
        ),
    ],
)
def test_validate_params_is_lenient_on_schema_and_required_types(
    schema_json, params, expected
):
    assert tool_registry.validate_params(schema_json, params) is expected


# ----------------------------------------------------------------------
# 语义工具推荐
# ----------------------------------------------------------------------
def test_recommend_tools_ranks_keyword_and_semantic_match(db):
    _seed_recommend_tools(db)

    results = recommend.recommend_tools(db, "weather forecast")

    assert [r["name"] for r in results] == ["weather_query", "calculator"]
    top = results[0]
    assert set(top) == {
        "name",
        "description",
        "risk_level",
        "server",
        "score",
        "similarity",
        "keyword_overlap",
    }
    assert top["description"] == "city weather forecast 查询城市天气"
    assert top["risk_level"] == "medium"
    assert top["server"] == "remote"
    assert top["keyword_overlap"] == 1.0
    assert top["score"] > results[1]["score"] >= 0.0
    assert top["score"] == round(top["similarity"] + 0.25 * top["keyword_overlap"], 4)


def test_recommend_tools_limit_and_allowed_filter(db):
    _seed_recommend_tools(db)

    limited = recommend.recommend_tools(db, "weather forecast", limit=1)
    assert [r["name"] for r in limited] == ["weather_query"]
    assert len(recommend.recommend_tools(db, "weather forecast", limit=-3)) == 1
    assert len(recommend.recommend_tools(db, "weather forecast", limit="invalid")) == 2
    assert len(recommend.recommend_tools(db, "weather forecast", limit=100)) == 2

    allowed = recommend.recommend_tools(db, "weather forecast", allowed=["calculator"])
    assert [r["name"] for r in allowed] == ["calculator"]
    assert [r["name"] for r in recommend.recommend_tools(db, "weather forecast", allowed=("calculator",))] == [
        "calculator"
    ]


@pytest.mark.parametrize("query", ["", "   ", None])
def test_recommend_tools_empty_query_returns_nothing(db, query):
    _seed_recommend_tools(db)
    assert recommend.recommend_tools(db, query) == []


def test_recommend_tools_excludes_disabled_and_demo_tools(db):
    weather, calculator = _seed_recommend_tools(db)
    calculator.enabled = False
    demo = tool_registry.register(db, "demo_tool", description="weather demo")
    demo.is_demo = True
    db.commit()

    names = {r["name"] for r in recommend.recommend_tools(db, "weather forecast")}

    assert names == {"weather_query"}


def test_recommend_tools_min_score_and_similarity_failure_fallback(db, monkeypatch):
    _seed_recommend_tools(db)
    assert recommend.recommend_tools(db, "weather forecast", min_score=10.0) == []

    def boom(a, b):
        raise RuntimeError("embedding backend down")

    monkeypatch.setattr(recommend, "_cosine", boom)
    results = recommend.recommend_tools(db, "weather forecast")
    assert [r["name"] for r in results] == ["weather_query"]
    assert results[0]["similarity"] == 0.0
    assert results[0]["keyword_overlap"] == 1.0
    assert results[0]["score"] == 0.25


def test_recommend_tools_tolerates_invalid_tool_schema(db):
    _seed_recommend_tools(db)
    broken = tool_registry.register(db, "broken_schema_tool", description="weather forecast reader")
    broken.input_schema = "not-json"
    db.commit()

    results = recommend.recommend_tools(db, "weather forecast")
    row = next(r for r in results if r["name"] == "broken_schema_tool")
    assert row["score"] > 0

    broken.input_schema = "[]"
    db.commit()
    results = recommend.recommend_tools(db, "weather forecast")
    assert "broken_schema_tool" in {r["name"] for r in results}


def test_recommend_for_payload_extracts_last_user_text_message(db):
    _seed_recommend_tools(db)

    payload = {
        "messages": [
            {"role": "assistant", "content": "weather forecast"},
            {"role": "user", "content": "weather forecast"},
            {"role": "user", "content": "math expression"},
        ]
    }
    assert recommend.recommend_for_payload(db, payload)[0]["name"] == "calculator"

    payload = {
        "messages": [
            {"role": "user", "content": "weather forecast"},
            {"role": "user", "content": "math expression"},
        ]
    }
    assert recommend.recommend_for_payload(db, payload, limit=1)[0]["name"] == "calculator"


def test_recommend_for_payload_handles_content_blocks_and_fallbacks(db):
    _seed_recommend_tools(db)
    payload = {
        "messages": [
            "not-a-message",
            {"role": "tool", "content": "math expression"},
            {"role": "assistant", "content": "math expression"},
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "weather"},
                    {"type": "input_text", "text": "forecast"},
                    {"type": "image_url", "image_url": {"url": "https://example.invalid/x.png"}},
                ],
            },
            "trailing-garbage",
        ]
    }
    assert recommend.recommend_for_payload(db, payload)[0]["name"] == "weather_query"

    # 最后一条 user 只有图片时不产生 query，应回退到更早的文本消息
    fallback_payload = {
        "messages": [
            {"role": "user", "content": "weather forecast"},
            {"role": "user", "content": [{"type": "image", "image_url": {}}]},
        ]
    }
    assert recommend.recommend_for_payload(db, fallback_payload)[0]["name"] == "weather_query"

    assert recommend.recommend_for_payload(db, {}) == []
    assert (
        recommend.recommend_for_payload(
            db, {"messages": [{"role": "assistant", "content": "weather forecast"}]}
        )
        == []
    )


# ----------------------------------------------------------------------
# 无状态协议适配
# ----------------------------------------------------------------------
def test_stateless_context_defaults_and_is_stateless():
    default = stateless.StatelessContext()
    assert default.protocol_version == "2026-07-28"
    assert default.mode == "stateless"
    assert default.is_stateless is True

    older = stateless.StatelessContext(protocol_version="2025-06-18")
    assert older.is_stateless is False

    legacy = stateless.StatelessContext(protocol_version="2026-07-28", mode="legacy")
    assert legacy.is_stateless is False


def test_extract_context_prefers_mcp_headers_over_payload():
    headers = {
        "Mcp-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "weather_query",
        "Mcp-Client-Name": "cov-client",
        "Mcp-Client-Version": "1.2.3",
        "Mcp-Capabilities": "tools, resources , ,prompts",
        "Mcp-Task-Id": "task-123",
    }
    payload = {
        "protocolVersion": "2025-06-18",
        "method": "tools/list",
        "name": "other_tool",
        "clientInfo": {"name": "payload-client", "version": "0.1"},
        "capabilities": {"resources": {}},
        "taskId": "payload-task",
    }

    ctx = stateless.extract_stateless_context(headers, payload)

    assert ctx.protocol_version == "2026-07-28"
    assert ctx.method == "tools/call"
    assert ctx.tool_name == "weather_query"
    assert ctx.client_name == "cov-client"
    assert ctx.client_version == "1.2.3"
    assert ctx.capabilities == ["tools", "resources", "prompts"]
    assert ctx.task_id == "task-123"
    assert ctx.mode == "stateless"
    assert ctx.is_stateless is True


def test_extract_context_falls_back_to_payload_shapes():
    payload = {
        "protocolVersion": "2026-07-28",
        "method": "tools/list",
        "name": "weather_query",
        "clientInfo": {"name": "payload-client", "version": "0.1"},
        "capabilities": {"tools": {}, "resources": {}},
        "taskId": "payload-task",
    }
    ctx = stateless.extract_stateless_context({}, payload)
    assert ctx.protocol_version == "2026-07-28"
    assert ctx.method == "tools/list"
    assert ctx.tool_name == "weather_query"
    assert ctx.client_name == "payload-client"
    assert ctx.client_version == "0.1"
    assert ctx.capabilities == ["tools", "resources"]
    assert ctx.task_id == "payload-task"

    list_caps = stateless.extract_stateless_context(
        {}, {"capabilities": ["tools", "prompts"]}
    )
    assert list_caps.capabilities == ["tools", "prompts"]

    empty = stateless.extract_stateless_context({}, None)
    assert empty.protocol_version == "2025-06-18"
    assert empty.method == ""
    assert empty.tool_name == ""
    assert empty.client_name == ""
    assert empty.client_version == ""
    assert empty.capabilities == []
    assert empty.task_id == ""
    assert empty.is_stateless is False


def test_extract_context_marks_legacy_session_requests():
    legacy = stateless.extract_stateless_context({"Mcp-Session-Id": "sess-1"})
    assert legacy.mode == "legacy"
    assert legacy.is_stateless is False

    legacy_alias = stateless.extract_stateless_context({"X-Session-Id": "sess-2"})
    assert legacy_alias.mode == "legacy"

    upgraded = stateless.extract_stateless_context(
        {
            "Mcp-Session-Id": "sess-1",
            "Mcp-Method": "tools/call",
            "Mcp-Protocol-Version": "2026-07-28",
        }
    )
    assert upgraded.mode == "stateless"
    assert upgraded.is_stateless is True

    no_session = stateless.extract_stateless_context({"Mcp-Method": "tools/list"})
    assert no_session.mode == "stateless"


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("2025-06-18", "legacy_session"),
        ("2025-11-25", "legacy_session"),
        ("2026-07-28", "stateless"),
        ("2026-01-01", "legacy_session"),
        ("2024-01-01", "stateless"),
        ("2027-01-01", "stateless"),
    ],
)
def test_resolve_adapter_matrix(version, expected):
    assert stateless.resolve_adapter(version) == expected
