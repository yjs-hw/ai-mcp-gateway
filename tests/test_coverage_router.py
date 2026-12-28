"""L0 离线回归：gateway.router 任务分类、通道选择、响应解析与级联开关。"""
from types import SimpleNamespace

import pytest

from gateway.config import settings
from gateway.router import (
    cascade_supported,
    classify_task,
    parse_failed,
    select_for_task,
)


def _channel(name, cost_input=0.0, cost_output=0.0, precision=0.0):
    return SimpleNamespace(
        name=name,
        cost_input=cost_input,
        cost_output=cost_output,
        precision_score=precision,
    )


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"messages": []},
        {"messages": [{"role": "user", "content": ""}]},
        {"messages": [{"role": "user", "content": "  \n\t "}]},
        {"messages": [{"role": "user", "content": None}, {"role": "assistant", "content": 123}]},
        {"prompt": ""},
        {"prompt": "   "},
    ],
)
def test_payload_without_text_is_simple(payload):
    assert classify_task(payload) == "simple"


@pytest.mark.parametrize("text", ["你好", "帮我推荐一款跑鞋", "今天天气怎么样", "写一首关于春天的诗"])
def test_short_plain_chat_is_simple(text):
    assert classify_task({"messages": [{"role": "user", "content": text}]}) == "simple"


def test_length_threshold_counts_trailing_message_newline():
    # 消息文本会追加换行；0.8 * 150 = 120 不触发，0.8 * 151 = 120.8 触发
    assert classify_task({"messages": [{"role": "user", "content": "好" * 149}]}) == "simple"
    assert classify_task({"messages": [{"role": "user", "content": "好" * 150}]}) == "complex"
    # prompt 不追加换行，边界相差一个字符
    assert classify_task({"prompt": "x" * 150}) == "simple"
    assert classify_task({"prompt": "x" * 151}) == "complex"


@pytest.mark.parametrize(
    "text",
    [
        "```python\nprint(1)\n```",
        "def bubble_sort(arr): pass",
        "import os",
        "SELECT id FROM users",
        "class Foo",
        "function foo()",
        '{"a": 1}',
        '["a", "b"]',
        "a => b",
        "a -> b",
    ],
)
def test_code_hints_make_task_complex(text):
    assert classify_task({"messages": [{"role": "user", "content": text}]}) == "complex"


@pytest.mark.parametrize(
    "keyword",
    ["JSON", "json", "结构化", "表格", "列出", "总结为", "输出格式", "格式化为", "Markdown", "代码"],
)
def test_structure_hints_make_task_complex(keyword):
    payload = {"messages": [{"role": "user", "content": f"请按以下方式：{keyword}"}]}
    assert classify_task(payload) == "complex"


@pytest.mark.parametrize(
    "keyword",
    [
        "API",
        "接口",
        "实现",
        "方案",
        "协议",
        "算法",
        "伪代码",
        "脚本",
        "中间件",
        "压测",
        "模板",
        "数据库",
        "ER 图",
        "时序图",
        "流程图",
        "完整",
        "详细",
        "解析",
        "改写",
        "统计",
        "正则",
        "消息队列",
        "状态机",
        "bash",
        "awk",
        "nginx",
        "Dockerfile",
        "Makefile",
        "WebSocket",
        "Raft",
        "Base64",
        "JWT",
        "K8s",
        "Flask",
        "Vue",
        "pandas",
        "matplotlib",
        "Python",
        "单元测试",
        "Redis",
        "Docker",
        "Go",
        "分析",
        "复杂度",
        "SQL",
        "DDL",
        "建表",
        "索引",
        "外键",
        "并发",
        "死锁",
        "负载均衡",
        "限流",
        "鉴权",
        "爬虫",
        "重构",
        "深度",
    ],
)
def test_tech_hints_make_task_complex(keyword):
    payload = {"messages": [{"role": "user", "content": f"请帮我看看这个{keyword}问题"}]}
    assert classify_task(payload) == "complex"


def test_text_sources_are_combined_across_messages_parts_and_prompt():
    # 100 字消息 + 48 字文本块 + 两个换行 = 150 字符 => 120，不触发
    payload = {
        "messages": [
            {"role": "user", "content": "好" * 100},
            {"role": "user", "content": [{"type": "text", "text": "好" * 48}]},
        ]
    }
    assert classify_task(payload) == "simple"

    payload["prompt"] = "好" * 10
    assert classify_task(payload) == "complex"


def test_non_text_message_parts_are_ignored():
    payload = {
        "messages": [
            {"role": "user", "content": "你好"},
            {
                "role": "user",
                "content": [
                    {"type": "image_url", "image_url": {"url": "https://example.invalid/" + "x" * 500}},
                    "not-a-part",
                    {"type": "text", "text": "世界"},
                ],
            },
        ]
    }
    assert classify_task(payload) == "simple"


def test_select_for_task_returns_none_for_empty_and_only_channel_for_single():
    assert select_for_task([], "simple") is None
    assert select_for_task([], "complex") is None

    only = _channel("only", 9.0, 9.0, 1.0)
    assert select_for_task([only], "simple") is only
    assert select_for_task([only], "complex") is only


def test_simple_task_chooses_lowest_total_cost_then_higher_precision():
    a = _channel("a", 1.0, 2.0, 5.0)  # 合计成本 3
    b = _channel("b", 2.0, 2.0, 9.0)  # 合计成本 4
    c = _channel("c", 3.0, 0.0, 8.0)  # 合计成本 3，精度高于 a
    assert select_for_task([a, b, c], "simple") is c

    # 成本必须同时计入输入与输出单价
    expensive_output = _channel("x", 0.0, 100.0, 9.0)
    cheap_output = _channel("y", 10.0, 0.0, 1.0)
    assert select_for_task([expensive_output, cheap_output], "simple") is cheap_output


def test_complex_task_chooses_highest_precision_then_lower_total_cost():
    d = _channel("d", 5.0, 0.0, 9.0)  # 精度 9，成本 5
    e = _channel("e", 3.0, 0.0, 9.0)  # 精度 9，成本 3
    f = _channel("f", 0.0, 0.0, 8.0)  # 精度 8
    assert select_for_task([d, e, f], "complex") is e


def test_select_task_treats_missing_or_none_cost_fields_as_zero():
    missing = SimpleNamespace(name="missing")
    zero = _channel("zero", None, None, None)
    priced = _channel("priced", 1.0, 0.0, 5.0)
    assert select_for_task([missing, zero, priced], "simple") is missing

    precise = _channel("precise", None, None, 7.0)
    assert select_for_task([missing, precise], "complex") is precise


@pytest.mark.parametrize(
    "data",
    [
        None,
        "not-a-dict",
        [],
        42,
        {},
        {"error": "rate limited"},
        {"error": {"message": "upstream failed"}},
        {"error": True},
        {"choices": [{"message": {"content": "   "}}]},
        {"choices": [{"message": {"content": "\n\t"}}]},
        {"choices": [{"message": {"content": None}}]},
        {"choices": [{"message": {}}]},
        {"choices": [{"message": None}]},
        {"choices": [{"message": {"content": [], "tool_calls": []}}]},
        {"choices": []},
        {"choices": "not-a-list"},
        {"choices": None},
        {"choices": [{"message": {"content": ""}}], "content": "top-level fallback"},
        {"content": ""},
        {"content": "  \n"},
        {"content": None},
    ],
)
def test_parse_failed_true_for_error_or_empty_content(data):
    assert parse_failed(data) is True


@pytest.mark.parametrize(
    "data",
    [
        {"choices": [{"message": {"content": "ok"}}]},
        {"choices": [{"message": {"content": " ok "}}]},
        {"choices": [{"message": {"content": "", "tool_calls": [{"id": "call_1"}]}}]},
        {"choices": [{"message": {"content": None, "tool_calls": [{"id": "call_2"}]}}]},
        {"choices": [{"message": {"content": [{"type": "text", "text": "hi"}]}}]},
        {"choices": [{"message": {"content": [], "tool_calls": [{"id": "call_3"}]}}]},
        {"choices": None, "content": "ok"},
        {"content": "ok"},
        {"content": [{"type": "text", "text": "hi"}]},
    ],
)
def test_parse_failed_false_for_successful_content_or_tool_calls(data):
    assert parse_failed(data) is False


def test_cascade_supported_reflects_setting(monkeypatch):
    monkeypatch.setattr(settings, "cascade_enabled", True)
    assert cascade_supported() is True

    monkeypatch.setattr(settings, "cascade_enabled", False)
    assert cascade_supported() is False
