"""场景 5（live_verify.py S5-01..S5-04）元数据、分组选择与纯辅助函数回归。

这些用例不发送任何真实模型请求，也不替代 L1 真实运行记录；它们只保证
S5 检查清单、--only 分组、报告计数与语义缓存隔离问句的设计不被改坏。
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
for _path in (str(ROOT), str(SCRIPTS)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def _load_live_verify():
    """以独立模块名加载 scripts/live_verify.py（不执行 main）。"""
    name = "live_verify_s5_under_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / "live_verify.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _fake_runtime(lv, records, *, selected=None, skipped=None):
    """build_report/_environment 需要的最小 Runtime 替身（不启动网关）。"""
    return SimpleNamespace(
        records=records,
        selected_groups=selected if selected is not None else list(lv.GROUPS),
        skipped_groups=skipped if skipped is not None else [],
        commit="0" * 40,
        commit_source="test",
        file_version="0.3.1-alpha",
        observed_version="0.3.1-alpha",
        model_ready=True,
        model={
            "missing": [],
            "invalid": [],
            "provider": "openai",
            "provider_source": "env",
            "model": "mock-chat",
            "model_source": "env",
            "host_class": "public",
            "host_classes": ["public"],
            "host_resolve_error": "",
            "cost_input": 0.001,
            "cost_output": 0.002,
            "cost_input_source": "default",
            "cost_output_source": "default",
        },
        integrity={"exists": False, "matches": None, "files": 0, "mismatched_files": []},
        model_host="api.example.com",
        redactor=lv.lv.Redactor(),
        facts={"run_dir_removed": True, "run_dir_kept": False},
        npx_resolved=None,
        npx_label="npx",
        uvx_resolved=None,
        uvx_label="uvx",
        model_tool_call=True,
        redis_configured=False,
        ollama_base="",
        mcp_timeout=180.0,
    )


def _s5_record(lv, rid, verdict, *, calls=0, upstream=False, summary="s5 test record"):
    return {
        "id": rid,
        "timestamp": "2027-01-01T00:00:00Z",
        "scenario": "5",
        "subscenario": "",
        "check": lv.S5_CHECKS[rid],
        "model": "mock-chat",
        "prompt_tokens": 10 if upstream else None,
        "completion_tokens": 5 if upstream else None,
        "latency_ms": 1.0,
        "amount": 0.0,
        "http_status": 200,
        "verdict": verdict,
        "commit": "0" * 40,
        "gateway_version": "0.3.1-alpha",
        "details": {
            "summary": summary,
            "upstream_model_call": upstream,
            "upstream_model_call_count": calls,
        },
    }


# ---------------------------------------------------------------------------
# 元数据与 --only 分组
# ---------------------------------------------------------------------------
def test_s5_checks_metadata():
    lv = _load_live_verify()
    assert list(lv.S5_CHECKS) == ["S5-01", "S5-02", "S5-03", "S5-04"]
    names = list(lv.S5_CHECKS.values())
    assert all(name and name == name.lower() for name in names)
    assert len(set(names)) == 4
    other_checks = (
        {check for _rid, check in lv.MODEL_CHECKS}
        | set(lv.S2_CHECKS.values())
        | set(lv.S3_CHECKS.values())
        | set(lv.S4_CHECKS.values())
        | set(lv.S4R_CHECKS.values())
    )
    assert not (set(names) & other_checks)
    assert lv.SCENARIO_GROUPS["5"] == {"s5"}
    assert lv.SCENARIO_ORDER == ("1", "2", "3", "4", "5")
    assert lv._SCENARIO_SORT["5"] == 5
    assert lv.SCENARIO_TITLES["5"].startswith("场景 5")


def test_s5_checks_cover_scenario_5_groups():
    lv = _load_live_verify()
    # 每个场景组在 SCENARIO_GROUPS 中都有映射，且所有组都属于 GROUPS。
    for scenario, groups in lv.SCENARIO_GROUPS.items():
        assert groups <= set(lv.GROUPS), scenario
    assert "s5" in lv.GROUPS
    assert lv.SCENARIO_ORDER == tuple(lv.SCENARIO_GROUPS)
    assert set().union(*lv.SCENARIO_GROUPS.values()) == set(lv.GROUPS)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, ["model", "mcp", "ssrf", "rotation", "redis", "s5"]),
        ("", ["model", "mcp", "ssrf", "rotation", "redis", "s5"]),
        ("all", ["model", "mcp", "ssrf", "rotation", "redis", "s5"]),
        ("*", ["model", "mcp", "ssrf", "rotation", "redis", "s5"]),
        ("s5", ["s5"]),
        ("5", ["s5"]),
        ("S5", ["s5"]),
        ("model,s5", ["model", "s5"]),
        ("5,1", ["model", "s5"]),
        ("4,s5", ["rotation", "redis", "s5"]),
        ("1,2,3,4,5", ["model", "mcp", "ssrf", "rotation", "redis", "s5"]),
        ("model,all", ["model", "mcp", "ssrf", "rotation", "redis", "s5"]),
    ],
)
def test_parse_only_s5_group_selection(raw, expected):
    lv = _load_live_verify()
    selected, skipped = lv.parse_only(raw)
    assert selected == expected
    assert skipped == [group for group in lv.GROUPS if group not in set(expected)]
    assert set(selected) | set(skipped) == set(lv.GROUPS)
    assert not (set(selected) & set(skipped))


def test_parse_only_unknown_lists_s5_as_allowed():
    lv = _load_live_verify()
    with pytest.raises(ValueError) as excinfo:
        lv.parse_only("s9")
    message = str(excinfo.value)
    assert "s9" in message
    assert "s5" in message
    assert "5," in message


def test_parser_help_documents_s5_and_all_includes_it():
    lv = _load_live_verify()
    help_text = lv.build_parser().format_help()
    assert "--only" in help_text
    assert "s5" in help_text
    assert "S5-01" in help_text and "S5-04" in help_text
    assert "等价于 s5" in help_text
    assert "all 含 s5" in help_text
    assert "--only s5" in help_text
    assert "--only model,s5" in help_text


# ---------------------------------------------------------------------------
# 报告：scenario_counts["5"]、上游调用计数、分组跳过与退出策略
# ---------------------------------------------------------------------------
def test_report_scenario_counts_and_markdown_include_s5():
    lv = _load_live_verify()
    records = [
        _s5_record(lv, "S5-01", "pass", calls=1, upstream=True),
        _s5_record(lv, "S5-02", "pass", calls=2, upstream=True),
        _s5_record(lv, "S5-03", "pass", calls=4, upstream=True),
        _s5_record(lv, "S5-04", "pass", calls=2, upstream=True),
    ]
    rt = _fake_runtime(lv, records)
    counts = lv._counts(records)
    exit_code = lv._compute_exit_code(counts, [], strict=True)
    assert exit_code == 0
    report = lv.build_report(rt, strict=True, exit_code=exit_code)
    summary = report["summary"]
    assert summary["scenario_counts"]["5"] == {
        "pass": 4, "fail": 0, "blocked": 0, "not_verified": 0, "total": 4,
    }
    assert summary["scenario_verdicts"]["5"] == "pass"
    assert summary["overall_verdict"] == "pass"
    assert summary["s5_real_upstream_model_calls"] == 9
    assert summary["records_with_upstream_model_call"] == 4
    assert summary["s5_checks"] == lv.S5_CHECKS
    assert summary["exit_code"] == 0
    md = lv._markdown(report)
    assert "场景 5" in md
    for rid in ("S5-01", "S5-02", "S5-03", "S5-04"):
        assert f"| {rid} |" in md
    assert "| 场景 5 · 真实模型端到端安全与旁路回归 | pass | 4 | 0 | 0 | 0 |" in md
    assert "semantic_cache_disabled" not in report["environment"]["isolation"]
    assert report["environment"]["isolation"]["semantic_cache_disabled_by_default"] is True
    assert report["environment"]["isolation"]["semantic_cache_enabled_in"] == ["5 (S5-04 only)"]


def test_report_s5_blocked_or_not_verified_is_partial_and_strict_nonzero():
    lv = _load_live_verify()
    records = [
        _s5_record(lv, "S5-01", "pass", calls=1, upstream=True),
        _s5_record(lv, "S5-02", "blocked", summary="no npx"),
        _s5_record(lv, "S5-03", "not_verified", summary="not executed"),
        _s5_record(lv, "S5-04", "pass", calls=2, upstream=True),
    ]
    rt = _fake_runtime(lv, records)
    counts = lv._counts(records)
    assert counts == {"pass": 2, "fail": 0, "blocked": 1, "not_verified": 1, "total": 4}
    strict_exit = lv._compute_exit_code(counts, [], strict=True)
    assert strict_exit == 1
    assert lv._compute_exit_code(counts, [], strict=False) == 0
    report = lv.build_report(rt, strict=True, exit_code=strict_exit)
    assert report["summary"]["scenario_verdicts"]["5"] == "partial"
    assert report["summary"]["overall_verdict"] == "partial"
    assert report["summary"]["scenario_counts"]["5"]["blocked"] == 1
    assert report["summary"]["scenario_counts"]["5"]["not_verified"] == 1
    assert {item["id"] for item in report["blocked"]} == {"S5-02"}
    assert {item["id"] for item in report["not_verified"]} == {"S5-03"}
    assert report["summary"]["s5_real_upstream_model_calls"] == 3


def test_report_partial_run_marks_skipped_groups_and_other_scenarios_not_run():
    lv = _load_live_verify()
    selected = ["s5"]
    skipped = [group for group in lv.GROUPS if group != "s5"]
    records = [
        _s5_record(lv, "S5-01", "pass", calls=1, upstream=True),
        _s5_record(lv, "S5-02", "pass", calls=1, upstream=True),
        _s5_record(lv, "S5-03", "pass", calls=4, upstream=True),
        _s5_record(lv, "S5-04", "pass", calls=2, upstream=True),
    ]
    rt = _fake_runtime(lv, records, selected=selected, skipped=skipped)
    counts = lv._counts(records)
    strict_exit = lv._compute_exit_code(counts, skipped, strict=True)
    assert strict_exit == 1
    assert lv._compute_exit_code(counts, skipped, strict=False) == 0
    report = lv.build_report(rt, strict=True, exit_code=strict_exit)
    assert report["summary"]["scenario_verdicts"]["5"] == "pass"
    assert report["summary"]["scenario_verdicts"]["1"] == "not_run"
    assert report["summary"]["scenario_counts"]["1"]["total"] == 0
    assert report["summary"]["overall_verdict"] == "partial"
    assert {item["group"] for item in report["skipped"]} == set(skipped)
    assert "s5" not in {item["group"] for item in report["skipped"]}
    md = lv._markdown(report)
    assert "本次为部分运行，跳过组" in md
    assert "| 场景 5 · 真实模型端到端安全与旁路回归 | pass |" in md
    assert "| 场景 1 · 真实模型通道 | not_run |" in md


def test_s5_failure_makes_overall_fail_even_non_strict():
    lv = _load_live_verify()
    records = [_s5_record(lv, rid, "fail", summary="observed failure") for rid in lv.S5_CHECKS]
    rt = _fake_runtime(lv, records)
    counts = lv._counts(records)
    assert lv._compute_exit_code(counts, [], strict=False) == 1
    report = lv.build_report(rt, strict=False, exit_code=1)
    assert report["summary"]["overall_verdict"] == "fail"
    assert report["summary"]["scenario_verdicts"]["5"] == "fail"
    assert report["summary"]["scenario_counts"]["5"]["fail"] == 4
    assert len(report["failures"]) == 4


# ---------------------------------------------------------------------------
# 纯辅助函数
# ---------------------------------------------------------------------------
def test_s5_tenant_workspace_matches_executor_layout_and_blocks_traversal():
    lv = _load_live_verify()
    env = SimpleNamespace(workspace=Path("/tmp/run-root/workspace"))
    assert lv._s5_tenant_workspace(env, "tenant-a") == Path("/tmp/run-root/workspace/tenants/tenant-a")
    traversal = lv._s5_tenant_workspace(env, "../../evil")
    assert traversal.parent == Path("/tmp/run-root/workspace/tenants")
    assert "/" not in traversal.name and "\\" not in traversal.name
    assert ".." in traversal.name  # 点保留、路径分隔符被替换，无法越出 tenants/
    assert lv._s5_tenant_workspace(env, "") == Path("/tmp/run-root/workspace/tenants/tenant")


def test_s5_billing_sum_and_delta():
    lv = _load_live_verify()
    before = lv._s5_billing_sum([
        {"calls": 2, "tokens_input": 30, "tokens_output": 10, "cost": 0.01},
    ])
    after = lv._s5_billing_sum([
        {"calls": 2, "tokens_input": 30, "tokens_output": 10, "cost": 0.01},
        {"calls": 1, "tokens_input": 12, "tokens_output": 8, "cost": 0.000028},
    ])
    assert before == {"calls": 2, "tokens_input": 30, "tokens_output": 10, "cost": 0.01}
    assert after == {"calls": 3, "tokens_input": 42, "tokens_output": 18, "cost": 0.010028}
    delta = lv._s5_billing_delta(before, after)
    assert delta == {"calls": 1, "tokens_input": 12, "tokens_output": 8, "cost": 0.000028}
    assert lv._s5_billing_delta(before, before) == {
        "calls": 0, "tokens_input": 0, "tokens_output": 0, "cost": 0.0,
    }


def test_s5_safe_ticket_drops_admin_key_hashes():
    lv = _load_live_verify()
    ticket = {
        "id": "ticket-1",
        "tool_name": "write_text_file",
        "action": "write",
        "status": "approved",
        "tenant_id": "tenant-a",
        "required": 2,
        "approvals": [
            {"approver": "approver-1", "key_hash": "hash-one", "at": "2027-01-01T00:00:00"},
            {"approver": "approver-2", "key_hash": "hash-two", "at": "2027-01-01T00:00:01"},
        ],
        "used_at": "2027-01-01T00:00:02",
        "created_at": "2027-01-01T00:00:00",
        "expires_at": "2027-01-01T00:10:00",
        "params_hash": "should-not-appear",
    }
    safe = lv._s5_safe_ticket(ticket)
    dumped = json.dumps(safe, ensure_ascii=False)
    assert safe["id"] == "ticket-1"
    assert safe["status"] == "approved"
    assert safe["used_at"] == "2027-01-01T00:00:02"
    assert safe["approvers"] == ["approver-1", "approver-2"]
    assert safe["approval_count"] == 2
    assert "key_hash" not in dumped and "hash-one" not in dumped and "hash-two" not in dumped
    assert "params_hash" not in dumped and "should-not-appear" not in dumped
    assert lv._s5_safe_ticket(None) is None


def test_s5_semantic_cache_prompt_design_requires_numeric_entity_guard():
    """S5-04 的设计前提：换订单号后相似度仍高，只有数字实体守卫能阻止错误命中。"""
    lv = _load_live_verify()
    from gateway.governance.semantic_cache import _cosine, _feature_hash, _numeric_entities

    first = lv.S5_SEMANTIC_PROMPT_FIRST
    control = lv.S5_SEMANTIC_PROMPT_CONTROL
    different = lv.S5_SEMANTIC_PROMPT_DIFFERENT_ORDER
    assert first != control and first != different
    assert _numeric_entities(first) == {lv.S5_ORDER_ID_A}
    assert _numeric_entities(control) == {lv.S5_ORDER_ID_A}
    assert _numeric_entities(different) == {lv.S5_ORDER_ID_B}
    assert _numeric_entities(first) != _numeric_entities(different)
    sim_control = _cosine(_feature_hash(first), _feature_hash(control))
    sim_different = _cosine(_feature_hash(first), _feature_hash(different))
    # 两个相似度都高于网关默认阈值 0.70；不同订单号若不比对数字实体就会误命中。
    assert sim_control >= 0.70
    assert sim_different >= 0.70
    # 阳性对照与首问保持相同采样参数，只差标点（精确响应缓存不会命中）。
    assert first.removesuffix("。") == control.removesuffix("！")


def test_s5_metadata_constants_are_used_by_design():
    lv = _load_live_verify()
    assert lv.S5_CONCURRENT_IDEM_REQUESTS == 10
    assert lv.S5_QUOTA_MAX_CALLS >= 2
    assert lv.S5_QUOTA_LIMIT > 0
    assert lv.S5_ORDER_ID_A != lv.S5_ORDER_ID_B
