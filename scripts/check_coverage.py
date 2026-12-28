#!/usr/bin/env python3
"""按模块检查 L0 回归测试覆盖率门槛。

真实验收（L1）看 ``scripts/live_verify.py`` 产出，不应拿覆盖率充当实测证据；
本脚本只用来守住离线回归测试的质量下限：

- 总覆盖率      >= 75%
- gateway/security  >= 85%
- gateway/mcp（含 gateway/mcp_bridge.py） >= 80%

输入为 ``coverage json`` 生成的报告（CI 中由 pytest-cov 的
``--cov-report=json:coverage.json`` 产出）。阈值比较使用“已覆盖语句数 /
总语句数”的精确交叉相乘，避免四舍五入把 84.996% 显示成 85.00% 后误判通过。

用法::

    python scripts/check_coverage.py [--json coverage.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_JSON = "coverage.json"

# (显示名, 路径前缀元组；None 表示使用报告 totals)
GROUPS: list[tuple[str, tuple[str, ...] | None, float]] = [
    ("total", None, 75.0),
    ("security", ("gateway/security/",), 85.0),
    ("mcp", ("gateway/mcp/", "gateway/mcp_bridge.py"), 80.0),
]


def _normalize(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _summary_for_group(files: dict, prefixes: tuple[str, ...] | None) -> tuple[int, int]:
    covered = 0
    statements = 0
    for path, info in files.items():
        norm = _normalize(path)
        if prefixes is not None and not any(
            norm == p or norm.startswith(p) for p in prefixes
        ):
            continue
        summary = info.get("summary") or {}
        covered += int(summary.get("covered_lines") or 0)
        statements += int(summary.get("num_statements") or 0)
    return covered, statements


def _passes(covered: int, statements: int, threshold: float) -> bool:
    if statements <= 0:
        return False
    return covered * 100.0 >= threshold * statements


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", default=DEFAULT_JSON, help="coverage JSON 报告路径")
    args = parser.parse_args(argv)

    report_path = Path(args.json)
    if not report_path.is_file():
        print(
            f"[coverage] 找不到覆盖率报告：{report_path}；"
            "请先运行 pytest --cov=gateway --cov-report=json:" + args.json,
            file=sys.stderr,
        )
        return 2
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[coverage] 无法解析覆盖率报告：{exc}", file=sys.stderr)
        return 2

    files = data.get("files") or {}
    totals = data.get("totals") or {}
    if not files:
        print("[coverage] 覆盖率报告里没有文件数据", file=sys.stderr)
        return 2

    failed = False
    print(f"[coverage] 报告：{report_path}")
    print("| 范围 | 已覆盖/总语句 | 覆盖率 | 门槛 | 结果 |")
    print("|---|---|---|---|---|")
    for name, prefixes, threshold in GROUPS:
        if prefixes is None:
            covered = int(totals.get("covered_lines") or 0)
            statements = int(totals.get("num_statements") or 0)
        else:
            covered, statements = _summary_for_group(files, prefixes)
        if statements <= 0:
            print(f"| {name} | 0/0 | n/a | >= {threshold:.0f}% | FAIL（无数据） |")
            failed = True
            continue
        percent = covered * 100.0 / statements
        ok = _passes(covered, statements, threshold)
        if not ok:
            failed = True
        print(
            f"| {name} | {covered}/{statements} | {percent:.2f}% | "
            f">= {threshold:.0f}% | {'PASS' if ok else 'FAIL'} |"
        )

    # 防止报告被裁剪/过滤后“空组”或漏测整个包却显示通过。
    if not any(_normalize(p).startswith("gateway/security/") for p in files):
        print("[coverage] 未找到 gateway/security 的覆盖数据", file=sys.stderr)
        failed = True
    if not any(_normalize(p).startswith("gateway/mcp/") for p in files):
        print("[coverage] 未找到 gateway/mcp 的覆盖数据", file=sys.stderr)
        failed = True

    if failed:
        print("[coverage] 未达到模块覆盖率门槛", file=sys.stderr)
        return 1
    print("[coverage] 所有模块覆盖率门槛通过（L0 回归质量下限，不是 L1 实测证据）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
