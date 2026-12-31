"""工具执行器：执行已通过授权的工具调用。

v1.4 起默认内置的是**真实工具**：计算器、系统时间、公开 RSS 新闻、
个人工作区文件读写/搜索。旧的 query_stock/create_order/search_docs 本地桩
仅为旧库兼容保留，已被数据库迁移标记 is_demo=1，个人工作台与 /mcp 默认隐藏。
外部 MCP 工具仍按路由转发到真实 MCP Server。
"""
import ast
import asyncio
import contextvars
import difflib
import logging
import math
import operator
import random
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from defusedxml import ElementTree as SafeET

from gateway.config import settings

logger = logging.getLogger(__name__)
_TOOL_TENANT: contextvars.ContextVar[str] = contextvars.ContextVar("tool_exec_tenant", default="")

# 真实新闻源（固定白名单，防 SSRF；可按需扩展稳定源）
_NEWS_FEEDS: list[tuple[str, str]] = [
    ("中新网·滚动", "https://www.chinanews.com.cn/rss/scroll-news.xml"),
    ("人民网·时政", "http://www.people.com.cn/rss/politics.xml"),
]


class ToolExecutor:
    """可插拔执行器：execute(name, params) -> dict。"""

    def __init__(self) -> None:
        self._handlers: dict[str, Any] = {
            # v1.4 真实内置工具
            "calculator": self._calculator,
            "current_time": self._current_time,
            "search_news": self._search_news,
            "list_files": self._list_files,
            "read_text_file": self._read_text_file,
            "write_text_file": self._write_text_file,
            "search_files": self._search_files,
            # 旧库兼容的演示桩（is_demo=1，默认隐藏，不用于真实工作台）
            "query_stock": self._query_stock,
            "create_order": self._create_order,
            "search_docs": self._search_docs,
        }

    async def execute(self, name: str, params: dict) -> dict:
        handler = self._handlers.get(name)
        if handler is not None:
            try:
                return await handler(params)
            except (ValueError, TypeError) as exc:
                return {"error": f"参数不合法：{exc}"}
            except Exception:  # noqa: BLE001
                logger.exception("tool handler failed: %s", name)
                return {"error": "工具执行失败"}
        # 外部 MCP 工具：按路由与 transport 转发（工具级策略已在调用前判定）
        from gateway.mcp.client import (
            call_remote,
            call_stdio,
            refresh_routes_if_stale,
            route_of,
        )

        try:
            import asyncio as _asyncio

            await _asyncio.to_thread(refresh_routes_if_stale)
        except Exception:  # noqa: BLE001 - 同步失败沿用本进程已有路由
            pass
        route = route_of(name)
        if route is not None:
            if route.transport == "stdio":
                return await call_stdio(
                    route.command,
                    args=list(route.args),
                    env=dict(route.env),
                    cwd=route.cwd or None,
                    name=route.remote_name,
                    arguments=params,
                )
            return await call_remote(route.url, route.token, route.remote_name, params)
        return {"error": f"工具执行器未实现：{name}"}

    # ---------------- 旧库兼容的演示桩（默认隐藏） ----------------
    @staticmethod
    async def _query_stock(params: dict) -> dict:
        await asyncio.sleep(0.01)
        code = params.get("code", "000001")
        price = round(random.uniform(10, 100), 2) if params.get("mock") else 42.68
        return {"code": code, "name": "示例股票", "price": price, "currency": "CNY"}

    @staticmethod
    async def _create_order(params: dict) -> dict:
        await asyncio.sleep(0.01)
        order_id = "ORD" + str(random.randint(100000, 999999))
        return {
            "order_id": order_id,
            "sku": params.get("sku"),
            "quantity": params.get("quantity"),
            "amount": params.get("amount"),
            "status": "created",
        }

    @staticmethod
    async def _calculator(params: dict) -> dict:
        expr = params.get("expression", "")
        if not isinstance(expr, str):
            return {"error": "expression must be a string"}
        try:
            # 仅允许基础四则运算；AST 白名单求值，不执行任意代码（含 DoS 限制）
            if len(expr) > 256:
                return {"error": "expression too long"}
            if not all(c in "0123456789+-*/(). %" for c in expr):
                return {"error": "expression contains illegal chars"}
            tree = ast.parse(expr, mode="eval")
            if sum(1 for _ in ast.walk(tree)) > 64:
                return {"error": "expression too complex"}
            return {"result": ToolExecutor._eval_expr(tree.body)}
        except (ValueError, SyntaxError, ZeroDivisionError, OverflowError) as exc:
            return {"error": str(exc)}

    @staticmethod
    def _eval_expr(node: ast.AST) -> int | float:
        """递归求值白名单 AST 节点；拒绝名称、属性、下标、函数调用等。"""
        unary = {ast.UAdd: operator.pos, ast.USub: operator.neg}
        binary = {
            ast.Add: operator.add, ast.Sub: operator.sub,
            ast.Mult: operator.mul, ast.Div: operator.truediv,
            ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
            ast.Pow: operator.pow,
        }
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
                raise ValueError("only numeric constants are allowed")
            return node.value
        if isinstance(node, ast.UnaryOp) and type(node.op) in unary:
            return unary[type(node.op)](ToolExecutor._eval_expr(node.operand))
        if isinstance(node, ast.BinOp) and type(node.op) in binary:
            left = ToolExecutor._eval_expr(node.left)
            right = ToolExecutor._eval_expr(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("exponent is too large")
            result = binary[type(node.op)](left, right)
            if isinstance(result, complex) or (
                isinstance(result, float) and (math.isnan(result) or math.isinf(result))
            ):
                raise ValueError("result is out of range")
            return result
        raise ValueError("only arithmetic expressions are allowed")

    @staticmethod
    async def _search_docs(params: dict) -> dict:
        await asyncio.sleep(0.01)
        keyword = params.get("keyword", "")
        return {"keyword": keyword, "hits": [{"title": "示例文档", "score": 0.96}]}

    # ---------------- 真实工具：新闻搜索（拉取公开 RSS，非模拟） ----------------
    @staticmethod
    async def _search_news(params: dict) -> dict:
        keyword = str(params.get("keyword", "")).strip()
        limit = int(params.get("limit", 20) or 20)
        results: list[dict] = []
        sources_ok: list[str] = []
        # 固定白名单源且不跟随重定向：RSS 源若被劫持返回 302，也不能把网关带向内网
        from gateway.security.pinned_http import pinned_async_client

        async with pinned_async_client(timeout=8, follow_redirects=False) as client:
            for name, url in _NEWS_FEEDS:  # 固定白名单源，防 SSRF
                try:
                    resp = await client.get(url)
                    if 300 <= resp.status_code < 400:
                        continue
                    resp.raise_for_status()
                    root = SafeET.fromstring(resp.text)
                except Exception:  # 单源失败不影响整体（容错）
                    continue
                for item in root.iter("item"):
                    title = (item.findtext("title") or "").strip()
                    link = (item.findtext("link") or "").strip()
                    if not title:
                        continue
                    if keyword and keyword not in title:
                        continue
                    results.append({
                        "title": title,
                        "link": link,
                        "source": name,
                        "pub_date": (item.findtext("pubDate") or item.findtext("dc:date") or "").strip(),
                    })
                sources_ok.append(name)
        results = results[: max(0, min(limit, 50))]
        return {
            "keyword": keyword,
            "sources_ok": sources_ok,
            "count": len(results),
            "news": results,
        }

    # ---------------- 真实内置工具（v1.4） ----------------
    @staticmethod
    async def _current_time(params: dict) -> dict:
        now = datetime.now().astimezone()
        return {
            "iso": now.isoformat(timespec="seconds"),
            "date": now.strftime("%Y-%m-%d"),
            "time": now.strftime("%H:%M:%S"),
            "timezone": str(now.tzinfo),
            "epoch": int(now.timestamp()),
        }

    @staticmethod
    def _workspace_root() -> Path:
        raw = str(getattr(settings, "personal_workspace_dir", "workspace") or "workspace")
        base = Path(raw)
        if not base.is_absolute():
            base = Path(__file__).resolve().parents[2] / base
        tenant_id = _TOOL_TENANT.get()
        if tenant_id:
            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(tenant_id))[:64] or "tenant"
            root = base / "tenants" / safe
        else:
            root = base
        root.mkdir(parents=True, exist_ok=True)
        return root.resolve()

    @classmethod
    def _workspace_path(cls, rel: str) -> tuple[Path, Path]:
        raw = str(rel or ".").strip() or "."
        root = cls._workspace_root()
        target = (root / raw).resolve()
        if target != root and root not in target.parents:
            raise ValueError("路径越界：只允许访问个人工作区（workspace/）内的文件")
        return root, target

    @staticmethod
    def _contained(root: Path, p: Path) -> Optional[Path]:
        """解析真实路径并确认仍在工作区根目录内（防工作区内符号链接越界）。"""
        try:
            resolved = p.resolve()
        except OSError:
            return None
        if resolved != root and root not in resolved.parents:
            return None
        return resolved

    @staticmethod
    def _rel(root: Path, target: Path) -> str:
        return target.relative_to(root).as_posix() or "."

    @classmethod
    async def _list_files(cls, params: dict) -> dict:
        try:
            root, target = cls._workspace_path(str(params.get("path") or "."))
        except ValueError as exc:
            return {"error": str(exc)}
        if not target.exists():
            return {"error": f"路径不存在：{cls._rel(root, target)}", "root": str(root)}
        limit = max(1, min(int(params.get("limit") or 200), int(getattr(settings, "personal_workspace_max_files", 200))))
        if target.is_file():
            st = target.stat()
            return {"root": str(root), "path": cls._rel(root, target), "entries": [{
                "path": cls._rel(root, target), "type": "file", "size": st.st_size,
            }], "count": 1, "truncated": False}
        entries: list[dict] = []
        for p in sorted(target.iterdir(), key=lambda x: (x.is_file(), x.name.lower())):
            real = cls._contained(root, p)
            if real is None:
                continue
            try:
                st = real.stat()
            except OSError:
                continue
            entries.append({
                "path": cls._rel(root, real),
                "name": p.name,
                "type": "dir" if real.is_dir() else "file",
                "size": None if real.is_dir() else st.st_size,
            })
        return {
            "root": str(root), "path": cls._rel(root, target),
            "count": len(entries), "entries": entries[:limit],
            "truncated": len(entries) > limit,
            "note": "这是个人工作区真实目录；绝对路径不会暴露给模型。",
        }

    @classmethod
    async def _read_text_file(cls, params: dict) -> dict:
        try:
            root, target = cls._workspace_path(str(params.get("path") or ""))
        except ValueError as exc:
            return {"error": str(exc)}
        if not target.exists() or not target.is_file():
            return {"error": f"文件不存在：{cls._rel(root, target)}"}
        if target.stat().st_size > 2_000_000:
            return {"error": "文件超过 2MB，请先在本地裁剪后再读"}
        try:
            text = target.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return {"error": "不是 UTF-8 文本文件；当前只读取文本"}
        max_chars = int(params.get("max_chars") or 20000)
        max_chars = max(1, min(max_chars, int(getattr(settings, "personal_workspace_max_chars", 40000))))
        return {
            "path": cls._rel(root, target),
            "size": target.stat().st_size,
            "chars_total": len(text),
            "truncated": len(text) > max_chars,
            "content": text[:max_chars],
            "note": "内容来自真实工作区文件；不是示例数据。",
        }

    @classmethod
    async def _write_text_file(cls, params: dict) -> dict:
        try:
            root, target = cls._workspace_path(str(params.get("path") or ""))
        except ValueError as exc:
            return {"error": str(exc)}
        content = params.get("content")
        if not isinstance(content, str):
            return {"error": "content 必须是字符串"}
        if len(content) > 500_000:
            return {"error": "单次写入超过 500000 字符，请拆分后再写"}
        target.parent.mkdir(parents=True, exist_ok=True)
        append = bool(params.get("append"))
        mode = "a" if append else "w"
        with target.open(mode, encoding="utf-8") as fh:
            fh.write(content)
        return {
            "path": cls._rel(root, target),
            "bytes_written": len(content.encode("utf-8")),
            "chars_written": len(content),
            "append": append,
            "size": target.stat().st_size,
            "note": "文件已真实写入个人工作区。",
        }

    @classmethod
    async def _search_files(cls, params: dict) -> dict:
        query = str(params.get("query") or "").strip()
        if not query:
            return {"error": "query 不能为空"}
        try:
            root, base = cls._workspace_path(str(params.get("path") or "."))
        except ValueError as exc:
            return {"error": str(exc)}
        if not base.exists():
            return {"error": f"路径不存在：{cls._rel(root, base)}"}
        limit = max(1, min(int(params.get("limit") or 20), 100))
        max_scan = int(getattr(settings, "personal_workspace_max_files", 200))
        matches: list[dict] = []
        scanned = 0
        truncated = False
        candidates = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file())
        for p in candidates:
            if scanned >= max_scan:
                truncated = True
                break
            real = cls._contained(root, p)
            if real is None:
                continue
            if any(part.startswith(".") for part in real.relative_to(root).parts):
                continue
            try:
                if real.stat().st_size > 1_000_000:
                    continue
                lines = real.read_text(encoding="utf-8").splitlines()
            except (UnicodeDecodeError, OSError):
                continue
            scanned += 1
            for no, line in enumerate(lines, 1):
                if query.casefold() in line.casefold():
                    matches.append({
                        "path": cls._rel(root, real),
                        "line": no,
                        "snippet": line.strip()[:240],
                    })
                    if len(matches) >= limit:
                        truncated = True
                        break
            if len(matches) >= limit:
                break
        return {
            "query": query, "root": str(root),
            "scanned_files": scanned, "count": len(matches),
            "matches": matches, "truncated": truncated,
        }


executor = ToolExecutor()


async def execute_tool(name: str, params: dict, tenant_id: str = "") -> dict:
    token = _TOOL_TENANT.set(str(tenant_id or ""))
    try:
        return await executor.execute(name, params)
    finally:
        _TOOL_TENANT.reset(token)


async def preview_tool_change(
    name: str, action: str, params: dict, tenant_id: str = ""
) -> Optional[dict]:
    """为审批卡生成真实 before/after 预览；无法确认时返回 None（不伪造 diff）。

    目前本地 write_text_file 能从工作区现有文件真实计算 unified diff；
    其他工具/外部 MCP 若没有预览接口，前端只能显示真实参数并标注“无变更预览”。
    """
    if name != "write_text_file":
        return None
    token = _TOOL_TENANT.set(str(tenant_id or ""))
    try:
        return _preview_tool_change_impl(action, params)
    finally:
        _TOOL_TENANT.reset(token)


def _preview_tool_change_impl(action: str, params: dict) -> Optional[dict]:
    try:
        content = params.get("content")
        if not isinstance(content, str):
            return {"available": False, "reason": "content 参数缺失或不是字符串，无法生成 diff"}
        root, target = ToolExecutor._workspace_path(str(params.get("path") or ""))
        old = ""
        if target.exists() and target.is_file():
            if target.stat().st_size > 1_000_000:
                return {"available": False, "reason": "目标文件超过 1MB，未生成 diff"}
            old = target.read_text(encoding="utf-8")
        new = (old + content) if params.get("append") else content
        diff_lines = list(difflib.unified_diff(
            old.splitlines(), new.splitlines(),
            fromfile="before/" + ToolExecutor._rel(root, target),
            tofile="after/" + ToolExecutor._rel(root, target),
            lineterm="", n=3,
        ))
        max_lines = 300
        diff_text = "\n".join(diff_lines[:max_lines])
        return {
            "available": True,
            "path": ToolExecutor._rel(root, target),
            "append": bool(params.get("append")),
            "old_lines": len(old.splitlines()),
            "new_lines": len(new.splitlines()),
            "truncated": len(diff_lines) > max_lines or len(diff_text) > 12000,
            "diff": diff_text[:12000],
            "note": "以上来自当前工作区文件与本次待写入内容的真实 diff。",
        }
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": f"无法生成真实 diff：{exc}"}


if __name__ == "__main__":  # pragma: no cover
    asyncio.run(execute_tool("calculator", {"expression": "1+2*3"}))
