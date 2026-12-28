"""任务意图预判与级联升配自动化路由。

打破传统静态场景调度限制：
1. 复杂度自动化预判：通过轻量特征（Token 长度、代码标识、结构化输出
   要求）自动判定任务难易，简单任务路由至低成本轻量模型，复杂任务
   路由至大参数旗舰模型，实现"因材施教"的精准模型匹配。
2. 级联升配：当轻量模型发生超时、报错或结构化解析失败时，网关在
   用户无感知的情况下自动将请求升级至旗舰级模型重新处理，保障结果
   精准度，同时控制成本。
"""
import re

from gateway.config import settings

_CODE_HINT = re.compile(
    r"```|def\s+\w+\s*\(|import\s+\w+|SELECT\s+.+\s+FROM|class\s+\w+|"
    r"function\s+\w+\s*\(|\{\s*\"|\[\s*\"|=>|->",
    re.IGNORECASE,
)
_STRUCTURE_HINT = re.compile(
    r"json|结构化|表格|列出|总结为|输出格式|格式化为|markdown|代码",
    re.IGNORECASE,
)
# 技术类任务特征：API/协议/算法/脚本/配置等，简单日常指令不含此类词
_TECH_HINT = re.compile(
    # 短英文词用字母边界，避免 good morning / capital 之类普通词被误判为技术任务；
    # 中文紧邻英文（如“这个API问题”）仍然可以命中。
    r"(?<![A-Za-z])api(?![A-Za-z])|接口|实现|方案|协议|算法|原理|伪代码|脚本|中间件|压测|模板|数据库|"
    r"er\s*图|时序图|流程图|完整|详细|解析|改写|统计|正则|消息队列|状态机|"
    r"bash|(?<![A-Za-z])awk(?![A-Za-z])|nginx|dockerfile|makefile|websocket|"
    r"(?<![A-Za-z])raft(?![A-Za-z])|base64|jwt|k8s|flask|"
    r"vue|pandas|matplotlib|python|单元测试|redis|docker|"
    r"(?<![A-Za-z])go(?![A-Za-z])|分析|复杂度|"
    r"sql|ddl|建表|索引|外键|并发|死锁|负载均衡|限流|鉴权|爬虫|重构|深度",
    re.IGNORECASE,
)


def classify_task(payload: dict) -> str:
    """判定任务复杂度：simple / complex。

    特征：
    - 文本长度（Token 近似：中文字符 ≈ 1 token，英文字符 ≈ 0.3 token）
    - 是否包含代码标识（```、def、import、SQL、函数定义等）
    - 是否要求结构化输出（JSON、表格、代码等）
    - 是否包含技术类任务特征词（API、协议、脚本、算法、配置等）
    """
    messages = payload.get("messages") or []
    prompt = payload.get("prompt") or ""
    text = ""
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            text += content + "\n"
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "text":
                    text += str(part.get("text", "")) + "\n"
    text += str(prompt)

    if not text.strip():
        return "simple"

    est_tokens = len(text) * 0.8  # 中文为主场景的近似估计
    has_code = bool(_CODE_HINT.search(text))
    has_structure = bool(_STRUCTURE_HINT.search(text))
    has_tech = bool(_TECH_HINT.search(text))

    # 复杂任务：长文本 或 含代码 或 要求结构化输出 或 技术类任务
    if est_tokens > 120 or has_code or has_structure or has_tech:
        return "complex"
    return "simple"


def _cost(channel) -> float:
    return float(getattr(channel, "cost_input", 0) or 0) + float(
        getattr(channel, "cost_output", 0) or 0
    )


def _precision(channel) -> float:
    return float(getattr(channel, "precision_score", 0) or 0)


def select_for_task(channels: list, task: str):
    """按任务复杂度选通道：简单 -> 低成本；复杂 -> 高精度旗舰。"""
    if not channels:
        return None
    if len(channels) == 1:
        return channels[0]
    if task == "simple":
        return min(channels, key=lambda c: (_cost(c), -_precision(c)))
    return max(channels, key=lambda c: (_precision(c), -_cost(c)))


def parse_failed(data) -> bool:
    """判断轻量模型响应是否结构化解析失败（触发级联升配）。

    注意：归一化响应遵循 OpenAI 形状，正文在 choices[0].message.content，
    工具调用在 choices[0].message.tool_calls；不能只查顶层 content，
    否则每个成功响应都会被误判为失败、触发一次多余的旗舰模型调用。
    """
    if not isinstance(data, dict):
        return True
    if data.get("error"):
        return True

    choices = data.get("choices")
    if isinstance(choices, list) and choices:
        message = (choices[0] or {}).get("message") or {}
        content = message.get("content")
        if isinstance(content, str) and content.strip():
            return False
        if message.get("tool_calls"):
            return False
        if isinstance(content, list) and content:
            return False
        return True

    # 非 Chat 形状的归一化响应（例如部分厂商顶层 content）
    content = data.get("content")
    if isinstance(content, str):
        return not content.strip()
    return content is None


def cascade_supported() -> bool:
    return settings.cascade_enabled


if __name__ == "__main__":  # pragma: no cover
    assert classify_task({"messages": [{"role": "user", "content": "你好"}]}) == "simple"
    assert classify_task(
        {"messages": [{"role": "user", "content": "用 Python 写一个冒泡排序：\ndef bubble_sort(arr):\n    pass"}]}
    ) == "complex"
    print("router self-check OK")
