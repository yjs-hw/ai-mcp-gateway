"""A2A v1.0.0 任务状态机（纯常量 + 迁移表，无副作用）。"""

# 8 个状态常量（A2A 协议原生命名）
SUBMITTED = "submitted"
WORKING = "working"
INPUT_REQUIRED = "input_required"
AUTH_REQUIRED = "auth_required"
COMPLETED = "completed"
FAILED = "failed"
CANCELED = "canceled"
REJECTED = "rejected"

# 合法迁移表
# 注：authorize_task(approved=False) 的显式契约是 auth_required->rejected，
# 故在 A2A 原表基础上把 rejected 也列为 auth_required 的合法出边（人类拒绝授权）。
TRANSITIONS: dict[str, set[str]] = {
    SUBMITTED: {WORKING, REJECTED, CANCELED},
    WORKING: {COMPLETED, FAILED, INPUT_REQUIRED, AUTH_REQUIRED, CANCELED},
    INPUT_REQUIRED: {WORKING, CANCELED, REJECTED},
    AUTH_REQUIRED: {WORKING, FAILED, CANCELED, REJECTED},
    COMPLETED: set(),
    FAILED: set(),
    CANCELED: set(),
    REJECTED: set(),
}

# 终态集合
TERMINAL_STATES: set[str] = {COMPLETED, FAILED, CANCELED, REJECTED}


def can_transition(frm: str, to: str) -> bool:
    """判断 frm -> to 是否合法。未知状态一律返回 False。"""
    if frm not in TRANSITIONS:
        return False
    return to in TRANSITIONS[frm]


def is_terminal(state: str) -> bool:
    return state in TERMINAL_STATES
