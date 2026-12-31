"""目标群体模式：一键预设面向不同规模/合规场景的功能分配。

六个模式（v1.3）：
- solo        个人开发者 / 学生 / 独立研究者
- micro       小微团队 / 创业工作室
- smb         中小企业（综合默认）
- classified  涉密 / 强合规单位
- platform    平台 / 渠道运营商
- campus      高校 / 教学科研

设计原则：模式不是简单的“功能开关”，而是把「安全默认值 + 成本护栏 +
合规强度 + 运维复杂度」按目标群体的现实能力做合理配比；所有模式仍共享
同一套网关核心与 AI 原生能力（协议兼容、MCP 治理、Agent 执行环、语义缓存、
路由解释），只在默认开关与推荐配置上做差异。
"""
from __future__ import annotations

import json
import uuid
from typing import Optional

from sqlalchemy.orm import Session

from gateway.config import settings
from gateway.models import AuditLog, ProfileSnapshot, SystemSetting

PROFILE_KEY = "target_profile"
PROFILE_RUNTIME_KEY = "profile_runtime_snapshot"
_runtime_version: str = ""
_last_runtime_sync: float = 0.0

# 可展示的 AI 原生/治理能力（key -> 中文名）
FEATURES: list[tuple[str, str]] = [
    ("multi_protocol", "OpenAI Responses + Anthropic Messages 多协议"),
    ("mcp_governance", "MCP 工具注册 / 授权 / 人工确认"),
    ("agent_loop", "内置 Agent 执行环（自动工具循环）"),
    ("tool_recommend", "语义工具推荐"),
    ("semantic_cache", "语义缓存（省钱）"),
    ("smart_routing", "五维智能路由 + 级联升配"),
    ("cost_guard", "请求级 max_cost 成本护栏"),
    ("model_aliases", "模型别名与严格解析"),
    ("quotas", "租户 token 配额"),
    ("rbac", "RBAC / 审计员只读"),
    ("audit_chain", "防篡改审计哈希链"),
    ("approvals", "高风险人工确认"),
    ("classified", "涉密模式 / 禁外联"),
    ("dual_control", "双人复核"),
    ("oauth", "MCP OAuth 2.0 短期令牌"),
    ("key_rotation", "主密钥轮换 / 租户 Key 轮换"),
    ("tls", "一键 HTTPS"),
    ("health_probe", "主动健康探测"),
    ("otel", "OTel GenAI span"),
    ("feedback", "反馈 → 路由自学习"),
]

_FEATURE_ATTR: dict[str, Optional[str]] = {
    "multi_protocol": "protocol_compat_enabled",
    "mcp_governance": "tool_governance_enabled",
    "agent_loop": "agent_loop_enabled",
    "tool_recommend": "tool_recommend_enabled",
    "semantic_cache": "semantic_cache_enabled",
    "smart_routing": "routing_auto_enabled",
    "cost_guard": "max_cost_guard_enabled",
    "quotas": "quota_enforced",
    "audit_chain": "security_audit_chain_enabled",
    "classified": "classified_mode",
    "dual_control": "classified_dual_control",
    "oauth": "oauth_enabled",
    "health_probe": "health_probe_enabled",
    "otel": "otel_genai_enabled",
    "feedback": "feedback_enabled",
    # 始终可用的基础能力
    "model_aliases": None,
    "rbac": None,
    "key_rotation": None,
    "tls": None,
    "approvals": None,
}

_BASE_DEFAULTS: dict = {
    "edition": "both",
    "protocol_compat_enabled": True,
    "tool_governance_enabled": True,
    "agent_loop_enabled": True,
    "tool_recommend_enabled": True,
    "feedback_enabled": True,
    "cache_enabled": True,
    "semantic_cache_enabled": True,
    "routing_auto_enabled": True,
    "cascade_enabled": True,
    "quota_enforced": True,
    "session_budget_enabled": True,
    "max_cost_guard_enabled": True,
    "strict_model_resolution": True,
    "prompt_inject_enabled": True,
    "prompt_inject_policy": "block",
    "policy_injection_strict": True,
    "desensitize_enabled": True,
    "security_bidirectional_enabled": True,
    "security_output_policy_enabled": True,
    "security_tool_monitor_enabled": True,
    "security_audit_chain_enabled": True,
    "stream_include_usage": True,
    "stream_usage_estimate": True,
    "stream_fallback_enabled": True,
    "oauth_enabled": True,
    "otel_genai_enabled": True,
    "health_probe_enabled": False,
    "classified_mode": False,
    "classified_block_external": True,
    "classified_dual_control": True,
    "classified_cache_floor": "secret",
}


def _d(**overrides) -> dict:
    out = dict(_BASE_DEFAULTS)
    out.update(overrides)
    return out


PROFILES: dict[str, dict] = {
    "solo": {
        "name": "个人开发者",
        "icon": "🧑‍💻",
        "audience": "独立开发者、学生、个人研究者",
        "tagline": "零门槛、低预算、本地优先",
        "guidance": "保留完整 AI 能力，但关闭配额硬拦截、主动探测等运营负担；适合一台电脑跑通多模型 + Agent 工具调用。",
        "defaults": _d(
            edition="both",
            quota_enforced=False,
            health_probe_enabled=False,
            otel_genai_enabled=True,
        ),
        "optional": ["health_probe", "tls"],
        "highlights": [
            "双协议 + 模型别名，一套 Key 用多家模型",
            "语义缓存 + max_cost 护栏，个人钱包可控",
            "Agent 执行环 + 语义工具推荐，开箱即用",
        ],
    },
    "micro": {
        "name": "小微团队",
        "icon": "🚀",
        "audience": "2–10 人创业团队、工作室、个体商户",
        "tagline": "成本优先、轻量治理",
        "guidance": "开启配额、预算与成本护栏；保留审批与审计；不启用主动探测，避免额外费用；适合没有专职运维的团队。",
        "defaults": _d(
            quota_enforced=True,
            health_probe_enabled=False,
            otel_genai_enabled=True,
        ),
        "optional": ["health_probe", "tls"],
        "highlights": [
            "多租户配额 + max_cost + 会话预算，防超支",
            "工具级授权 + 人工确认，覆盖高风险写操作",
            "审计与成本归因，月底可直接出账",
        ],
    },
    "smb": {
        "name": "中小企业",
        "icon": "🏢",
        "audience": "11–200 人企业、需要多部门/多应用治理",
        "tagline": "治理与 AI 效率平衡（默认）",
        "guidance": "完整能力默认开启：RBAC、审计链、OAuth、成本归因、审计导出；健康探测可选开启。",
        "defaults": _d(),
        "optional": ["health_probe", "tls"],
        "highlights": [
            "多租户 + 应用权限 + RBAC，部门可隔离",
            "MCP 工具治理 + 双人复核，满足内控",
            "OTel / 审计链 / 成本归因，可直接接入企业 APM",
        ],
    },
    "classified": {
        "name": "涉密 / 强合规单位",
        "icon": "🛡️",
        "audience": "党政、军工、金融、医疗等涉密或强监管场景",
        "tagline": "默认禁外联、双人复核、最小留痕",
        "guidance": "开启涉密模式与禁外联；关闭响应/语义缓存与 OTel 外发；严格注入拦截、双人复核、审计链；仅允许内网/本地上游。",
        "defaults": _d(
            classified_mode=True,
            classified_block_external=True,
            classified_dual_control=True,
            classified_cache_floor="secret",
            cache_enabled=False,
            semantic_cache_enabled=False,
            otel_genai_enabled=False,
            health_probe_enabled=False,
            policy_injection_strict=True,
            prompt_inject_policy="block",
            edition="both",
        ),
        "optional": ["tls"],
        "highlights": [
            "涉密模式 + 禁外联，数据不出域",
            "双人复核 + 审计哈希链，操作可追溯",
            "高密级禁缓存、关闭 OTel，减少侧信道",
        ],
    },
    "platform": {
        "name": "平台 / 渠道运营商",
        "icon": "🧩",
        "audience": "MSP、模型分销、内部 AI 平台团队",
        "tagline": "多租户运营、可观测、健康自愈",
        "guidance": "完整治理之外开启主动健康探测与开放 OAuth；配合租户配额、Key 轮换、模型别名做规模化运营。",
        "defaults": _d(
            health_probe_enabled=True,
            otel_genai_enabled=True,
        ),
        "optional": ["tls"],
        "highlights": [
            "多租户 + 配额 + 计费报表，支持对外分发",
            "主动健康探测 + 熔断恢复，降低运维值守",
            "模型别名 + 协议兼容，客户零改造接入",
        ],
    },
    "campus": {
        "name": "高校 / 教学科研",
        "icon": "🎓",
        "audience": "高校实验室、课程实训、科研小组",
        "tagline": "教学友好、低成本、强安全基线",
        "guidance": "低成本优先：保留安全检测与预算控制、关闭主动探测；Agent 执行环与工具推荐适合教学演示；可搭配演示上游零 Key 体验。",
        "defaults": _d(
            quota_enforced=True,
            health_probe_enabled=False,
            otel_genai_enabled=True,
            edition="both",
        ),
        "optional": ["health_probe", "tls"],
        "highlights": [
            "演示上游 + 场景模板，课堂零成本开箱",
            "安全检测 + 预算熔断，避免学生误用超支",
            "Agent 执行环 / MCP 工具治理，贴合课程实验",
        ],
    },
}

DEFAULT_PROFILE = "smb"


def _get_setting(db: Session, key: str) -> Optional[str]:
    row = db.get(SystemSetting, key)
    return row.value if row else None


def active_profile_code(db: Session | None = None) -> str:
    if db is not None:
        stored = _get_setting(db, PROFILE_KEY)
        if stored in PROFILES:
            return stored
    env_value = (getattr(settings, "target_profile", "") or "").strip()
    return env_value if env_value in PROFILES else DEFAULT_PROFILE


def _feature_state(code: str, feature: str) -> str:
    prof = PROFILES[code]
    if feature in prof.get("optional", []):
        return "optional"
    if feature == "dual_control":
        # 双人复核只在涉密模式语境下生效；普通模式不展示为开启
        return "on" if prof["defaults"].get("classified_mode") else "off"
    attr = _FEATURE_ATTR.get(feature)
    if attr is None:
        return "on"
    return "on" if prof["defaults"].get(attr, False) else "off"


def profile_payload(code: str, db: Session | None = None) -> dict:
    prof = PROFILES[code]
    return {
        "code": code,
        "name": prof["name"],
        "icon": prof["icon"],
        "audience": prof["audience"],
        "tagline": prof["tagline"],
        "guidance": prof["guidance"],
        "highlights": prof["highlights"],
        "defaults": prof["defaults"],
        "features": {
            key: {"label": label, "state": _feature_state(code, key)}
            for key, label in FEATURES
        },
        "active": code == active_profile_code(db) if db is not None else False,
    }


def list_profiles(db: Session | None = None) -> list[dict]:
    return [profile_payload(code, db) for code in PROFILES]


def feature_matrix() -> dict:
    """行=能力，列=模式，值=on/optional/off（供前端/文档渲染）。"""
    codes = list(PROFILES)
    rows = []
    for key, label in FEATURES:
        rows.append({
            "feature": key, "label": label,
            "states": {code: _feature_state(code, key) for code in codes},
        })
    return {"profiles": codes, "names": {c: PROFILES[c]["name"] for c in codes}, "rows": rows}


def _persist_runtime_snapshot(db: Session, code: str, snapshot: dict, version: str) -> None:
    """把生效中的运行时设置快照写入共享库，供其它 worker 拉取。"""
    row = db.get(SystemSetting, PROFILE_RUNTIME_KEY)
    payload = json.dumps(
        {"version": version, "code": code, "settings": snapshot},
        ensure_ascii=False,
    )
    if row is None:
        db.add(SystemSetting(key=PROFILE_RUNTIME_KEY, value=payload))
    else:
        row.value = payload


def refresh_runtime_settings(db: Optional[Session] = None, force: bool = False) -> bool:
    """多 worker 配置同步：读取共享库中的最新模式快照并应用到本进程 settings。

    默认 1 秒节流，可在启动、中间件或管理操作后调用；无快照/版本未变化时零成本。
    """
    global _runtime_version, _last_runtime_sync
    import time as _time

    now = _time.monotonic()
    if not force and now - _last_runtime_sync < 1.0:
        return False
    owned = db is None
    if owned:
        from gateway.database import SessionLocal

        db = SessionLocal()
    try:
        row = db.get(SystemSetting, PROFILE_RUNTIME_KEY)
        if row is None or not row.value:
            return False
        try:
            data = json.loads(row.value)
        except Exception:  # noqa: BLE001
            return False
        version = str(data.get("version") or "")
        if not version or version == _runtime_version:
            return False
        snapshot = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        for key, value in snapshot.items():
            if hasattr(settings, key):
                setattr(settings, key, value)
        code = str(data.get("code") or "")
        if code in PROFILES:
            settings.target_profile = code
        _runtime_version = version
        _last_runtime_sync = now
        return True
    finally:
        _last_runtime_sync = now
        if owned:
            db.close()


def _get_runtime_version_from_db(db: Optional[Session]) -> str:
    if db is None:
        return ""
    try:
        row = db.get(SystemSetting, PROFILE_RUNTIME_KEY)
        if row and row.value:
            return str(json.loads(row.value).get("version") or "")
    except Exception:  # noqa: BLE001
        pass
    return ""


def _apply_settings(code: str) -> dict:
    defaults = PROFILES[code]["defaults"]
    before = {}
    for key, value in defaults.items():
        if hasattr(settings, key):
            before[key] = getattr(settings, key)
            setattr(settings, key, value)
    return {"applied": defaults, "before": before}


def _snapshot_keys(code: str) -> list[str]:
    """模式会改、且运行时真实存在的设置键。"""
    return [k for k in PROFILES[code]["defaults"] if hasattr(settings, k)]


def _settings_snapshot(keys: list[str]) -> dict:
    return {k: getattr(settings, k) for k in keys if hasattr(settings, k)}


def _diff_settings(before: dict, after: dict) -> list[dict]:
    return [
        {"key": k, "before": before[k], "after": after.get(k)}
        for k in before if before.get(k) != after.get(k)
    ]


def _profile_name(code: str) -> str:
    return PROFILES.get(code, {}).get("name", code or "未知")


def apply_profile(
    db: Session,
    code: str,
    actor: str = "",
    write_audit: bool = True,
) -> dict:
    """应用一个目标群体模式：写运行时设置 + 持久化 + 同步涉密模式 + 记录回滚快照。"""
    from gateway import classified

    if code not in PROFILES:
        raise ValueError(f"未知模式: {code}")
    before_code = active_profile_code(db)
    keys = _snapshot_keys(code)
    before_settings = _settings_snapshot(keys)
    before_classified: Optional[bool] = None
    try:
        before_classified = bool(classified.is_enabled(db))
    except Exception:  # noqa: BLE001
        pass
    _apply_settings(code)
    settings.target_profile = code

    # 涉密模式开关落库（只有在值变化时写，避免每次启动清空缓存）
    want_classified = bool(PROFILES[code]["defaults"].get("classified_mode", False))
    try:
        current_classified = classified.is_enabled(db)
        if current_classified != want_classified:
            classified.set_enabled(db, want_classified)
    except Exception:  # noqa: BLE001
        pass

    after_settings = _settings_snapshot(keys)
    after_classified: Optional[bool] = None
    try:
        after_classified = bool(classified.is_enabled(db))
    except Exception:  # noqa: BLE001
        pass
    rollback_id = "pr-" + uuid.uuid4().hex[:16]

    row = db.get(SystemSetting, PROFILE_KEY)
    if row is None:
        db.add(SystemSetting(key=PROFILE_KEY, value=code))
    else:
        row.value = code
    try:
        _persist_runtime_snapshot(db, code, after_settings, rollback_id)
        db.add(ProfileSnapshot(
            rollback_id=rollback_id,
            action="apply",
            from_profile=before_code,
            to_profile=code,
            before_settings=json.dumps(before_settings, ensure_ascii=False),
            after_settings=json.dumps(after_settings, ensure_ascii=False),
            classified_before=before_classified,
            classified_after=after_classified,
            operator=(actor or "")[:64],
        ))
        if write_audit:
            db.add(AuditLog(
                request_id="profile-" + code,
                path="/admin/profile/apply", method="POST",
                status_code=200, tool_name="profile", tool_action=code,
                decision="allow", operator=actor or "",
                error_message=f"{before_code} -> {code}",
            ))
        db.commit()
    except Exception:
        # 快照/审计写不进去时不假装“已应用”：回滚 DB 与内存设置后报错。
        db.rollback()
        for k, v in before_settings.items():
            setattr(settings, k, v)
        settings.target_profile = before_code
        _runtime_version_restore = _get_runtime_version_from_db(db)
        globals()["_runtime_version"] = _runtime_version_restore
        if before_classified is not None:
            try:
                classified.set_enabled(db, before_classified)
            except Exception:  # noqa: BLE001
                pass
        raise

    globals()["_runtime_version"] = rollback_id
    globals()["_last_runtime_sync"] = __import__("time").monotonic()
    return {
        "profile": profile_payload(code, db),
        "previous": before_code,
        "applied_defaults": PROFILES[code]["defaults"],
        "changes": _diff_settings(before_settings, after_settings),
        "rollback_id": rollback_id,
        "note": "模式已应用并持久化，已记录回滚快照；不修改 ToolPolicy、租户自定义规则与模型通道。",
    }


def apply_profile_on_startup(db: Session) -> Optional[dict]:
    """启动时同步上次保存/环境指定的模式到运行时设置。"""
    import os

    stored = _get_setting(db, PROFILE_KEY)
    code = stored if stored in PROFILES else None
    if code is None:
        env_value = os.environ.get("GATEWAY_PROFILE", "").strip()
        code = env_value if env_value in PROFILES else None
    if code is None:
        return None
    _apply_settings(code)
    return {"profile": code}


def preview_profile(code: str, db: Optional[Session] = None) -> dict:
    """模式应用前的影响预览（只读：不写 settings、不写 DB、不触碰 ToolPolicy）。"""
    if code not in PROFILES:
        raise ValueError(f"未知模式: {code}")
    target = PROFILES[code]["defaults"]
    changes = []
    for key, value in target.items():
        if hasattr(settings, key):
            before = getattr(settings, key)
            if before != value:
                changes.append({"key": key, "before": before, "after": value})
    return {
        "current": active_profile_code(db),
        "target": code,
        "target_name": PROFILES[code]["name"],
        "changes": changes,
        "change_count": len(changes),
        "note": "仅预览运行时默认设置变化；不修改 ToolPolicy、不覆盖租户自定义规则。",
    }


def profile_history(db: Session, limit: int = 20) -> list[dict]:
    """最近的模式应用/回滚记录（倒序）；每条携带当时的运行时前后值。"""
    limit = max(1, min(int(limit or 20), 100))
    rows = (
        db.query(ProfileSnapshot)
        .order_by(ProfileSnapshot.created_at.desc(), ProfileSnapshot.id.desc())
        .limit(limit)
        .all()
    )
    items = []
    for r in rows:
        try:
            before = json.loads(r.before_settings or "{}")
        except Exception:  # noqa: BLE001
            before = {}
        try:
            after = json.loads(r.after_settings or "{}")
        except Exception:  # noqa: BLE001
            after = {}
        changes = _diff_settings(before, after)
        items.append({
            "rollback_id": r.rollback_id,
            "action": r.action,
            "from_profile": r.from_profile,
            "from_name": _profile_name(r.from_profile),
            "to_profile": r.to_profile,
            "to_name": _profile_name(r.to_profile),
            "operator": r.operator or "",
            "time": (r.created_at.isoformat() + "Z") if r.created_at else "",
            "change_count": len(changes),
            "changes": changes,
            "source_rollback_id": r.source_rollback_id or None,
        })
    return items


def rollback_profile(db: Session, rollback_id: str, actor: str = "") -> dict:
    """恢复到指定快照应用前的运行时默认值；回滚本身也追加快照与审计。"""
    from gateway import classified

    snap = (
        db.query(ProfileSnapshot)
        .filter(ProfileSnapshot.rollback_id == rollback_id)
        .first()
    )
    if snap is None:
        raise ValueError("回滚记录不存在")
    try:
        target_settings = json.loads(snap.before_settings or "{}")
    except Exception as exc:  # noqa: BLE001
        raise ValueError("回滚快照损坏，无法恢复") from exc

    current_code = active_profile_code(db)
    target_code = snap.from_profile if snap.from_profile in PROFILES else current_code
    keys = [k for k in target_settings if hasattr(settings, k)]
    current_settings = _settings_snapshot(keys)
    current_classified: Optional[bool] = None
    try:
        current_classified = bool(classified.is_enabled(db))
    except Exception:  # noqa: BLE001
        pass

    for k in keys:
        setattr(settings, k, target_settings[k])
    settings.target_profile = target_code
    if snap.classified_before is not None:
        try:
            if classified.is_enabled(db) != bool(snap.classified_before):
                classified.set_enabled(db, bool(snap.classified_before))
        except Exception:  # noqa: BLE001
            pass

    row = db.get(SystemSetting, PROFILE_KEY)
    if row is None:
        db.add(SystemSetting(key=PROFILE_KEY, value=target_code))
    else:
        row.value = target_code

    new_id = "pr-" + uuid.uuid4().hex[:16]
    restored_settings = _settings_snapshot(keys)
    restored_classified: Optional[bool] = None
    try:
        restored_classified = bool(classified.is_enabled(db))
    except Exception:  # noqa: BLE001
        pass
    try:
        _persist_runtime_snapshot(db, target_code, restored_settings, new_id)
        db.add(ProfileSnapshot(
            rollback_id=new_id,
            action="rollback",
            from_profile=current_code,
            to_profile=target_code,
            before_settings=json.dumps(current_settings, ensure_ascii=False),
            after_settings=json.dumps(restored_settings, ensure_ascii=False),
            classified_before=current_classified,
            classified_after=restored_classified,
            source_rollback_id=snap.rollback_id,
            operator=(actor or "")[:64],
        ))
        db.add(AuditLog(
            request_id=new_id[:32],
            path=f"/admin/profile/rollback/{snap.rollback_id}", method="POST",
            status_code=200, tool_name="profile", tool_action="rollback",
            decision="allow", operator=actor or "",
            error_message=f"{current_code} -> {target_code}; restore snapshot {snap.rollback_id}",
        ))
        db.commit()
    except Exception:
        db.rollback()
        for k, v in current_settings.items():
            setattr(settings, k, v)
        settings.target_profile = current_code
        globals()["_runtime_version"] = _get_runtime_version_from_db(db)
        if current_classified is not None:
            try:
                classified.set_enabled(db, current_classified)
            except Exception:  # noqa: BLE001
                pass
        raise

    globals()["_runtime_version"] = new_id
    globals()["_last_runtime_sync"] = __import__("time").monotonic()
    return {
        "ok": True,
        "restored": True,
        "from_profile": current_code,
        "to_profile": target_code,
        "profile": profile_payload(target_code, db),
        "restored_changes": _diff_settings(current_settings, restored_settings),
        "previous_rollback_id": snap.rollback_id,
        "rollback_id": new_id,
        "note": "已恢复该次操作前的运行时默认值；回滚本身也写入历史与审计，可再次回滚。不修改 ToolPolicy 与租户自定义规则。",
    }


def recommend_profile(answers: dict) -> dict:
    """根据问卷式回答给出推荐模式（用于管理模式选择向导）。"""
    answers = answers or {}
    classified = bool(answers.get("classified") or answers.get("compliance") == "strict")
    education = bool(answers.get("education"))
    platform = bool(answers.get("platform"))
    team = str(answers.get("team_size") or "").strip().lower()
    solo = bool(answers.get("solo")) or team in ("1", "one", "individual", "personal")
    if classified:
        code, reason = "classified", "涉及涉密/强合规数据，优先禁外联、双人复核与最小留痕"
    elif platform:
        code, reason = "platform", "需要多租户运营与健康探测，适合平台/渠道形态"
    elif education:
        code, reason = "campus", "教学科研场景优先低成本、安全基线与演示上游"
    elif solo:
        code, reason = "solo", "个人/独立开发，优先零门槛与低预算"
    elif team in ("2-10", "2~10", "micro", "small", "startup"):
        code, reason = "micro", "小团队无专职运维，优先成本护栏与轻量治理"
    else:
        code, reason = "smb", "需要多租户、RBAC 与完整审计，选择中小企业模式"
    return {
        "recommended": code,
        "name": PROFILES[code]["name"],
        "reason": reason,
        "profile": profile_payload(code),
    }
