# 0.1.0-alpha 质量基线与发布检查记录

- 日期：2026-12-28
- 范围：`main` 分支（公开预览初始提交及质量记录）及其 `v0.1.0-alpha` 干净克隆
- 本地环境：Windows；Python 3.13.9（主环境）与 Python 3.12.10（额外验证）
- 结论：**alpha 可供公开评审与本地试用，不等同于生产验证或独立安全审计**

## 实测结果

| 检查 | 命令 | 结果 |
|---|---|---|
| 全量测试（3.13.9） | `python -m pytest -q` | **200 passed** |
| 全量测试（3.12.10） | `python -m pytest -q` | **200 passed** |
| 覆盖率 | `python -m pytest -q --cov=gateway --cov-report=term-missing` | 总覆盖率 **71.99%**（`fail_under=70` 通过） |
| Ruff | `python -m ruff check gateway tests scripts` | **通过**（规则 E4/E7/E9/F/B，忽略 FastAPI 必需的 B008） |
| Bandit | `python -m bandit -c pyproject.toml -q -r gateway -ll` | **中/高危 0**；低危 77 条（多数为有意捕获并忽略异常的 B110/B112 等，保留跟踪） |
| 依赖漏洞 | `python -m pip_audit -r requirements.txt --progress-spinner off` | **No known vulnerabilities found** |
| 离线冒烟 | `python scripts/smoke_check.py` | **通过**：health、版本、静态页、五步就绪、个人空间、工具与 `/v1/models` |
| 发布门禁 | `python scripts/check_release.py` | **通过**：207 个受跟踪文件；索引/当前分支历史无禁止路径；文本文件均为 UTF-8 |
| 干净克隆验证 | 从 `main` 单分支克隆后重跑上述测试、冒烟、Ruff、Bandit、pip-audit、发布门禁 | **全部通过**；克隆中不存在密钥、数据库、论文与私有签发工具 |
| Python 3.10–3.13 | GitHub Actions 矩阵（Linux） | **全部通过**：3.10、3.11、3.12、3.13 各 200 passed；本地 Windows 直接验证了 3.12/3.13 |
| GitHub Actions CI | run `52237395129`（提交 `3e58d95`） | **5 个 job 全部 success**：`lint, security, coverage, smoke` + 4 个 Python 版本测试。首轮 Python 3.10 失败系 `coverage==7.18.1` 要求 Python ≥3.11，已回退到兼容的 `coverage==7.16.2` 后复跑通过 |

## 本次发现并修复的问题

1. **脚本编码损坏**：7 个已跟踪文件的工作区版本不是合法 UTF-8（`.gitignore`、`requirements.txt`、`start.sh`、`启动网关.sh`、`启动网关.bat`、`打包分发.sh`、`打包分发.bat`；另有未跟踪的运行日志 `启动日志.txt`）；这些文件在 HEAD 中的原始版本合法。已恢复为合法 UTF-8，并修复被吞掉的 `set -e`/`set -u`；`.sh` 统一 LF、`.bat` 统一 CRLF，加入 `.gitattributes` 与 `.editorconfig`。
2. **静态安全告警**：Bandit 基线有 2 个高危（两处非安全用途 MD5）、4 个中危（`eval` 计算器、RSS XML 解析、HTTP 默认无超时、默认监听 0.0.0.0）。已全部处理：MD5 显式 `usedforsecurity=False`；计算器改用 AST 白名单求值；RSS 改用 `defusedxml`；HTTP 客户端增加默认超时；默认监听改为 `127.0.0.1`。
3. **依赖漏洞**：基线 `pip-audit` 对 `python-multipart 0.0.20`、`python-dotenv 1.0.1`、`starlette 0.41.3` 报出公告。已升级并锁定到仍支持 Python 3.10 的安全版本组合：`fastapi==0.162.5`、`starlette==1.7.0`、`python-multipart==0.0.32`、`python-dotenv==1.2.5`；重新审计为 0。
4. **流式幂等缓存缺陷**：缓存流式重放闭包引用了 `except ... as hit` 在异常块结束后被清除的变量，会触发 `NameError`。已提前保存 payload，并补充回归测试。
5. **流式计费 SQLite 锁**：新版 FastAPI/Starlette 在流结束前保持请求依赖会话；`AuditChain.flush()` 留下的未提交写事务会阻塞流结束后的独立计费会话。已在流开始前提交请求事务（保留已加载字段），保持计费、审计与配额一致。
6. **敏感资产与仓库卫生**：`.dockerignore` 实际会把本地 `admin_key.txt`、`master_key.txt`、数据库 WAL、日志、私有签发密钥复制进镜像；已补齐排除项。`.gitignore` 增加 `.pem/*.key`、缓存、工作区、私有材料等规则；移除 Compose 中写死的默认管理员 Key；从公开树移除论文/模板、`preview*.html`、`build_exe.bat`、`license_tool/` 与机器相关的 PG 启动脚本（本地文件保留、忽略）。公开分支历史为干净初始提交。
7. **其他代码与文档问题**：修复未使用的导入/变量、重复导入、上下文变量可变默认值、异常链、循环变量闭包、zip 严格性等 Ruff 问题；修复 `docs/copilot_demo.py` 不再回退写死默认管理员 Key；README 从版本堆叠改写为开源首页，并补充 MIT License、CHANGELOG、SECURITY、CONTRIBUTING、Issue/PR 模板与 CI。

## 尚未达到或尚未验证

- 计划中的“核心模块覆盖率 ≥80%”尚未作为独立约束达标：当前仅有总覆盖率 71.99%，`gateway/security/ssrf.py`、`gateway/security/keyctl.py`、`gateway/server.py` 等仍偏低；CI 当前设置总覆盖率下限 70%。
- 真实模型供应商、真实 MCP 服务、真实用户数据与生产流量均未在本仓库验证；所有通过结论来自临时 SQLite、本地 mock 与构造夹具。
- 未执行 Docker 镜像实际构建（本机无 Docker），`.dockerignore` 仅做静态校验与代码评审；Helm Chart 未在本机集群安装演练。
- Mypy 配置已写入 `pyproject.toml`，但尚未纳入依赖和 CI 阻断项。
- GitHub Actions 已在公开仓库实际运行（含冒烟与安全门禁）；本地不具备 Python 3.10/3.11 解释器，这两个版本仅在 Linux CI 中验证。
- 低危 Bandit 告警（77 条）未逐条消除，主要为异常吞并、随机数、subprocess 使用与 try/except/pass 等；后续可按风险逐项收紧。
- 审计日志保留期自动清理与 Agent 数据自动删除仍未实现；当前仅提供真实隐私摘要与缓存清理。
