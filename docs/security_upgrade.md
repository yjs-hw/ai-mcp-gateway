# 安全与智能升级（v1.2）：信封加密、密钥轮换、MCP OAuth 与成本护栏

> 本文说明 v1.2 的加密与安全改动、新增的智能/便捷能力、运维方式与测试结果。
> 与 v1.1（双协议兼容）配套阅读：[market_upgrade.md](market_upgrade.md)。

## 1. 这次升级解决的问题

v1.1 之后，网关已经具备双协议兼容、流式治理、模型别名、OTel GenAI 等能力；但盘点发现四类工程问题：

| 问题 | 风险 |
|---|---|
| 主密钥缺省时回退到公开开发口令 | 源码/容器部署被拖库后可直接解密渠道 Key |
| 租户 API Key、应用 Key、管理员 Key 明文落库 | 数据库或备份泄露即可冒充租户/管理员 |
| 智能体凭证每次认证要全表 AES 解密 | O(N) 开销 + 密钥轮换无路径 |
| 流式/普通请求没有请求级成本上限；路由决策不可解释；通道故障只能等业务失败后才学习 | 成本失控、排障困难、恢复滞后 |

v1.2 按「默认安全、可轮换、可解释、可运维」补齐上述短板。

## 2. 信封加密（AES-256-GCM v2）

### 2.1 密钥层级

```
master_key.txt（随机 32 字节级主密钥，自动生成）
   │ HKDF-SHA256（salt=ai-gateway-v2, info=gateway:<purpose>）
   ├── purpose=token  → 敏感字段 AES-256-GCM 加密密钥
   ├── purpose=oauth  → MCP OAuth HS256 JWT 签名密钥
   └── 预留 purpose=...（域分离，互不复用）
```

- 密文格式：`enc:v2:<kid>:<base64(nonce || ciphertext)>`；`kid` 为主密钥 SHA-256 前 8 位；
- AAD 绑定用途（`gw:token` / `gw:oauth`），密文不能跨用途重放；
- 12 字节随机 nonce，每次加密结果不同；
- 旧版 `enc:` 密文继续可解（旧密钥环兜底），认证时自动懒迁移；
- 未配置 `GATEWAY_MASTER_KEY` 时首次启动自动生成 `master_key.txt`（POSIX 0600），不再使用公开默认口令；
- 支持 `GATEWAY_MASTER_KEYS`（逗号分隔旧主密钥）与 `master_key_history.txt`，轮换后历史密文可解。

### 2.2 落库字段

| 表 | 字段 | 查找索引 | 说明 |
|---|---|---|---|
| tenants | api_key / secret | api_key_hash | 租户密钥与签名 Secret |
| apps | app_key | app_key_hash | 应用级 Key |
| admin_users | admin_key | admin_key_hash | 自定义管理员 Key |
| agent_registry | auth_credential | auth_hash | 智能体一次性凭证 |
| mcp_servers | auth_token | — | 外部 MCP Server Bearer Token |
| model_channels | api_key | — | 上游厂商 API Key |

查找哈希为 `SHA-256("gw-lookup:" + value)`：不可逆、确定性、O(1) 鉴权，且不依赖主密钥（轮换主密钥不会让索引失效）。旧库无哈希时首次认证自动补齐并升级密文。

### 2.3 密钥轮换与 rekey

```bash
# 查看主密钥指纹与字段盘点（只读）
python -m gateway.security.keyctl status

# 把历史明文/旧版密文重加密为当前主密钥 v2（默认 dry-run）
python -m gateway.security.keyctl rekey --apply

# 生成新主密钥 + 旧密钥进历史文件 + 自动 rekey（建议停机执行）
python -m gateway.security.keyctl rotate --apply
```

通过环境变量轮换时：

```bash
# 新值放 GATEWAY_MASTER_KEY，旧值保留在 GATEWAY_MASTER_KEYS，再执行 rekey
GATEWAY_MASTER_KEY=<new> GATEWAY_MASTER_KEYS=<old> \
  python -m gateway.security.keyctl rekey --apply
```

管理后台：

- `GET /admin/security/encryption`：主密钥指纹、字段盘点、OAuth/TLS 状态；
- `POST /admin/security/rekey`，`{"confirm": true, "apply": true}`：在线重加密（写审计）；
- `POST /admin/security/rotate-tenant-key/{tenant_id}`：生成新租户 API Key，旧 Key 立即失效；
- 静态安全中心页：`/admin-ui/security.html`。

### 2.4 启动期自动迁移

网关启动在 `init_db()` + `seed_default()` 之后调用 `migrate_secrets_on_startup()`：
明文/旧版密文 → 当前密钥 v2 密文 + 查找哈希。仅对实际加密内容计数，
`REPLACE_WITH_REAL_KEY` 之类演示占位符不加密、不报错。

## 3. MCP OAuth 2.0 机器令牌

面向 Claude Code / Agent 等机器客户端的 `client_credentials` 授权流：

| 端点 | 用途 |
|---|---|
| `GET /.well-known/oauth-protected-resource` | 受保护资源元数据（RFC 9728 形状） |
| `GET /.well-known/oauth-authorization-server` | 令牌端点与支持的 scope |
| `POST /oauth/token` | `grant_type=client_credentials` → 短期 HS256 JWT |
| `POST /oauth/revoke` | 把 jti 写入带 TTL 的撤销列表 |
| `/mcp`（`Authorization: Bearer <JWT>`） | 校验签名/有效期/受众/scope/撤销 |

- `client_id` 可填租户 ID 或租户 API Key；`client_secret` 填租户 Secret（或 API Key）；
- 默认 scope：`mcp:read mcp:tools`；`mcp:read` 只能 `tools/list`，调用工具需 `mcp:tools`；
- 未认证返回 **HTTP 401** + `WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource"`；
- 越权返回 **HTTP 403** + `WWW-Authenticate: Bearer error="insufficient_scope", scope="mcp:tools"`；
- JWT 使用主密钥 HKDF 派生密钥签名（`purpose=oauth`），与字段加密密钥域分离；
- 令牌有效期由 `OAUTH_TOKEN_TTL` 控制（默认 3600 秒）；撤销列表走 KV（Redis 时多副本共享）。

> 说明：本实现是面向机器客户端的 OAuth 2.0 Client Credentials；用户级 OAuth 2.1 Authorization Code + PKCE 可后续对接企业 IdP。

## 4. 智能功能

### 4.1 请求级成本护栏（max_cost）

请求可带 `max_cost`（元）或 `X-Max-Cost` 头：

```json
{"model": "auto", "max_tokens": 512, "max_cost": 0.05,
 "messages": [{"role": "user", "content": "..."}]}
```

- 网关按「prompt 估算 token × 输入单价 + max_tokens × 输出单价」计算每个候选通道的最坏成本；
- 只保留预估成本 ≤ `max_cost` 的通道（自动选便宜的）；
- 所有通道都超限 → `402 cost_limit_exceeded`，不调用上游；
- 响应头 `X-Gateway-Estimated-Cost` 回传预估值。

### 4.2 路由解释

`POST /admin/route/explain`（管理员）返回候选通道五维得分、权重、健康惩罚项、
任务复杂度判定与最终选择，便于解释「为什么选了这条通道」。示例：

```json
{
  "strategy": "smart", "scenario": "balanced",
  "selected_channel_id": "...", "reason": "五维加权得分最高（场景=balanced）",
  "candidates": [{"name": "v12-chat", "score": 0.71,
    "components": {"latency":0.9,"cost":0.2,"precision":0.9,"health":1.0,"cache_hit":0.0},
    "weights": {...}, "health_penalty": 1.0, "selected": true}],
  "task_classification": "complex"
}
```

### 4.3 主动健康探测

- `POST /admin/channels/{id}/probe`：管理员一键探测单个通道；
- `POST /admin/channels/probe-all`：批量探测；
- 开启 `HEALTH_PROBE_ENABLED=true` 后，后台按 `HEALTH_PROBE_INTERVAL` 自动探测；
- 探测结果写入 `last_probe_at` / `last_probe_ok`，并更新延迟、错误率、熔断器与指标；
- 默认关闭，避免产生额外上游费用。

## 5. 便捷与安全

### 5.1 一键 HTTPS

```bash
# Windows: set GATEWAY_TLS=1 && 启动网关.bat
# macOS/Linux: GATEWAY_TLS=1 ./启动网关.sh
python -m gateway.security.tls ensure        # 仅生成证书
python -m gateway.server                     # 读取 GATEWAY_TLS 后启动 uvicorn
```

- 自动生成 RSA-2048 自签名证书（SAN 含 localhost、本机名、127.0.0.1、::1，825 天）；
- 私钥权限 0600，证书/私钥位于 `certs/`（已加入 `.gitignore`）；
- 生产公网请替换为正规 CA 证书，设置 `GATEWAY_TLS_CERT_FILE` / `GATEWAY_TLS_KEY_FILE`。

### 5.2 安全中心页面

`GET /admin-ui/security.html`：查看主密钥指纹、字段盘点、OAuth 状态、
TLS 状态，可一键 rekey、轮换租户 Key（需管理员 Key）。

### 5.3 其他安全默认

- 演示 Agent 的公开默认凭证已移除：凭证随机生成、不返回明文、默认离线；
- 管理 Key、租户 Key、应用 Key 均密文落库 + 哈希索引；
- `/health` 只暴露算法、KDF、主密钥指纹前 8 位与开关，不泄露密钥内容。

## 6. 测试

新增 `tests/test_crypto_v12.py`（5 项）与 `tests/test_security_v12.py`（9 项），
覆盖：v2 往返/随机 nonce/防篡改、旧版 v1 兼容、主密钥自动生成与轮换、
数据库 rekey 无明文残留、租户 Key 懒迁移、OAuth 令牌/scope/撤销、
成本护栏、路由解释、密钥轮换接口、健康探测、TLS 证书生成。

全量测试：**172 项通过**（`pytest tests -q`）。

## 7. 限制与后续

- 多副本部署使用 `master_key.txt` 时需共享同一主密钥文件；轮换应停机或在所有副本同步新密钥后执行；
- HS256 JWT 为单网关自签，跨网关信任需共享主密钥；企业级统一身份可后续对接 OIDC / OAuth 2.1 PKCE；
- `max_cost` 为预估值（轻量 token 估算 + max_tokens），最终账单以实际 usage 为准；
- 健康探测产生真实上游调用，默认关闭；开启前请评估费用与配额。
