# 接入示例（中小企业直接抄用）

把下面示例里的两处换成你自己的值即可运行：
- 接口地址：`http://127.0.0.1:8046/v1`（网关默认端口 8046）
- API Key：在管理后台「接入向导 / 智能体」页面生成的那串（只显示一次）

> 各语言示例见本目录：`python_client.py`（Python）、`node_client.js`（Node.js）、
> `curl_examples.txt`（curl / 命令行）、`miniprogram_snippet.md`（微信小程序）。

## 常用接口一览

| 用途 | 接口 | 说明 |
|---|---|---|
| 对话 | `POST /v1/chat/completions` | model=auto 自动调度；stream=true 流式 |
| 工具调用 | `POST /v1/tools/call` | 工具级授权，金额超限返回人工确认令牌 |
| 人工确认 | `POST /v1/tools/confirm` | 带 confirm_token 放行高风险操作 |
| 模型列表 | `GET /v1/models` | 列出启用的模型通道 |
| 健康检查 | `GET /health` | 网关是否存活 |
| 指标 | `GET /metrics` / `GET /metrics/prometheus` | 运行指标 |

## 中小企业上线前必做清单

1. **换掉默认密钥**：首次启动自动生成随机管理员 Key（admin_key.txt），确认不要泄露；
2. **填真实模型 Key**：管理后台「模型通道」里把 DeepSeek/通义/文心的真实 Key 填上（加密落库）；
3. **定预算与限流**：「策略配置」给工具设金额上限/频率；「智能体」给每个业务设预算上限；
4. **先跑演示上游**：没填真实 Key 前，接入向导选「演示上游」可免费走通全流程；
5. **定期备份**：整个网关文件夹拷走即可（gateway.db 与 admin_key.txt 都在里面）；
6. **审计留档**：`GET /admin/audit/export.csv`、`GET /admin/billing/export.csv`（带 X-Admin-Key 请求头）一键导出 Excel 可打开的报表，用于报账与合规存档。

## 安全注意

- 不要把管理员 Key 写进代码或提交到 git；
- 不要把厂商真实 API Key 写进代码文件，一律走管理后台配置（AES 加密落库）；
- 网关默认只监听本机/内网，暴露公网请在前面加 HTTPS 反向代理并轮换密钥。
