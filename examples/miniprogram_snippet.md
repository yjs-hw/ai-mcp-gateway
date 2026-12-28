# 微信小程序接入片段

把下面的 `BASE` 与 `API_KEY` 换成你的值，直接粘贴到小程序页面 js 中使用。

```js
const BASE = 'http://127.0.0.1:8046/v1'   // 生产环境改为网关所在内网地址
const API_KEY = '请替换为你的智能体Key'

// 1. 对话（自动调度 + 语义缓存）
wx.request({
  url: `${BASE}/chat/completions`,
  method: 'POST',
  header: {
    'Content-Type': 'application/json',
    'X-API-Key': API_KEY,
  },
  data: {
    model: 'auto',
    scenario: 'realtime',
    temperature: 0,
    messages: [{ role: 'user', content: '帮我推荐一款千元以内的跑鞋' }],
  },
  success(res) {
    console.log('回答：', res.data.choices[0].message.content)
  },
})

// 2. 工具调用（金额超限会返回 human_confirmation_required + confirm_token）
wx.request({
  url: `${BASE}/tools/call`,
  method: 'POST',
  header: {
    'Content-Type': 'application/json',
    'X-API-Key': API_KEY,
  },
  data: { tool: 'query_stock', action: 'query', params: { code: '000001' } },
  success(res) {
    if (res.data.status === 'human_confirmation_required') {
      console.log('需要人工确认：', res.data.message, res.data.confirm_token)
    } else {
      console.log('工具结果：', res.data.result)
    }
  },
})
```

注意：
- 真机调试请把 BASE 改成网关所在电脑的局域网 IP（如 http://192.168.1.100:8046/v1），
  并在微信开发者工具里勾选「不校验合法域名」用于本地联调；
- 正式上线需在微信公众平台把网关域名加入 request 合法域名，并用 HTTPS 反向代理。
