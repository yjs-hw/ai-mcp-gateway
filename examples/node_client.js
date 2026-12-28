// 网关接入示例：Node.js（中小企业可直接抄用）
// 用法：npm install axios 后 node node_client.js
const axios = require("axios");

const BASE = "http://127.0.0.1:8046/v1";
const API_KEY = "请替换为你的智能体Key";

const headers = { "X-API-Key": API_KEY, "Content-Type": "application/json" };

async function chat(text) {
  const { data } = await axios.post(
    `${BASE}/chat/completions`,
    {
      model: "auto",
      scenario: "realtime",
      temperature: 0,
      messages: [{ role: "user", content: text }],
    },
    { headers, timeout: 60000 }
  );
  console.log("回答：", data.choices[0].message.content);
}

async function callTool(tool, action, params) {
  const { data } = await axios.post(
    `${BASE}/tools/call`,
    { tool, action, params },
    { headers, timeout: 30000 }
  );
  if (data.status === "human_confirmation_required") {
    console.log("需要人工确认：", data.message);
    console.log("确认令牌：", data.confirm_token);
  } else {
    console.log("工具结果：", JSON.stringify(data.result));
  }
}

(async () => {
  await chat("帮我推荐一款千元以内的跑鞋");
  await callTool("query_stock", "query", { code: "000001" });
})().catch((e) =>
  console.error("调用失败：", e.response ? e.response.data : e.message)
);
