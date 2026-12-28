"""pytest 公共配置。

测试桩（mock upstream）监听在 127.0.0.1，生产默认开启的 SSRF 防护
会拦截回环地址；测试环境显式关闭该开关（不影响生产默认值）。
同时强制开发模式，跳过首启随机管理员密钥生成与 license 校验等
生产路径，保持测试可重复。

另外把数据库指向一次性临时文件：应用启动时的 seed/自愈会写库，
若不隔离，跑一次测试就会动到真实 gateway.db（历史上曾因此删掉示例工具）。
"""
import os
import tempfile

os.environ["SSRF_PROTECTION_ENABLED"] = "False"
os.environ["GATEWAY_DEV_BYPASS"] = "1"
os.environ.setdefault(
    "DATABASE_URL",
    "sqlite:///" + os.path.join(tempfile.mkdtemp(prefix="gwtest-"), "suite.db"),
)
