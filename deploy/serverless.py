"""Serverless 部署入口（AWS Lambda / 腾讯云 SCF 等）。

使用 Mangum 把 FastAPI 适配为 Lambda handler，实现按需付费、零运维。
依赖：pip install mangum

AWS Lambda 部署要点：
  1. 打包本项目全部代码（含 gateway 目录）；
  2. 配置环境变量（REDIS_URL / 数据库建议改用云数据库）；
  3. Handler 设为 deploy/serverless.handler。
"""
try:
    from mangum import Mangum
except ImportError as exc:  # pragma: no cover
    raise ImportError("请先安装 mangum：pip install mangum") from exc

from gateway.main import app

handler = Mangum(app)
