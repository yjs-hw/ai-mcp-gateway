## 变更说明

<!-- 这个 PR 解决什么问题？改动范围是什么？ -->

## 验证

- [ ] `python -m pytest -q` 通过
- [ ] `python -m ruff check gateway tests scripts` 通过
- [ ] `python -m bandit -c pyproject.toml -q -r gateway -ll` 通过
- [ ] `python scripts/smoke_check.py` 通过
- [ ] 如涉及依赖：`python -m pip_audit -r requirements.txt --progress-spinner off` 通过
- [ ] 如涉及发布面：`python scripts/check_release.py` 通过

## 安全检查

- [ ] 没有提交真实 API Key、管理员 Key、主密钥、`.env`、数据库、日志、私有数据或个人信息
- [ ] 没有削弱默认安全设置、鉴权、租户隔离或测试断言
- [ ] 文档/CHANGELOG 已更新（如行为、配置或公共 API 变化）

## 备注

<!-- 兼容性、迁移、已知限制或后续工作 -->
