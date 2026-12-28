# AI Gateway Helm Chart

MCP 感知 AI 网关的 Kubernetes 部署包。默认面向**专业模式**（PostgreSQL + Redis + 多副本）。

## 前置条件

- Kubernetes 1.24+
- Helm 3.10+
- 一个可用的 **PostgreSQL**（建议 14+，连接串需 `postgresql+psycopg://`）
- 一个可用的 **Redis**（多副本必须；单副本便携模式可关闭）
- 镜像已构建并推送到集群可拉取的位置（`docker build -t ai-gateway:1.0.0 .`）

## 安装（专业模式）

```bash
# 1) 把数据库密码放进 Secret（推荐）
kubectl create secret generic pg-secret \
  --from-literal=url='postgresql+psycopg://postgres:gwpass@pg.example.com:5432/gateway'
kubectl create secret generic redis-secret \
  --from-literal=url='redis://redis.example.com:6379/0'

# 2) 安装
helm install gw ./deploy/helm/ai-gateway \
  --namespace gateway --create-namespace \
  --set image.repository=registry.example.com/ai-gateway \
  --set image.tag=1.0.0 \
  --set database.existingSecret=pg-secret \
  --set redis.existingSecret=redis-secret
```

安装完成后按 NOTES 提示取管理员 Key：

```bash
kubectl -n gateway get secret gw-ai-gateway-secret -o jsonpath='{.data.admin-key}' | base64 -d
```

## 便携模式（单副本 + SQLite）

```bash
helm install gw ./deploy/helm/ai-gateway -f ./deploy/helm/ai-gateway/values-portable.yaml
```

需要集群里存在默认 StorageClass 以提供 2Gi 卷。

## 常用参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `replicaCount` | `2` | 专业模式副本数（HPA 开启时忽略） |
| `image.repository/tag` | `ai-gateway:1.0.0` | 镜像 |
| `database.mode` | `postgres` | `postgres` 或 `sqlite` |
| `database.existingSecret` | `""` | 含 `url` 键的 Secret（推荐） |
| `redis.enabled` | `true` | 关闭后使用进程内缓存/限流 |
| `gateway.classifiedMode` | `false` | 涉密模式（禁外联 + 密级准入） |
| `gateway.adminKey` | 自动生成 | 建议用 `--set` 或已有 Secret，避免每次升级轮换 |
| `persistence.enabled` | `false` | 仅 SQLite 模式需要 |
| `autoscaling.enabled` | `false` | HPA（CPU 70%） |
| `ingress.enabled` | `false` | 对外暴露 |

完整参数见 `values.yaml`。

## 验证（无需集群）

```bash
helm lint ./deploy/helm/ai-gateway
helm template gw ./deploy/helm/ai-gateway | less
helm template gw ./deploy/helm/ai-gateway -f ./deploy/helm/ai-gateway/values-portable.yaml | grep -E 'kind:|replicas:'
```

## 注意事项

- **多副本必须** `database.mode=postgres` 且开启 Redis；SQLite + 内存模式只适合单副本。
- 管理员 Key 存在 Secret 里，升级时通过 `lookup` 复用旧值；删 Secret 重装等于轮换 Key。
- 涉密模式下上游模型必须在集群可达的内网地址，公网通道会被拒绝。
- 审计数据在数据库中，持久化与备份请按数据库自身的策略做。
