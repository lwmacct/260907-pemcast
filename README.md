# pemcast

pemcast 是一个 pull-only 的 TLS 证书 agent, 同时提供 v6 staged publisher. 它从 etcd 拉取 content-addressed 证书 bundle, 校验后在本地生成不可变 release, 原子切换 `current` symlink, 并通过本地 hook 触发服务重载.

```mermaid
flowchart TD
    pack["pemcast tools pack"] --> publish["pemcast publish"]
    publish --> etcd[("etcd")]
    etcd --> agent["pemcast agent"]
    agent --> files["本地证书目录"]
    files --> app["nginx 或其他消费者"]
    agent --> hook["本地 reload hook"]
    hook --> app
```

## 特性

- 发布与消费解耦: pemcast 不包含签发, 审批或 HTTP API.
- 内容寻址: 相同证书内容得到相同 generation, 发布和回滚都是确定性的.
- 分阶段发布: bundle 先写入 etcd, pointer CAS 是唯一提交点.
- 启用前校验: manifest, 文件 hash, 证书链, EKU, 私钥匹配和有效期.
- 本地原子切换: release 目录加 `current` symlink, 应用读取稳定路径.
- 单进程多 tenant: 多个 etcd source 共享一个 agent.
- 显式运维命令: pack, publish, prune, upgrade, seed, status 都支持 dry-run 或只读检查.

## 快速上手

生成配置并校验:

```bash
pemcast config example > config/config.yaml
pemcast --config config/config.yaml config validate
```

最小配置只需要一个 etcd source 和一个 target:

```yaml
agent:
  etcds:
    - name: default
      endpoints: https://etcd.example:2379
      prefix: /pemcast
      user: agent:password
      management-user: publisher:password
  targets:
    - id: nginx
      etcd: default
      type: tls-server
      output:
        root: /var/lib/pemcast/nginx
```

hook 可选; 省略时只更新文件, 不执行服务重载. `config example` 生成的文件包含全部可选字段和注释.

本地打包并发布:

```bash
pemcast tools pack \
  --type tls-server \
  --etcd-prefix /pemcast \
  --target nginx \
  --certificate fullchain.pem \
  --private-key privkey.pem \
  --output-dir /secure/tmp/nginx-pack

pemcast --config config/config.yaml publish \
  --etcd-name default \
  --pack-dir /secure/tmp/nginx-pack
```

先做无写入验证, 再同步或进入监听:

```bash
pemcast --config config/config.yaml agent --once --dry-run
pemcast --config config/config.yaml agent --once
pemcast --config config/config.yaml agent
```

## 常用命令

```text
pemcast agent
pemcast agent --once [--dry-run]
pemcast config example
pemcast config validate
pemcast tools pack
pemcast tools seed
pemcast publish
pemcast prune --dry-run
pemcast upgrade --dry-run
pemcast status --json
pemcast version
```

## 文档

详细行为, 协议和运维步骤在仓库 skills 中:

| 文档 | 内容 |
|---|---|
| [架构](.agents/skills/repo-architecture/references/architecture.md) | v6 协议, 发布/启用不变量, 失败行为 |
| [运维](.agents/skills/repo-deployment/references/operation.md) | agent 配置, 容器部署, hook 契约, 诊断, 回滚 |
| [发布](.agents/skills/repo-deployment/references/publishing.md) | pack, publish, upgrade, prune, 手动 etcdctl fallback |
| [开发](.agents/skills/repo-development/references/development.md) | Go 修改, 测试, 生成配置, 构建发布 |

## 开发

```bash
go test ./...
go vet ./...
go test -race ./...
bash scripts/integration-etcd.sh
bash scripts/integration-etcd-multi-source.sh
bash scripts/integration-etcd-seed.sh
bash scripts/integration-etcd-upgrade.sh
bash scripts/integration-etcd-prune.sh
```

`config/config.example.yaml` 由 `internal/config` 测试生成; 修改配置 schema 后运行 `go test ./internal/config` 并提交生成文件.
