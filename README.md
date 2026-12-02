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
- 可选派生输出: PKCS12 keystore/truststore 或 identity 合并 PEM, 不改 v6 bundle 协议.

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

需要文件型 keystore 的应用, 例如旧 Kafka 或只认 JKS/PKCS12 的 Java 应用, 可以在 output 中启用 PKCS12:

```yaml
output:
  root: /var/lib/pemcast/app
  pkcs12:
    name: keystore.p12
    mode: "0600"
    password: "replace-with-a-strong-password"
    profile: modern2023
```

identity target 生成包含私钥和证书链的 keystore; trust target 生成只含 CA 的 truststore. 密码只存在本机配置, 不进入 etcd bundle, status 和 hook event. 生产环境建议通过 cfgm 的 `${VAR}` 从部署环境注入, 变量名由部署方决定.

需要单文件 key + chain 的应用, 例如 Kafka 4.4+, 可以启用合并 PEM:

```yaml
output:
  root: /var/lib/pemcast/app
  combined-pem:
    name: identity.pem
    mode: "0600"
```

identity target 生成 `identity.pem`, 内容是 PKCS#8 私钥 + full chain, 无密码. trust target 不适用, 继续使用 `ca-bundle.pem`.

Kafka 2.7+ 支持文件型 PEM, 但 `ssl.keystore.location` 需要一个同时包含 private key 和 full chain 的单个 PEM 文件. `combined-pem` 正好生成这个文件, 适合 Kafka 4.4+ 的 `ssl.keystore.type=PEM` 文件模式; 如果不需要密码, 优先使用合并 PEM. PKCS12 继续用于旧 Kafka 或只认 JKS/PKCS12 的应用.

Kafka 4.4+ 使用合并 PEM 时:

```properties
ssl.keystore.type=PEM
ssl.keystore.location=/var/lib/pemcast/app/current/identity.pem
ssl.truststore.type=PEM
ssl.truststore.location=/var/lib/pemcast/trust/current/ca-bundle.pem
```

identity 和 trust 是两个 target, output root 不能重叠.

格式选择:

| 格式 | 适用场景 |
|---|---|
| 分离 PEM (`fullchain.pem` + `privkey.pem`) | nginx, Incus 服务端, 大多数 TLS server |
| 合并 PEM (`identity.pem`) | Kafka 4.4+, HAProxy 等需要单文件 key + chain 的消费者 |
| PKCS12 | 旧 Kafka, 只认 JKS/PKCS12 的 Java 应用, 需要密码保护 keystore |
| 浏览器 PKCS12 (`.pfx` / `.p12`) | Incus Web UI 客户端证书, 不是服务端输出 |

Incus 服务端使用 `/var/lib/incus/server.crt` + `server.key` 分离 PEM, 不需要 PKCS12. 浏览器登录用的 `.pfx` 是客户端证书, 不属于 pemcast 服务端输出.

### 非 root 消费者

默认 output root 是 `0700` root, 只有 agent 和 root 可读. 容器以非 root uid 运行时, 用 `output.group` 指定一个 gid:

```yaml
output:
  root: /var/lib/pemcast/kafka
  group: 1000
  pkcs12:
    name: keystore.p12
    mode: "0640" # 组可读
    password: "replace-with-a-strong-password"
    profile: modern2023
```

设置后 output root, `.pemcast`, releases 和 release 目录统一 `0750` 并 chgrp 到该 gid, 文件保持各自 mode. 消费者用 Docker `--group-add 1000` 或 Kubernetes `fsGroup` / `supplementalGroups` 加入组. 挂载 output root 本身并读取 `current/...`, 不要挂载 `current` 或 `current` 下的单个文件.

修改 `group` 或任何文件 mode 会创建新的 immutable release, 与修改密码或 profile 一样.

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
