# pemcast 运维

## 配置

```bash
pemcast config example > /etc/pemcast/config.yaml
pemcast --config /etc/pemcast/config.yaml config validate
```

生效值的加载顺序是 defaults, 第一个默认文件, explicit config, `PEMCAST_*` 环境变量, 最后是 CLI flag. 环境变量 key 使用完整 schema path, 并把 `.` 和 `-` 替换为 `_`:

```text
PEMCAST_AGENT_ETCDS='[{"name":"default","endpoints":"https://etcd-1:2379","prefix":"/pemcast"}]'
PEMCAST_AGENT_ONCE=true
PEMCAST_AGENT_WATCH_PROGRESS_INTERVAL=30s
PEMCAST_AGENT_WATCH_PROGRESS_TIMEOUT=2m
PEMCAST_AGENT_TARGETS='[{"id":"nginx","etcd":"default",...}]'
```

scalar 和 duration 是字符串. struct, slice 和 map 是 JSON 文档.

配置 etcd 访问, 每个消费者一个 target type 和 output root; hook 可选, 省略时只更新文件. role output, delete-policy 与 validation policy 都可省略. agent 用户需要对授权 prefix 只读, 对 output path 有持久写权限. 配置会拒绝重复或祖先/后代重叠的 output root. 非 dry-run agent 会在每个 root 下创建 mode `0700` 的 `.pemcast/` 和其中的 `agent.lock`, 并持有到进程退出; 已存在的 output root 与 `.pemcast` 也会被校正为 `0700`, 第二个进程会立即失败.

`output.files` 按 role 覆盖 public 文件名和 mode, 可以整体省略:

```yaml
output:
  root: /var/lib/pemcast/nginx
  files:
    certificate-chain:
      name: tls.crt
      mode: "0644"
    private-key:
      name: tls.key
      mode: "0600"
```

默认 identity 输出是 `fullchain.pem` mode `0644` 与 `privkey.pem` mode `0600`; trust 输出是 `ca-bundle.pem` mode `0644`. trust 的 role key 是 `ca-certificate`, 与 bundle role 一致. name 只能是根级安全文件名, 不能是 `current` 或 `.pemcast`, 不同 role 也不能重名.

### PKCS12 派生输出

需要文件型 keystore/truststore 的应用可以启用 `output.pkcs12`. 该文件在 activation 时由已校验的 PEM bundle 派生, 不进入 etcd:

```yaml
output:
  root: /var/lib/pemcast/app
  pkcs12:
    name: keystore.p12
    mode: "0600"
    password: "replace-with-a-strong-password"
    profile: modern2023
```

identity target (`tls-server`, `tls-client`) 生成包含私钥和完整证书链的 keystore, 默认 name `keystore.p12`, mode `0600`, 必须配置非空密码. trust target 生成只含 CA 的 truststore, 默认 name `truststore.p12`, mode `0644`; 密码可以省略, 省略时生成 passwordless truststore. name 必须是根级安全文件名, 不能与 role 文件重名, 也不能使用 `current` 或 `.pemcast`.

keystore 默认 mode `0600`; 如果应用以不同用户运行, 显式配置 `mode` 或共享 group, 并确保 output root 的目录权限允许应用访问.

`profile` 默认 `modern2023`, 适合 Java 12+ 和 OpenSSL 1.1.1+; `legacy-des` 用于旧 Java, 使用 3DES/SHA-1, 更弱但兼容性更好. PKCS12 输出只支持 RSA 和 ECDSA 私钥; Ed25519 target 会在 `agent --once --dry-run` 阶段报错. 密码支持 cfgm 的 `${VAR}` 展开, 变量名由部署方决定; 密码含字面 `$` 时用 `$$` 转义. 建议使用高熵密码, 例如 `openssl rand -hex 16`.

Kafka 使用文件型 PKCS12 时, identity 和 trust 是两个 target, output root 不能重叠. 把它们的共同 output parent 挂载到 `/etc/kafka/tls`, 例如 target root 分别为 `/var/lib/pemcast/kafka-identity` 和 `/var/lib/pemcast/kafka-trust`, 应用读取:

```properties
ssl.keystore.type=PKCS12
ssl.keystore.location=/etc/kafka/tls/kafka-identity/keystore.p12
ssl.keystore.password=<同一密码>
ssl.key.password=<同一密码>
ssl.truststore.type=PKCS12
ssl.truststore.location=/etc/kafka/tls/kafka-trust/truststore.p12
ssl.truststore.password=<truststore 密码, passwordless 时省略>
```

应用挂载完整 output root, 读取根级 `keystore.p12` 或 `current/keystore.p12`. Kafka 2.7+ 也支持文件型 PEM, 但 `ssl.keystore.location` 需要一个同时包含 private key 和 full chain 的单个 PEM 文件; `output.combined-pem` 生成这个文件, 适合 Kafka 4.4+ 的 `ssl.keystore.type=PEM` 文件模式. PKCS12 继续用于旧 Kafka 或只认 JKS/PKCS12 的应用. Kafka 不会自动 watch keystore 文件; 证书更新后仍需 hook 执行 listener 级 `kafka-configs` 动态更新, 或重启 broker. 动态更新时 `ssl.keystore.location` 可以保持同一路径, 让 Kafka 重新加载文件.

`status --json` 的 `derived-files` 会报告派生文件的 name, mode, kind, profile 和 passwordless, 不包含密码. 修改密码, profile, 文件名或 mode 会生成新的本地 release 并原子切换 `current`; 旧 release 按现有策略保留.

### 合并 PEM 输出

需要单文件 key + chain 的应用可以启用 `output.combined-pem`. identity target 在 activation 时从 `privkey.pem` 与 `fullchain.pem` 派生一个合并 PEM 文件:

```yaml
output:
  root: /var/lib/pemcast/kafka
  combined-pem:
    name: identity.pem
    mode: "0600"
```

默认 name `identity.pem`, mode `0600`. 文件内容是一个 PKCS#8 `PRIVATE KEY` 块后接完整证书链; 如果 bundle 里的私钥是 PKCS#1 或 SEC1 PEM, 生成时会规范化为 PKCS#8. 合并 PEM 不需要密码, 适合 Kafka 2.7+/4.4+ 的 `ssl.keystore.type=PEM` 文件模式和 HAProxy 等单文件消费者. trust target 不适用, 继续使用 `ca-bundle.pem`.

Kafka 4.4+ 使用合并 PEM 时:

```properties
ssl.keystore.type=PEM
ssl.keystore.location=/var/lib/pemcast/kafka/current/identity.pem
ssl.truststore.type=PEM
ssl.truststore.location=/var/lib/pemcast/kafka-trust/current/ca-bundle.pem
```

identity 和 trust 是两个 target, output root 不能重叠. Kafka 不会自动 watch 文件; 证书更新后仍需 hook 触发 listener 级 `kafka-configs` 动态更新, 或重启 broker.

格式选择:

| 格式 | 适用场景 |
|---|---|
| 分离 PEM (`fullchain.pem` + `privkey.pem`) | nginx, Incus 服务端, 大多数 TLS server |
| 合并 PEM (`identity.pem`) | Kafka 4.4+, HAProxy 等需要单文件 key + chain 的消费者 |
| PKCS12 | 旧 Kafka, 只认 JKS/PKCS12 的 Java 应用, 需要密码保护 keystore |
| 浏览器 PKCS12 (`.pfx` / `.p12`) | Incus Web UI 客户端证书, 不是服务端输出 |

Incus 服务端使用 `/var/lib/incus/server.crt` + `server.key` 分离 PEM, 不需要 PKCS12. 浏览器登录用的 `.pfx` 是客户端证书, 不属于 pemcast 服务端输出.

Incus 服务端证书可以通过 hook 安装:

```bash
#!/usr/bin/env bash
set -euo pipefail

install -m 0644 "${PEMCAST_CURRENT_DIR}/fullchain.pem" /var/lib/incus/server.crt
install -m 0600 "${PEMCAST_CURRENT_DIR}/privkey.pem" /var/lib/incus/server.key
incus admin update-certificate /var/lib/incus/server.crt /var/lib/incus/server.key
```

`update-certificate` 的参数是 `<cert.crt> <cert.key>`, standalone 用 `incus admin`, cluster 用 `incus cluster`:

```bash
incus cluster update-certificate /var/lib/incus/server.crt /var/lib/incus/server.key
```

也可以跳过 `install`, 直接传 pemcast 当前 release 的文件:

```bash
incus admin update-certificate \
  "${PEMCAST_CURRENT_DIR}/fullchain.pem" \
  "${PEMCAST_CURRENT_DIR}/privkey.pem"
```

浏览器客户端 `.pfx` 是独立的客户端身份流程, 不由这个 hook 生成.

省略 `delete-policy` 时使用 `retain`. 省略 `validation` 时拒绝过期证书, 并要求剩余有效期至少 `336h`; 测试场景可显式缩短 `minimum-validity`. 过期证书没有配置开关.

`tls-server` target 可以额外配置 `validation.server-names`, 要求 leaf 证书匹配列出的 DNS 名或 IP; 该字段只允许用于 `tls-server`:

```yaml
validation:
  minimum-validity: 336h
  server-names:
    - example.com
```

配置校验还要求 `agent.watch.progress-timeout` 至少是 `progress-interval` 的 3 倍, `agent.max-concurrent` 为正数, 同一个 etcd 下的 target ID 唯一, 且 output root 不能重复或互相包含. 配置 `hook.path` 时 `hook.timeout` 必须为正数, 默认 30s.

watch 模式没有周期 resync. agent 长驻 active-prefix watcher, 按 `progress-interval` 请求 progress response; 超过 `progress-timeout` 没有 event 或 progress 时才重建 snapshot/watch. 重建使用有界指数退避和 jitter. 不要为了消除 auth token warning 调整 etcd `auth-token-ttl`.

## 多 tenant agent

一个 agent 进程可以同时消费多个 etcd tenant. 每个 `agent.etcds[]` entry 是一个 agent-local source, target 通过 `etcd` 字段引用它:

```yaml
agent:
  etcds:
    - name: tenant-a
      endpoints: https://etcd.example:2379
      prefix: /pemcast/tenants/tenant-a
      user: agent-tenant-a:password
      management-user: publisher-tenant-a:password
    - name: tenant-b
      endpoints: https://etcd.example:2379
      prefix: /pemcast/tenants/tenant-b
      user: agent-tenant-b:password
      management-user: publisher-tenant-b:password
  targets:
    - id: example.com
      etcd: tenant-a
      # ...
    - id: example.org
      etcd: tenant-b
      # ...
```

每个 etcd 拥有独立 client, snapshot/watch session 和重试状态; 所有 output root 仍由同一个进程按排序加锁, `agent.max-concurrent` 是全局并发上限. 不同 etcd 下的 target ID 可以相同, 因为它们属于不同远端 namespace. publish, upgrade 与 prune 通过必填 `--etcd-name <name>` 从同一个 `agent.etcds[]` 数组选择连接, 并使用该 entry 的 `management-user`.

## 常用 target type

- `tls-server`: 分发 leaf certificate, intermediate chain 和 private key, 用于 Nginx, Envoy, HAProxy, etcd server 或其他 HTTPS/gRPC 服务端身份.
- `tls-client`: 分发同一个 identity 形态但按 clientAuth 用途校验, 用于 etcd client mTLS, 数据库 mTLS 或服务间 mTLS.
- `trust`: 分发只含 CA certificates 的 `ca-bundle.pem`, 用于应用信任内部 CA; 它没有私钥, 也不能替代 `agent.etcds[].tls.ca-file` 解决 pemcast 自身连接 etcd 的 bootstrap 信任.

## etcd prefix, 租户和 RBAC 授权

etcd namespace prefix 默认是 `/pemcast`, 每个 `agent.etcds[]` entry 通过自己的 `prefix` 配置, pack CLI 使用 `--etcd-prefix`. 程序只硬编码 `/v6/active|bundles` 子协议. 以 target `nginx` 为例:

```text
/pemcast/v6/active/nginx
/pemcast/v6/bundles/nginx/<generation>
```

`etcd-prefix` 可以作为多租户或多环境的 namespace 边界. 例如租户 `example` 使用 `/pemcast/tenants/example`, 租户 `demo` 使用 `/pemcast/tenants/demo`:

```text
/pemcast/tenants/example/v6/active/nginx
/pemcast/tenants/demo/v6/active/nginx
```

两个路径中的 `nginx` 是彼此隔离的 target, 不会共享 active pointer 或 bundles. 建议每个租户使用独立的 agent/publisher users; 一个 agent 进程可以在 `agent.etcds[]` 中配置多个 prefix, 并让 target 通过 `etcd` 字段选择. prefix 不参与 bundle digest, 也不改变 `/v6` 协议语义.

当前生产使用 broad prefix RBAC. `agent` role 对整个 namespace prefix 只读, `publish` role 对整个 namespace prefix 读写:

```text
agent   read        /pemcast/ --prefix
publish readwrite   /pemcast/ --prefix
```

这个模式允许后续新增 target 或协议版本时不需要同步修改 etcd RBAC. agent 可以读取同一 prefix 下全部 identity bundle 私钥, 因此这个 prefix 内的 agent 与 publisher 都属于同一个信任边界. agent 仍然没有写权限. publisher user 供 `pemcast publish` 使用, 读取 active pointer 和 bundle, stage 新 bundle, 并 CAS 切换 pointer. root 只用于认证和用户管理, 不进入 pemcast 配置.

使用 skill 提供的脚本初始化. 脚本要求 etcd auth 已启用, 并交互读取 root, agent user, publisher user 三个密码; 既有用户不会被重置密码. TLS 参数复用 etcdctl 的 `ETCDCTL_CACERT`, `ETCDCTL_CERT` 和 `ETCDCTL_KEY` 环境变量.

人工创建或轮换 etcd 密码时, 使用只含字母数字的 32 字符随机值:

```bash
openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 32
```

```bash
ETCDCTL_ENDPOINTS='https://etcd.example:2379' \
bash .agents/skills/repo-deployment/scripts/init-rbac.sh \
  --etcd-prefix /pemcast \
  --broad \
  --agent-user agent-node-a \
  --publisher-user publisher-ci \
  nginx api.example.com
```

broad 模式会验证授权 active/bundle 可读, publisher 可写 bundle probe, agent 写入被拒绝, 以及未认证读取被拒绝. target 参数仅用于验证, 不缩小权限.

如果要把私钥 bundle 按 target 隔离, 可以省略 `--broad` 使用 target 级模式:

```text
agent-active:/pemcast/v6        read        /pemcast/v6/active/ --prefix
agent-bundles:/pemcast/v6:nginx read        /pemcast/v6/bundles/nginx/ --prefix
publisher:/pemcast/v6:nginx     readwrite   /pemcast/v6/active/nginx
publisher:/pemcast/v6:nginx     readwrite   /pemcast/v6/bundles/nginx/ --prefix
```

target 级模式适合多个互不信任的 consumer 组; 每新增 target 都需要同步追加 role. 当前生产不使用该模式.

node agent 配置使用:

```yaml
agent:
  etcds:
    - name: default
      endpoints: https://etcd.example:2379
      prefix: /pemcast
      user: agent-user:<password>
      management-user: publisher-user:<password>
  targets:
    - id: nginx
      etcd: default
```

发布端通过必填 `--etcd-name` 从 `agent.etcds[]` 选择连接. `agent.etcds[].user` 是 agent 凭据, `management-user` 是管理命令凭据; 默认 source 二者都由 cfgm 展开 `${ETCDCTL_USER}`, 多 tenant source 必须显式配置. 手动 etcdctl fallback 继续使用 etcdctl 标准环境变量.

使用公共可信 CA 签发的 etcd 服务端证书时, 通常不需要额外配置 `agent.etcds[].tls.ca-file`. 如果 endpoint 是 IP 而证书只包含域名, 优先配置 `agent.etcds[].tls.server-name` 为证书域名; 仅在证书过期等临时应急场景使用 `insecure-skip-verify`.

pemcast 自身连接 etcd 使用的 CA 必须先存在于本地受管配置中; 不要试图通过 `trust` target 分发这份 bootstrap CA, 否则 agent 在获得新 CA 前已经无法连接旧 etcd 或新 etcd.

## v5 到 v6 upgrade

`pemcast upgrade` 是在线 prefix 迁移命令, 只支持 canonical v5 active bundle 到 v6. 它需要读取 `<prefix>/v5/` 和 `<prefix>/v6/`, 写入 `<prefix>/v6/`; 如需清理还必须能删除 `<prefix>/v5/`. etcd root 或 broad namespace readwrite user 都可以使用, 推荐为选中 source 配置专用 `management-user`.

先 dry-run 并显式声明 type:

```bash
pemcast --config /etc/pemcast/config.yaml upgrade \
  --etcd-name default \
  --default-type tls-server \
  --target-type etcd-client=tls-client \
  --dry-run
```

执行时去掉 `--dry-run`. 命令会 snapshot 两个 active prefix, 按同一个 v5 revision exact-key 读取 active bundle, 用 v5 historical digest 验证 source, 按声明 type 重建 v6 semantic digest, stage destination bundle, 并在 source v5 pointer value + ModRevision 未变化时 CAS destination pointer. v6 active 已存在但不是本次结果时拒绝, 避免 mixed state.

默认保留 `/pemcast/v5/`. 只有全部 target postverify 通过且旧 v5 publisher 已停止或禁用后, 才执行:

```bash
pemcast --config /etc/pemcast/config.yaml upgrade \
  --etcd-name default \
  --default-type tls-server \
  --target-type etcd-client=tls-client \
  --delete-old-v5 \
  --yes
```

删除范围精确是 `<prefix>/v5/`. 仍在 watch v5 的旧 agent 会收到 active delete event; `retain` 保留本地 release, `fail` 报错. 它们不会自动切换到 v6. 不要在旧 publisher 仍可能写入时删除 v5, 否则可能出现协议分叉.

### v4/v5 到 v6 破坏式切换

pemcast v6 runtime 不读取, 不迁移和不兼容旧协议数据. `upgrade` 只提供 canonical v5 active 数据到 v6 的一次式迁移, 不支持 v4 及更早版本. 推荐切换顺序:

1. 停止或禁用旧 v5 publisher.
2. 初始化 v6 active reader, target bundle 和 publisher roles/users.
3. 执行 `upgrade --dry-run`, 确认 type 映射和 v5 -> v6 generation 对照.
4. 执行 `upgrade`, 默认保留 v5.
5. 将 agent 配置和镜像升级到 v6, 保持同一个 `agent.etcds[].prefix`.
6. 执行 `agent --once --dry-run`, 再执行一次同步或重启 watch agent.
7. 用 `etcdctl` 核对 v6 active/bundle 和未授权访问.
8. 确认所有消费端证书正常且旧客户端不再依赖 v5 后, 使用 `upgrade --delete-old-v5 --yes` 清理, 再按外部策略处理旧 roles/users.

## 校验与启动

```bash
pemcast --config /etc/pemcast/config.yaml agent --once --dry-run
pemcast --config /etc/pemcast/config.yaml agent --once
pemcast --config /etc/pemcast/config.yaml agent
```

使用失败自动重启的 supervisor, 并用 `SIGTERM` 或 `SIGINT` 停止. output path 应持久化, agent 不再维护独立 state directory.

非 dry-run agent 会自动创建每个 target 的 output root 与 `.pemcast`, 目录 mode 固定为 `0700`. 部署脚本不需要预创建这些路径. `--once --dry-run` 保持无本地写入, 不会创建 output path.

### 自引用服务首装

当 etcd 自身的 server TLS 也由 pemcast 管理时, 先通过外部签发流程获得真实证书并执行 `pemcast tools pack`, 再在 etcd 启动前执行:

```bash
pemcast --config /etc/pemcast/config.yaml \
  tools \
  seed --target etcd --pack-dir /secure/tmp/etcd-pack
```

seed 不访问 etcd, 不写 agent state, 不改变 active pointer. 它只物化本地 content-addressed release 和 `current`. 随后 etcd 只读挂载完整 output root, 与 agent 同时启动. pointer 缺失时使用默认 retain 行为的 agent 会保留本地 release 并等待首次 publish.

seed 不执行 hook; 服务重载由随后的 agent 或部署流程负责. 多 etcd 下 target ID 重名时, 用 `seed --etcd <name>` 指定 agent-local source.

本地 `current` 指向不同 generation 时, seed 默认拒绝. 只有停止 agent 后的显式人工救援才使用 `seed --force`; 随后正常 publish 同一 pack, 再启动 agent. 不要用固定自签证书, 指纹 fallback 或 `insecure-skip-verify` 来隐藏这个首装边界.

## 部署分层

通用 pemcast 部署脚本只负责运行工具容器, 挂载配置, 持久化 agent 数据和提供 hook 所需的控制通道. target id, output root, role 输出和 reload 策略全部由配置文件决定; 不要在通用部署脚本中引用具体 target 或预检某个 target 的证书文件.

消费者部署脚本只表达自己的挂载语义, 例如把 pemcast output namespace 挂载到 `/etc/<consumer>/tls`; 具体使用哪个 target 由消费者配置决定. 首次部署时先启动或同步 agent, 再启动必须立即读取证书的消费者, 或在 agent 完成同步后 reload/restart 消费者. 自引用的 etcd 例外: 先用真实证书 pack 执行 seed, 再让 etcd 与 agent 同时启动.

## 容器部署拓扑

### 推荐拓扑: host-level agent

在设备 host 上运行 pemcast agent, 输出 root 使用 host path:

```text
/var/lib/pemcast/nginx/
├── current -> .pemcast/releases/sha256-...
├── fullchain.pem -> current/fullchain.pem
├── privkey.pem -> current/privkey.pem
└── .pemcast/
```

每个 output root 只保留最近 3 个非 active release, `current` 指向的 release 永不删除. 本地 release 不是远端备份; 需要更长的回滚窗口时保留旧 pack 目录并重新 publish.

应用容器只读挂载完整 output root:

```bash
docker run --rm \
  -v /var/lib/pemcast/nginx:/etc/nginx/tls:ro \
  nginx:latest
```

应用读取:

```text
/etc/nginx/tls/current/fullchain.pem
/etc/nginx/tls/current/privkey.pem
/etc/nginx/tls/fullchain.pem
/etc/nginx/tls/privkey.pem
```

fsnotify 型消费者优先读取根级 role alias. generation 变化时 pemcast 会强制替换这些 alias 以产生 Create 事件; generation 未变化时只修复缺失或错误 alias.

挂载规则:

- 正确: 挂载 output root, 例如 `/var/lib/pemcast/nginx:/etc/nginx/tls:ro`.
- 正确: 消费多个 target 时挂载共同 output parent, 应用读取 `/etc/nginx/tls/<target-id>/current/fullchain.pem`.
- 错误: 挂载 `current`, 例如 `/var/lib/pemcast/nginx/current:/etc/nginx/tls`.
- 错误: 挂载 `current` 下的单个文件.
- 错误: Kubernetes subPath 指向 `current`.

原因: 挂载 root 时, 应用每次 open 都会解析 `current` symlink. 直接挂载 `current` 或 subPath 时, container runtime 可能在启动时固定旧 release, pemcast 后续切换 symlink 时应用看不到新证书.

选择容器内路径时使用消费者语义路径, 例如 `/etc/nginx/tls` 或 `/etc/api/tls`; 避免把主机数据目录的长路径原样暴露给应用, 也避免使用无归属的根目录挂载点.

### 可选拓扑: node agent container

如果 pemcast 必须以容器运行, 它应作为 node-level 控制组件, 而不是普通业务 sidecar:

```bash
docker run -d \
  --name pemcast \
  --restart unless-stopped \
  -v /etc/pemcast/config.yaml:/etc/pemcast/config.yaml:ro \
  -v /etc/pemcast/hooks:/etc/pemcast/hooks:ro \
  -v /var/lib/pemcast:/var/lib/pemcast \
  -v /var/run/docker.sock:/var/run/docker.sock \
  <pemcast-image-with-docker-cli> \
  pemcast agent --config /etc/pemcast/config.yaml
```

这个镜像必须能执行 hook 所需的 runtime CLI, 例如 `docker` 或 `podman`; CLI 可以内置在镜像中, 也可以在确认兼容后从受信任 host 只读挂载. 挂载 Docker socket, Podman socket 或 containerd socket 等价于高权限, 只应用于受信任的 node agent. 如果不接受该权限模型, 请使用 host-level agent 或让应用自身支持证书 reload.

### 受限拓扑: sidecar

pemcast 也可以作为业务 Pod 的 sidecar, 与应用共享同一个 output root. 这个模式只适合 hook 能够控制同 Pod 内应用的场景:

- 应用支持 file watcher 或 localhost reload API.
- Pod 开启 shared process namespace, hook 可以向应用进程发送信号.
- 应用和 pemcast 由同一个 supervisor 管理.

如果 sidecar 没有上述控制通道, 它只能更新文件, 不能可靠地重载其他容器中的进程. 大规模设备场景应优先使用 host-level agent 或 node agent container.

### 多消费者共享

同一台设备上多个容器可以只读挂载同一个 output root:

```bash
docker run -v /var/lib/pemcast/nginx:/etc/nginx/tls:ro gateway
docker run -v /var/lib/pemcast/nginx:/etc/api/tls:ro api
```

一个 fan-out hook 可以统一重载所有消费者. hook 是本机部署的一部分, 证书更新后由 pemcast 自动执行:

```bash
#!/bin/sh
set -eu

docker exec gateway nginx -s reload
docker kill --signal=HUP api
```

如果消费者需要不同权限或不同重载策略, 为它们配置不同 target 和不同 output root.

一个消费者需要多个 target 时, 可以只读挂载这些 target 的共同 output parent:

```bash
docker run \
  -v /var/lib/pemcast/output:/etc/nginx/tls:ro \
  nginx:latest
```

Nginx 在各自的 `server {}` 中选择具体 target:

```nginx
ssl_certificate     /etc/nginx/tls/example.com/current/fullchain.pem;
ssl_certificate_key /etc/nginx/tls/example.com/current/privkey.pem;
```

这种挂载不会固定 `current`; 每次应用 open 仍会经过对应 target root 的 `current` symlink.

## Hook 示例

systemd 服务:

```bash
#!/bin/sh
exec systemctl reload nginx
```

Docker 容器:

```bash
#!/bin/sh
exec docker exec gateway nginx -s reload
```

容器里的 nginx 若不是用默认路径的配置启动 (例如 `nginx -c /data/deploy/nginx/nginx.conf`), `nginx -t` 和 `nginx -s reload` 都必须带同一个 `-c`: 不带 `-c` 的 `-t` 校验的是镜像自带的默认配置, 永远通过, 与正在运行的配置无关. 部署脚本也要注意, `docker compose up -d` 不会因为 bind mount 的 conf 变化重建容器, 改完 conf 必须显式 reload:

```bash
docker exec gateway nginx -t -c /data/deploy/nginx/nginx.conf
docker exec gateway nginx -s reload -c /data/deploy/nginx/nginx.conf
```

向 Docker 容器发送信号:

```bash
#!/bin/sh
exec docker kill --signal=HUP api
```

Podman 容器:

```bash
#!/bin/sh
exec podman exec gateway nginx -s reload
```

同容器 supervisor 模式:

```bash
#!/bin/sh
exec kill -HUP 1
```

简单的一两条命令可以直接使用 shell `path` 加 `args`, 不需要独立脚本文件:

```yaml
hook:
  path: /bin/bash
  args:
    - -c
    - |
      set -eu
      docker exec gateway nginx -t -c /data/deploy/nginx/nginx.conf
      docker exec gateway nginx -s reload -c /data/deploy/nginx/nginx.conf
```

当 hook 出现分支逻辑, 需要复用, 或需要独立测试时, 再拆成可执行脚本. 无论内联还是脚本, 都必须保持幂等.

所有 hook 都必须幂等. 如果 hook 失败, pemcast 保留已启用的 release, 记录进程内 pending hook, 重试前先复核本地 release, 并按独立指数退避执行 hook. pemcast 不向 etcd 回报设备状态.

## Hook 契约

hook 的 `path` 直接执行, 不额外经过 shell; 需要 shell 时显式把 `path` 配置为 `/bin/sh` 或 `/bin/bash` 并在 `args` 中传入 `-c` 与脚本. hook 进程接收:

```text
PEMCAST_SOURCE
PEMCAST_TARGET
PEMCAST_GENERATION
PEMCAST_PREVIOUS_GENERATION
PEMCAST_ETCD_REVISION
PEMCAST_RELEASE_DIR
PEMCAST_CURRENT_DIR
PEMCAST_CHANGED_FILES
PEMCAST_BUNDLE_SHA256
```

stdin 中的 JSON 使用 `source`, `target-id`, `generation`, `previous-generation`, `etcd-revision`, `release-dir`, `current-dir`, `changed-files`, `bundle-sha256` 和 `activated-at` 字段. hook 在启用后运行, 必须幂等.

hook 默认只获得固定 `PATH` 和 `PEMCAST_*` 事件变量. `hook.pass-environment` 是显式放行的现有环境变量名列表. hook 输出收集上限为 4096 bytes, timeout 会终止整个 process group.

`PEMCAST_PREVIOUS_GENERATION` 是切换前的 active generation, 首次启用为空, generation 未变化时等于当前 generation. `PEMCAST_CHANGED_FILES` 只列出本次 activation 内容发生变化的 public alias, 逗号分隔; generation 未变化时为空. `hook.timeout` 默认 30s, 配置 hook path 时必须为正数.

## 诊断

```bash
pemcast --config /etc/pemcast/config.yaml status --json
readlink -f /etc/nginx/tls/current
cat /etc/nginx/tls/current/.pemcast-digest
stat -c '%a %U:%G %n' /etc/nginx/tls/current/privkey.pem
```

失败分类:

- etcd connect/read/watch: endpoint, authentication, TLS 或 compaction;
- fetch/hash/manifest/TLS validity: 远端 bundle 畸形或不完整;
- lock: 同一个 output root 已有 agent 进程;
- deploy: output 权限, release 完整性或文件系统失败;
- hook timeout/nonzero: executable, authorization 或下游服务失败.

回滚使用旧 pack 目录重新执行 `pemcast publish`, 把 active pointer CAS 回完整的旧 content-addressed generation. 需要时 pemcast 会重建已被 prune 的本地 release. 删除 pointer 永远不会删除本地文件: `retain` 继续提供服务, `fail` 报告删除.

手工恢复前先停止持有 `agent.lock` 的 agent, 修复完整 release 和 symlink, 再重启并对目标 generation 执行 dry-run. 正常运行期间不要编辑 `.pemcast` 内部结构.
