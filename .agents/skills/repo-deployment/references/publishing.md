# 发布 pemcast v6 bundle

etcd namespace prefix 默认 `/pemcast`. pack CLI 通过 `--etcd-prefix` 配置, publish 与 agent 共用 `agent.etcds[]` 中对应 entry 的 prefix. 固定子协议是 `/v6`:

```text
/pemcast/v6/active/nginx = sha256-<bundle-digest>
/pemcast/v6/bundles/nginx/sha256-<bundle-digest> = complete JSON bundle
```

generation 由 bundle 内容计算, 操作者不手工命名. 单 key JSON 将证书材料 base64 内联, 完整 encoded value 最大 1 MiB.

```mermaid
flowchart TD
    material["tls-server / tls-client / trust 材料"] --> pack["pemcast tools pack"]
    pack --> artifacts["bundle.json + pack.json"]
    artifacts --> publish["pemcast publish"]
    publish --> validate["独立重算 hash, digest, generation 与证书语义"]
    validate --> stage["bundle absent 则 immutable stage"]
    stage --> existing{"bundle 已存在?"}
    existing -->|"bytes 不一致"| stop["拒绝执行"]
    existing -->|"bytes 相同"| capture["捕获 active value + ModRevision"]
    stage --> capture
    capture --> pointer["active pointer CAS"]
    pointer --> dryrun["agent --once --dry-run"]
```

## pack

```bash
pemcast tools pack \
  --type tls-server \
  --etcd-prefix /pemcast \
  --target nginx \
  --certificate fullchain.pem \
  --private-key privkey.pem \
  --output-dir /secure/tmp/nginx-pack
```

`pack` 不访问 etcd, 会执行:

1. 读取与 type 匹配的证书材料.
2. 校验 identity chain/key 语义或 trust bundle 的 CA-only 语义.
3. 计算每个文件 SHA-256 和包含 type/role 的 whole-bundle digest.
4. 推导 `sha256-<digest>` generation.
5. 生成 canonical deterministic `bundle.json`.
6. 生成最小 `pack.json` (`pemcast-pack/v1`), 只包含 schema, etcd prefix, target ID, type 和 generation.

输出目录结构:

```text
/secure/tmp/nginx-pack/
├── bundle.json
└── pack.json
```

输出目录必须不存在. `tls-server` 与 `tls-client` 的 `bundle.json` 包含私钥, 权限为 0600; 整个 pack 目录应保存在受限存储中并在使用后清理.

`pemcast tools pack` 会在写盘前完整校验 pack. `pack.json` 只保存无法从 bundle 推导的发布位置和人可读身份字段; file hash, role, active key 和 bundle key 都从 `bundle.json` 推导.

`tls-client` 使用相同的 `--certificate` 和 `--private-key` 输入, 但会按 clientAuth 用途校验. `trust` 使用 `--ca ca-bundle.pem`, 只分发 CA trust bundle, 不包含私钥:

```bash
pemcast tools pack \
  --type trust \
  --etcd-prefix /pemcast \
  --target internal-ca \
  --ca ca-bundle.pem \
  --output-dir /secure/tmp/internal-ca-pack
```

PKCS12 和合并 PEM 是 output 侧派生物, pack 不接受密码, 不生成 keystore/truststore, bundle 中也不包含这些派生文件. 需要文件型 store 时在 agent target 的 `output.pkcs12` 中配置; 需要单文件 key + chain 时在 `output.combined-pem` 中配置.

## 推荐 publish

`pemcast publish` 复用指定 `agent.etcds[]` entry 的 endpoints, TLS 和 timeout. `--etcd-name` 必填, 不做 default 或第一个 entry 的隐式选择. 该 entry 的 `management-user` 直接作为管理凭据:

```bash
pemcast --config /etc/pemcast/config.yaml publish \
  --etcd-name default \
  --pack-dir /secure/tmp/nginx-pack
```

也可以使用配置文件:

```bash
pemcast --config /etc/pemcast/publish.yaml publish \
  --etcd-name default \
  --pack-dir /secure/tmp/nginx-pack
```

默认配置中的 `user` 与 `management-user` 由 cfgm 展开 `${ETCDCTL_USER}`. 值使用 etcdctl 的 `username:password` 格式, 并按第一个冒号切分, 密码可以继续包含冒号. 多 tenant source 必须显式配置自己的凭据.

`publish` 会:

1. 严格解析 `pack.json`, 拒绝 unknown member.
2. 严格解码 `bundle.json`, 重算每个文件 hash, whole digest, generation 和证书语义.
3. 校验 `pack.json` 的 type 和 generation 与 bundle 一致.
4. 拒绝 pack prefix 与选中 `agent.etcds[].prefix` 不一致.
5. Stage immutable bundle; 同 generation 已存在时要求 bytes 完全相同.
6. 捕获 active value 与 ModRevision.
7. active 已等于目标 generation 时返回 no-op.
8. 首次发布用 `create(active) = 0` CAS; 更新用 active value + ModRevision CAS.
9. etcd transaction success 即表示本次 CAS commit 成功.

bundle stage 可能留下未被引用的孤儿 bundle. 这是允许的中间状态; active pointer CAS 是唯一发布 commit point. 并发冲突时命令失败退出, 重新执行同一 pack 是安全操作. 若本次 CAS 成功后另一个合法发布立即覆盖 active pointer, 本次命令仍返回 published.

## v5 到 v6 upgrade

当同一个 etcd prefix 中仍有 canonical v5 active bundle 时, 可以用顶层 `pemcast upgrade` 做一次式迁移. 它与 `publish` 平级, 不是离线 tools 命令.

```bash
pemcast --config /etc/pemcast/config.yaml upgrade \
  --etcd-name default \
  --default-type tls-server \
  --target-type etcd-client=tls-client \
  --dry-run
```

upgrade 只迁移 v5 active pointer 指向的 bundle, 不迁移历史 generation. source v5 bundle 必须是当时产品路径的 canonical `fullchain.pem + privkey.pem`; 更宽泛的 v5 manifest 语法不会被猜测迁移. v5 没有目标 type 语义, 必须用 `--default-type` 和 `--target-type` 显式声明为 `tls-server` 或 `tls-client`.

迁移时 v6 generation 不是从 v5 generation 变换而来, 而是从已验证的原始证书材料按 v6 semantic digest 重建. 因此同一份材料的 v5 generation 与 v6 generation 必然不同.

实际执行的 commit 条件同时包含:

- source v5 active value 仍是 snapshot 时的 generation.
- source v5 active ModRevision 仍是 snapshot 时的值.
- destination v6 active 仍不存在, 或已经等于幂等重跑的预期结果.
- destination bundle 同 generation 时 bytes 完全相同.

默认保留 `/prefix/v5/` 作为回滚窗口. 只有 postverify 全部通过并显式提供 `--delete-old-v5 --yes` 时才删除, 且范围精确为 `/prefix/v5/`. 删除前必须停止或禁用旧 v5 publisher; 仍在 watch v5 的旧客户端会收到 delete event, 不会自动切换到 v6.

## 历史 bundle prune

先使用纯读报告观察非 active identity bundle:

```bash
pemcast --config /etc/pemcast/config.yaml prune \
  --etcd-name example \
  --retention 720h \
  --dry-run
```

`retention` 从 identity chain 中最早过期的证书开始计算. active generation 和 trust bundle 永不自动删除; target 缺少 active pointer 时也跳过. 证书 artifact 是重放和排障材料, 其保留策略不由这个命令决定.

确认报告后才可显式执行:

```bash
pemcast --config /etc/pemcast/config.yaml prune \
  --etcd-name example \
  --retention 720h \
  --delete
```

删除是 exact bundle key 加 active pointer value+ModRevision 条件事务, 不是 prefix delete. 并发 active 变化时命令失败并要求重试.

## 手动 etcdctl fallback

仅在应急, 审计或明确不使用 Go client 时使用:

```bash
ETCDCTL_ENDPOINTS='https://etcd.example:2379' \
ETCDCTL_USER='publisher-ci:<password>' \
bash .agents/skills/repo-deployment/scripts/publish-v6.sh \
  --pack-dir /secure/tmp/nginx-pack
```

要求:

- etcdctl 3.7+.
- jq, base64, cmp, sha256sum 和 openssl.
- TLS 参数复用 `ETCDCTL_CACERT`, `ETCDCTL_CERT` 和 `ETCDCTL_KEY`.

helper 读取 `pack.json` + `bundle.json`, 重算 semantic digest 和 generation, 再执行 stage + pointer CAS; bundle key 已存在时要求远端 bytes 与本地 `bundle.json` 完全相同. 它维护与 `pemcast publish` 相同的 v6 invariant, 但不是产品镜像的一部分, 也不是 CI 默认路径.

## 发布后验证

native publish 的 etcd transaction success 即是提交验证. 如需查看当前 active:

```bash
etcdctl get /pemcast/v6/active/nginx --print-value-only
etcdctl get "/pemcast/v6/bundles/nginx/$(etcdctl get /pemcast/v6/active/nginx --print-value-only)" \
  --print-value-only | jq -r '.schema'
```

在消费者节点执行:

```bash
pemcast --config /etc/pemcast/config.yaml agent --once --dry-run
pemcast --config /etc/pemcast/config.yaml agent --once
pemcast --config /etc/pemcast/config.yaml status --json
```

确认 local current digest 与远端 generation 的 digest 一致. watch 模式会自动触发 reconcile; `agent --once` 用于显式同步.

## CI 中直接发布

发布镜像包含 linux/amd64 `pemcast`. GitHub Actions 已有 Docker 服务, 不需要提取二进制, 安装 Go, 使用 ORAS, etcdctl, jq 或配置 GHCR 凭据:

```bash
_image="ghcr.io/lwmacct/260907-pemcast:<version>"
_work="$(mktemp -d)"

docker run --rm --platform linux/amd64 \
  --volume "${CERTBOT_OUTPUT_DIR}/cert:/certs:ro" \
  --volume "${_work}:/work" \
  "${_image}" \
  pemcast tools pack \
    --type tls-server \
    --etcd-prefix /pemcast \
    --target nginx \
    --certificate /certs/fullchain.pem \
    --private-key /certs/privkey.pem \
    --output-dir /work/pack

docker run --rm --platform linux/amd64 \
  --volume "${_work}:/work:ro" \
  --volume "${PEMCAST_CONFIG}:/config.yaml:ro" \
  "${_image}" \
  pemcast --config /config.yaml publish \
    --etcd-name default --pack-dir /work/pack
```

如果 etcd 使用 mTLS, 在配置中引用容器内可见的 CA/client cert/key 路径, 并把对应文件挂载进容器. 使用 exact version tag 或 digest.

## 回滚

回滚是重新执行旧 pack 的 pointer CAS, 不重写 bundle:

```bash
pemcast --config /etc/pemcast/config.yaml publish \
  --etcd-name default \
  --pack-dir /secure/archive/nginx-pack-sha256-old
```

如果旧 pack 目录没有保留, 使用当时完全相同的证书材料和 type 重新 `pemcast tools pack`; deterministic generation 与 bundle bytes 会相同. 不建议只凭 generation 字符串盲写 pointer. 回滚后执行 `agent --once --dry-run` 和 `agent --once`.

## 运维规则

- 不修改已存在的 generation; 同 key 不同 bytes 必须失败.
- 不手工指定或复用 generation 名.
- 不绕过 `pemcast publish` 或手动 helper 直接写 active pointer, 除非正在处理已确认的 etcd 故障.
- pack 目录包含私钥 bundle, 只能存放在 0700 目录和受限存储中.
- 远端历史 bundle 使用 `pemcast prune` 显式清理; 必须永远保留 active generation, 且不按证书过期时间自动清理 trust bundle.
- pemcast 镜像不包含 etcdctl 或 jq; 手动 helper 由执行环境自行提供依赖.
