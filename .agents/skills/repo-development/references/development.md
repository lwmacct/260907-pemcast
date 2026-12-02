# pemcast 开发

## 基线

```bash
go test ./...
go vet ./...
go test -race ./...
go run ./cmd/pemcast --help
go run ./cmd/pemcast config example
go run ./cmd/pemcast --config config/config.yaml config validate
go run ./cmd/pemcast --config config/config.yaml status --json
bash scripts/integration-etcd.sh
bash scripts/integration-etcd-multi-source.sh
bash scripts/integration-etcd-seed.sh
bash scripts/integration-etcd-upgrade.sh
bash scripts/integration-etcd-prune.sh
```

GitHub CI 会在 push 和 pull request 上运行 test, vet, race 和真实 etcd 3.7.2 集成测试. 本地集成脚本会启动临时 etcd 容器, 并要求 Docker, etcdctl, jq 和 openssl.

## 生成配置

`config/config.example.yaml` 由 `internal/config` 测试生成并纳入版本管理. 修改 schema, default, description, type 或 cfgm option 后运行:

```bash
go test ./internal/config
```

然后检查并提交更新后的 example. 不要把它当作 source of truth 手工编辑.

默认运行配置不携带 target; `ExampleConfig()` 专门为 `config example` 提供 nginx 示例. 修改时保持这两者分离.

环境变量值使用完整 schema path. struct, slice 和 map 是 JSON; scalar 和 duration 是字符串. `agent.etcds[].endpoints` 是逗号分隔字符串, 默认 source 由 cfgm 展开 `${ETCDCTL_ENDPOINTS}`. `user` 与 `management-user` 使用 `username:password`, 按第一个冒号切分; 默认 source 二者由 cfgm 展开 `${ETCDCTL_USER}`.

## 修改地图

- CLI/生命周期: 检查 `cmd/pemcast`, `internal/appcmd/agent`, `internal/appcmd/tools/pack`, `internal/appcmd/publish`, `internal/appcmd/upgrade`, `internal/appcmd/tools/seed` 和 `internal/appcmd/status`. 保持 signal cancellation, once/watch 行为和 output root 锁生命周期.
- 配置: 修改 `internal/config/config.go` 与 `validation.go`, 并覆盖 path 安全, mode, duration, etcd name, target 引用, 同一 etcd 内 target 唯一性, output root 重叠, `output.group` 的 gid 范围, role output, `output.pkcs12`, `output.combined-pem` 和 hook 环境变量名. `agent.etcds[].user` 是 agent 凭据; `management-user` 是管理命令凭据. 校验 etcd name, endpoint 分割, target 引用, 同一 etcd 内 target 唯一性, 全局 output root 重叠, PKCS12 默认 name/mode/profile, identity 非空密码, trust 可空密码, 合并 PEM 仅限 identity, 以及派生文件名与 role 文件不重名.
- 远端协议: 保持可配置 etcd prefix, 固定 `/v6/active/<target-id>` 与 `/v6/bundles/<target-id>/<generation>` layout, active-prefix snapshot/watch, exact-key bundle fetch, 1 MiB 单 key bundle 限制, 严格 JSON, type/role/encoding 校验, generation/digest 匹配, 以及从同一个 snapshot revision 起监听并丢弃不超过该 revision 的重复事件. 真实 etcd CI 已覆盖 active snapshot, staged publish, agent once, watch 更新和 auth token 过期后的空闲 watch.
- bundle 校验: 保持 digest 逻辑独立于 etcd 和 deployment. 测试 manifest 拒绝, semantic digest 顺序和稳定性, base64 解码, 文件 hash, key mismatch, type/role mismatch, chain 顺序, EKU, CA-only trust, encoding mismatch, size limit 和 validity 边界.
- reconcile: 覆盖 changed/unchanged digest, dry-run, pending hook retry, validity 边界, hook previous-generation/changed-files, concurrency, snapshot 缺失 target 和两种 delete policy. 保持 consumer-side 接口便于 fake 注入.
- deployment: 保持排序 flock, staging, fsync, rename, content-addressed release, release 完整性校验, 原子 relative symlink 切换, active-release 保留和最近 3 个非 active release 保留. `output.group` 决定目录 mode 和整棵树的组属主: 未配置时 `0700` root, 配置后目录 `0750` 并 chgrp 到该 gid. `output.pkcs12` 在 `internal/keystore` 中由已校验的 PEM 派生, 使用 bundle digest + kind + password 的确定性 seed; `output.combined-pem` 在 `internal/pemstore` 中由已校验 identity PEM 派生, 私钥规范化为 PKCS#8. release identity 是 `sha256-<bundle-digest>[-<derivation-digest>]`, derivation 覆盖 group, role mode 和派生文件, 派生 release 写 `.pemcast-derivation` marker. 修改 group/密码/profile/name/mode/合并 PEM 配置必须创建新 immutable release, 不能原地改写. 派生文件必须参与 byte 校验, mode 校验, group 校验, 根级 alias 和 `changed-files`.
- hook: 保持直接执行, 最小环境, event schema, process group 超时, 输出限额和严格 JSON; hook timeout 默认 30s 且配置 path 时必须为正数, hook 失败使用进程内 pending 状态与独立退避, 不写 state 文件.
- pack: 保持本地 key pair 校验, content-addressed generation, deterministic canonical bundle, 安全输出目录, 两文件 `bundle.json` + `pack.json`, pack manifest 不暴露私钥, 严格 pack 读取与写前校验, 以及手动 etcdctl helper 从 bundle 重算 generation. PKCS12 和合并 PEM 是 output 侧派生物, 不要把 keystore/truststore, 合并 PEM 或密码加入 bundle, pack manifest 或 generation.
- publisher: 保持 `publish --pack-dir` 的独立 pack 校验, prefix/keyspace 校验, immutable bundle staging, existing bundle exact match 和 active pointer value+ModRevision CAS. etcd transaction success 是唯一提交判定, 不做会被后续合法发布干扰的 post-CAS read-back. 手动 etcdctl helper 只作为 repo-deployment skill 的 fallback, 不进入产品镜像.
- upgrade: 保持 canonical v5 active-only 迁移, historical v5 digest 校验, 显式 type map, v6 semantic 重建, immutable staging, source v5 pointer value+ModRevision 参与 destination CAS, postverify 后才可精确删除 `/v5/`, 且 dry-run 零写入. 旧协议 decoder 放在 `internal/upgrade/legacy`, 不进入 v6 runtime 包; 每个发布二进制只包含上一个版本到当前版本的迁移实现.
- prune: 保持显式 lifecycle 命令, 不使用 etcd lease. dry-run 零写入; active 和 trust 永不自动删除; identity 取证书链最早 NotAfter 加 retention; 删除必须使用 exact bundle key 并确认 active pointer value+ModRevision 未变化; malformed bundle 失败而不是跳过.
- seed: 保持离线语义, 复用 pack 和 target 校验, 获取 output root lock, 创建 deterministic release; 同 digest no-op, 不同 digest 必须显式 `--force`, 且永不写 agent state 或远端 pointer.
- status: 保持只读, 不联系 etcd, 不创建目录, 不输出证书内容或凭据.

不要为尚未需要的能力提前增加接口; 新接口应从 controller 或命令的实际测试边界自然产生.

## 构建与发布

```bash
go build ./cmd/pemcast
```

GitHub publish workflow 会构建 static linux/amd64 binary, 注入 version 变量, 用 UPX 压缩, 校验 version, 构建并推送 GHCR image. 不要手工编辑生成的 version metadata.

交付前对已修改 Go 文件运行 `gofmt`, 开发中运行针对性测试, 最后运行 `go test ./...`, 检查受影响的 CLI/config 行为和生成配置变化. 协议或部署行为变化要同步更新对应 skill reference 与 README.
