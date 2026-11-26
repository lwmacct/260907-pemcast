#!/usr/bin/env bash

set -euo pipefail

_repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
_binary="${PEMCAST_BINARY:-${_repo_root}/.local/pemcast-multi-source-integration}"
_etcd_image="${ETCD_IMAGE:-gcr.io/etcd-development/etcd:v3.7.2}"
_container="pemcast-multi-source-etcd-$$"
_work_dir="$(mktemp -d)"
_agent_pid=""

__cleanup() {
	if [[ -n "${_agent_pid}" ]]; then
		kill "${_agent_pid}" >/dev/null 2>&1 || true
		wait "${_agent_pid}" >/dev/null 2>&1 || true
	fi
	docker rm -f "${_container}" >/dev/null 2>&1 || true
	rm -rf "${_work_dir}"
}

__main() {
	(cd "${_repo_root}" && go build -o "${_binary}" ./cmd/pemcast)

	docker rm -f "${_container}" >/dev/null 2>&1 || true
	docker run -d --name "${_container}" \
		-p 127.0.0.1::2379 \
		"${_etcd_image}" \
		etcd \
		--listen-client-urls=http://0.0.0.0:2379 \
		--advertise-client-urls=http://127.0.0.1:2379 \
		--auth-token-ttl=1 \
		>/dev/null
	trap __cleanup EXIT HUP INT TERM

	_etcd_port="$(
		docker port "${_container}" 2379/tcp |
			awk '$1 ~ /^127\.0\.0\.1:/ {split($1, _part, ":"); print _part[2]; exit}'
	)"
	test -n "${_etcd_port}"
	_endpoint="http://127.0.0.1:${_etcd_port}"

	export ETCDCTL_ENDPOINTS="${_endpoint}"
	etcdctl endpoint status >/dev/null
	etcdctl user add root:root-multi-source >/dev/null
	etcdctl user grant-role root root >/dev/null
	etcdctl auth enable >/dev/null
	export ETCDCTL_USER=root:root-multi-source

	printf '%s\n' \
		root-multi-source \
		agent-tenant-a-password \
		publisher-tenant-a-password |
		bash "${_repo_root}/.agents/skills/repo-deployment/scripts/init-rbac.sh" \
			--etcd-prefix /pemcast/tenants/tenant-a \
			--agent-user agent-tenant-a \
			--publisher-user publisher-tenant-a \
			shared >/dev/null
	printf '%s\n' \
		root-multi-source \
		agent-tenant-b-password \
		publisher-tenant-b-password |
		bash "${_repo_root}/.agents/skills/repo-deployment/scripts/init-rbac.sh" \
			--etcd-prefix /pemcast/tenants/tenant-b \
			--agent-user agent-tenant-b \
			--publisher-user publisher-tenant-b \
			shared >/dev/null

	openssl req -x509 -newkey ed25519 -nodes -subj '/CN=tenant-a.example' -days 30 \
		-addext 'basicConstraints=critical,CA:FALSE' \
		-keyout "${_work_dir}/tenant-a-key.pem" \
		-out "${_work_dir}/tenant-a-cert.pem" >/dev/null 2>&1
	openssl req -x509 -newkey ed25519 -nodes -subj '/CN=tenant-b.example' -days 30 \
		-addext 'basicConstraints=critical,CA:FALSE' \
		-keyout "${_work_dir}/tenant-b-key.pem" \
		-out "${_work_dir}/tenant-b-cert.pem" >/dev/null 2>&1

	"${_binary}" tools pack \
		--type tls-server --target shared \
		--certificate "${_work_dir}/tenant-a-cert.pem" \
		--private-key "${_work_dir}/tenant-a-key.pem" \
		--etcd-prefix /pemcast/tenants/tenant-a \
		--output-dir "${_work_dir}/pack-tenant-a" >/dev/null
	"${_binary}" tools pack \
		--type tls-server --target shared \
		--certificate "${_work_dir}/tenant-b-cert.pem" \
		--private-key "${_work_dir}/tenant-b-key.pem" \
		--etcd-prefix /pemcast/tenants/tenant-b \
		--output-dir "${_work_dir}/pack-tenant-b" >/dev/null

	_generation_tenant_a="$(jq -er .generation "${_work_dir}/pack-tenant-a/metadata.json")"
	_generation_tenant_b="$(jq -er .generation "${_work_dir}/pack-tenant-b/metadata.json")"

	cat >"${_work_dir}/agent.yaml" <<YAML
agent:
  etcds:
    - name: tenant-a
      endpoints: ${_endpoint}
      prefix: /pemcast/tenants/tenant-a
      user: agent-tenant-a:agent-tenant-a-password
      management-user: publisher-tenant-a:publisher-tenant-a-password
      dial-timeout: 1s
      request-timeout: 2s
    - name: tenant-b
      endpoints: ${_endpoint}
      prefix: /pemcast/tenants/tenant-b
      user: agent-tenant-b:agent-tenant-b-password
      management-user: publisher-tenant-b:publisher-tenant-b-password
      dial-timeout: 1s
      request-timeout: 2s
  watch:
    progress-interval: 100ms
    progress-timeout: 600ms
  targets:
    - id: shared
      etcd: tenant-a
      type: tls-server
      output:
        root: ${_work_dir}/tenant-a
      hook:
        path: /bin/true
        timeout: 2s
    - id: shared
      etcd: tenant-b
      type: tls-server
      output:
        root: ${_work_dir}/tenant-b
      hook:
        path: /bin/true
        timeout: 2s
YAML

	"${_binary}" --config "${_work_dir}/agent.yaml" config validate
	"${_binary}" --config "${_work_dir}/agent.yaml" agent \
		>"${_work_dir}/agent.log" 2>&1 &
	_agent_pid=$!
	sleep 1

	"${_binary}" --config "${_work_dir}/agent.yaml" publish \
		--etcd-name tenant-a --pack-dir "${_work_dir}/pack-tenant-a" >/dev/null

	"${_binary}" --config "${_work_dir}/agent.yaml" publish \
		--etcd-name tenant-b --pack-dir "${_work_dir}/pack-tenant-b" >/dev/null

	_deadline=$((SECONDS + 15))
	while ((SECONDS < _deadline)); do
		_status="$("${_binary}" --config "${_work_dir}/agent.yaml" status --json 2>/dev/null || true)"
		_tenant_a_digest="$(jq -er '.targets[0].current["local-digest"] // empty' <<<"${_status}" 2>/dev/null || true)"
		_tenant_b_digest="$(jq -er '.targets[1].current["local-digest"] // empty' <<<"${_status}" 2>/dev/null || true)"
		if [[ "${_tenant_a_digest}" == "${_generation_tenant_a#sha256-}" &&
			"${_tenant_b_digest}" == "${_generation_tenant_b#sha256-}" ]]; then
			break
		fi
		sleep 0.2
	done

	test "${_tenant_a_digest}" = "${_generation_tenant_a#sha256-}"
	test "${_tenant_b_digest}" = "${_generation_tenant_b#sha256-}"
	if grep -q 'invalid auth token' "${_work_dir}/agent.log"; then
		cat "${_work_dir}/agent.log" >&2
		printf '%s\n' 'multi-source agent logged an invalid auth token' >&2
		return 1
	fi

	printf '%s\n' "multi-source integration ok: ${_generation_tenant_a} ${_generation_tenant_b}"
}

__main "$@"
