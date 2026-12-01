#!/usr/bin/env bash

set -euo pipefail

_repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
_binary="${PEMCAST_BINARY:-${_repo_root}/.local/pemcast-pkcs12-verify}"
_work_dir="$(mktemp -d)"
_password="pemcast-pkcs12-verify-password"
_java_versions="${PEMCAST_JAVA_VERSIONS:-17 21 25}"
_etcd_prefix="/pemcast"

__cleanup() {
	if [ -d "${_work_dir}" ]; then
		find "${_work_dir}" -mindepth 1 -delete
		rmdir "${_work_dir}"
	fi
}

__build() {
	(cd "${_repo_root}" && go build -o "${_binary}" ./cmd/pemcast)
}

__generate_identity() {
	local _name="$1"
	local _key_type="$2"
	local _directory="$3"
	local _key_arguments=()

	if [ "${_key_type}" = "rsa" ]; then
		_key_arguments=(-newkey rsa:2048)
	else
		_key_arguments=(-newkey ec -pkeyopt ec_paramgen_curve:P-256)
	fi

	openssl req -x509 "${_key_arguments[@]}" -nodes -subj "/CN=${_name}" -days 30 \
		-addext 'basicConstraints=critical,CA:FALSE' \
		-addext 'keyUsage=critical,digitalSignature' \
		-addext 'extendedKeyUsage=clientAuth' \
		-keyout "${_directory}/privkey.pem" -out "${_directory}/fullchain.pem" >/dev/null 2>&1
}

__generate_trust() {
	local _directory="$1"

	openssl req -x509 -newkey rsa:2048 -nodes -subj '/CN=pemcast-pkcs12-verify-ca' -days 30 \
		-addext 'basicConstraints=critical,CA:TRUE' \
		-addext 'keyUsage=critical,keyCertSign,cRLSign' \
		-keyout "${_directory}/ca-key.pem" -out "${_directory}/ca-bundle.pem" >/dev/null 2>&1
}

__pack_identity() {
	local _target="$1"
	local _directory="$2"

	"${_binary}" tools pack \
		--type tls-client \
		--target "${_target}" \
		--certificate "${_directory}/fullchain.pem" \
		--private-key "${_directory}/privkey.pem" \
		--etcd-prefix "${_etcd_prefix}" \
		--output-dir "${_directory}/pack" >/dev/null
}

__pack_trust() {
	local _target="$1"
	local _directory="$2"

	"${_binary}" tools pack \
		--type trust \
		--target "${_target}" \
		--ca "${_directory}/ca-bundle.pem" \
		--etcd-prefix "${_etcd_prefix}" \
		--output-dir "${_directory}/pack" >/dev/null
}

__write_identity_config() {
	local _path="$1"
	local _target="$2"
	local _root="$3"
	local _profile="$4"

	cat >"${_path}" <<YAML
agent:
  etcds:
    - name: default
      prefix: ${_etcd_prefix}
      endpoints: http://127.0.0.1:2379
  targets:
    - id: ${_target}
      etcd: default
      type: tls-client
      delete-policy: retain
      output:
        root: ${_root}
        files:
          certificate-chain:
            name: fullchain.pem
            mode: "0644"
          private-key:
            name: privkey.pem
            mode: "0600"
        pkcs12:
          name: keystore.p12
          mode: "0600"
          password: "${_password}"
          profile: ${_profile}
        combined-pem:
          name: identity.pem
          mode: "0600"
      validation:
        minimum-validity: 1h
      hook:
        path: /bin/true
        args: []
        timeout: 5s
        pass-environment: []
YAML
}

__write_trust_config() {
	local _path="$1"
	local _target="$2"
	local _root="$3"

	cat >"${_path}" <<YAML
agent:
  etcds:
    - name: default
      prefix: ${_etcd_prefix}
      endpoints: http://127.0.0.1:2379
  targets:
    - id: ${_target}
      etcd: default
      type: trust
      delete-policy: retain
      output:
        root: ${_root}
        files:
          ca-certificate:
            name: ca-bundle.pem
            mode: "0644"
        pkcs12:
          name: truststore.p12
          mode: "0644"
      validation:
        minimum-validity: 1h
      hook:
        path: /bin/true
        args: []
        timeout: 5s
        pass-environment: []
YAML
}

__seed() {
	local _config="$1"
	local _target="$2"
	local _pack="$3"

	"${_binary}" --config "${_config}" tools seed \
		--target "${_target}" --pack-dir "${_pack}" >/dev/null
}

__verify_with_java() {
	local _java="$1"
	local _directory="$2"
	local _image="eclipse-temurin:${_java}-jdk"

	tar -cf - -C "${_directory}" . |
		docker run -i --rm -e PKCS12_PASSWORD="${_password}" "${_image}" sh -c '
			set -eu
			mkdir -p /work
			tar -xf - -C /work
			for _keystore in /work/keystore-*.p12; do
				keytool -list -keystore "${_keystore}" \
					-storepass:env PKCS12_PASSWORD -storetype PKCS12 >/tmp/keystore.log
				grep -q "PrivateKeyEntry" /tmp/keystore.log
			done
			keytool -list -keystore /work/truststore.p12 \
				-storepass "" -storetype PKCS12 >/tmp/truststore.log
			grep -q "trustedCertEntry" /tmp/truststore.log
		'
}

__main() {
	trap __cleanup EXIT HUP INT TERM

	command -v docker >/dev/null || {
		echo "docker is required for PKCS12 Java verification" >&2
		exit 1
	}
	command -v openssl >/dev/null || {
		echo "openssl is required for PKCS12 Java verification" >&2
		exit 1
	}

	mkdir -p "${_work_dir}/docker-config"
	export DOCKER_CONFIG="${_work_dir}/docker-config"

	__build

	local _trust_directory="${_work_dir}/trust"
	mkdir -p "${_trust_directory}"
	__generate_trust "${_trust_directory}"
	__pack_trust "pkcs12-verify-trust" "${_trust_directory}"
	__write_trust_config \
		"${_work_dir}/trust.yaml" "pkcs12-verify-trust" "${_work_dir}/tls-trust"
	__seed "${_work_dir}/trust.yaml" "pkcs12-verify-trust" "${_trust_directory}/pack"
	test -f "${_work_dir}/tls-trust/current/truststore.p12"
	test "$(stat -c %a "${_work_dir}/tls-trust/current/truststore.p12")" = "644"

	local _java_directory="${_work_dir}/java"
	mkdir -p "${_java_directory}"
	cp "${_work_dir}/tls-trust/current/truststore.p12" "${_java_directory}/truststore.p12"

	local _key_type
	local _profile
	local _target
	local _identity_directory
	local _identity_root
	for _key_type in rsa ecdsa; do
		for _profile in modern2023 legacy-des; do
			_target="pkcs12-verify-${_key_type}-${_profile}"
			_identity_directory="${_work_dir}/identity-${_key_type}-${_profile}"
			_identity_root="${_work_dir}/tls-${_key_type}-${_profile}"
			mkdir -p "${_identity_directory}"
			__generate_identity "${_target}" "${_key_type}" "${_identity_directory}"
			__pack_identity "${_target}" "${_identity_directory}"
			__write_identity_config \
				"${_work_dir}/identity-${_key_type}-${_profile}.yaml" \
				"${_target}" "${_identity_root}" "${_profile}"
			__seed \
				"${_work_dir}/identity-${_key_type}-${_profile}.yaml" \
				"${_target}" "${_identity_directory}/pack"
			test -f "${_identity_root}/current/keystore.p12"
			test "$(stat -c %a "${_identity_root}/current/keystore.p12")" = "600"
			test -f "${_identity_root}/current/identity.pem"
			test "$(stat -c %a "${_identity_root}/current/identity.pem")" = "600"
			openssl pkey -in "${_identity_root}/current/identity.pem" -noout >/dev/null
			grep -q "BEGIN CERTIFICATE" "${_identity_root}/current/identity.pem"
			cp "${_identity_root}/current/keystore.p12" \
				"${_java_directory}/keystore-${_key_type}-${_profile}.p12"
		done
	done

	local _java
	for _java in ${_java_versions}; do
		__verify_with_java "${_java}" "${_java_directory}"
		printf 'verified Java %s\n' "${_java}"
	done
	printf 'PKCS12 Java verification passed: %s\n' "${_java_versions}"
}

__main "$@"
