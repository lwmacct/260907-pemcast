package config

import (
	"io/fs"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
)

func TestValidateTarget(t *testing.T) {
	cfg := singleSourceConfig(validTarget("nginx", filepath.Join(t.TempDir(), "tls")))
	require.NoError(t, cfg.Validate())
	file := cfg.Agent.Targets[0].Output.Files["private-key"]
	file.Name = "../key.pem"
	cfg.Agent.Targets[0].Output.Files["private-key"] = file
	require.ErrorContains(t, cfg.Validate(), "safe file name")
}

func TestValidateRejectsUncleanRoot(t *testing.T) {
	cfg := singleSourceConfig(validTarget("nginx", filepath.Join(t.TempDir(), "tls")+string(filepath.Separator)))
	require.ErrorContains(t, cfg.Validate(), "clean, absolute, non-root path")
}

func TestValidateRejectsInvalidOutputGroup(t *testing.T) {
	target := validTarget("nginx", filepath.Join(t.TempDir(), "tls"))
	target.Output.Group = -1
	cfg := singleSourceConfig(target)
	require.ErrorContains(t, cfg.Validate(), "output.group")

	cfg.Agent.Targets[0].Output.Group = 1<<32 - 1
	require.ErrorContains(t, cfg.Validate(), "output.group")
}

func TestOutputDirectoryModeAndNonDefaultPermissions(t *testing.T) {
	output := Output{Files: map[string]OutputFile{
		bundle.RoleCertificateChain: {Name: bundle.NameCertificateChain, Mode: FileMode("0644")},
		bundle.RolePrivateKey:       {Name: bundle.NamePrivateKey, Mode: FileMode("0600")},
	}}
	require.Equal(t, fs.FileMode(0o700), output.DirectoryMode())
	require.False(t, output.HasNonDefaultPermissions())

	output.Group = 1000
	require.Equal(t, fs.FileMode(0o750), output.DirectoryMode())
	require.True(t, output.HasNonDefaultPermissions())

	output.Group = 0
	privateKey := output.Files[bundle.RolePrivateKey]
	privateKey.Mode = FileMode("0640")
	output.Files[bundle.RolePrivateKey] = privateKey
	require.Equal(t, fs.FileMode(0o700), output.DirectoryMode())
	require.True(t, output.HasNonDefaultPermissions())
}

func TestValidateRejectsInvalidHookEnvironmentName(t *testing.T) {
	target := validTarget("nginx", filepath.Join(t.TempDir(), "tls"))
	target.Hook.PassEnvironment = []string{"BAD-NAME"}
	cfg := singleSourceConfig(target)
	require.ErrorContains(t, cfg.Validate(), "valid environment variable name")
}

func TestValidateTargetTypesAndOutputFiles(t *testing.T) {
	target := validTarget("client", filepath.Join(t.TempDir(), "client"))
	target.Type = bundle.TypeTLSClient
	target.Validation.ServerNames = []string{"example.com"}
	cfg := singleSourceConfig(target)
	require.ErrorContains(t, cfg.Validate(), "server-names is only valid")

	target.Validation.ServerNames = nil
	cfg.Agent.Targets[0] = targetForSource("default", target)
	require.NoError(t, cfg.Validate())

	target.Type = bundle.TypeTrust
	target.Output.Files = map[string]OutputFile{
		bundle.RoleCACertificate: {Name: bundle.NameCABundle, Mode: FileMode("0644")},
	}
	cfg.Agent.Targets[0] = targetForSource("default", target)
	require.NoError(t, cfg.Validate())

	target.Output.Files = map[string]OutputFile{
		"fullchain.pem": {Name: bundle.NameCertificateChain, Mode: FileMode("0644")},
	}
	cfg.Agent.Targets[0] = targetForSource("default", target)
	require.ErrorContains(t, cfg.Validate(), "requires exactly 1 output files")
}

func TestNormalizeOutputFilesAppliesRoleDefaults(t *testing.T) {
	target := validTarget("nginx", filepath.Join(t.TempDir(), "tls"))
	target.Output.Files = map[string]OutputFile{
		"certificate-chain": {Name: "tls.crt"},
	}

	normalized := target.Normalized()
	require.Equal(t, "tls.crt", normalized.Output.Files["certificate-chain"].Name)
	require.Equal(t, FileMode("0644"), normalized.Output.Files["certificate-chain"].Mode)
	require.Equal(t, bundle.NamePrivateKey, normalized.Output.Files["private-key"].Name)
	require.Equal(t, FileMode("0600"), normalized.Output.Files["private-key"].Mode)

	cfg := singleSourceConfig(target)
	require.NoError(t, cfg.Validate())
	require.Equal(t, []string{"privkey.pem", "tls.crt"}, publicFileNames(cfg.Normalized().Agent.Targets[0].Output))
}

func TestNormalizeTargetAppliesSafetyDefaults(t *testing.T) {
	target := validTarget("nginx", filepath.Join(t.TempDir(), "tls"))
	target.DeletePolicy = ""
	target.Hook = Hook{Path: "/bin/true"}
	cfg := singleSourceConfig(target)
	require.NoError(t, cfg.Validate())

	normalized := cfg.Normalized().Agent.Targets[0]
	require.Equal(t, DefaultDeletePolicy, normalized.DeletePolicy)
	require.Equal(t, DefaultMinimumValidity, normalized.Validation.MinimumValidity)
	require.Equal(t, DefaultHookTimeout, normalized.Hook.Timeout)
}

func TestValidateRejectsConfiguredHookWithoutTimeout(t *testing.T) {
	target := validTarget("nginx", filepath.Join(t.TempDir(), "tls"))
	target.DeletePolicy = DefaultDeletePolicy
	target.Validation.MinimumValidity = DefaultMinimumValidity
	target.Hook = Hook{Path: "/bin/true"}
	require.ErrorContains(t, target.Validate(), "hook.timeout must be positive")

	target.Hook.Timeout = -time.Second
	require.ErrorContains(t, target.Validate(), "must not be negative")
}

func TestValidateRejectsUnsafeOrDuplicatedOutputFileNames(t *testing.T) {
	target := validTarget("nginx", filepath.Join(t.TempDir(), "tls"))
	file := target.Output.Files["private-key"]
	file.Name = "tls.crt"
	target.Output.Files["private-key"] = file
	certificate := target.Output.Files["certificate-chain"]
	certificate.Name = "tls.crt"
	target.Output.Files["certificate-chain"] = certificate
	cfg := singleSourceConfig(target)
	require.ErrorContains(t, cfg.Validate(), "duplicated")

	file.Name = "current"
	cfg.Agent.Targets[0].Output.Files["private-key"] = file
	require.ErrorContains(t, cfg.Validate(), "reserved")

	file.Name = ".pemcast-digest"
	cfg.Agent.Targets[0].Output.Files["private-key"] = file
	require.ErrorContains(t, cfg.Validate(), "reserved")

	file.Name = "nested/key.pem"
	cfg.Agent.Targets[0].Output.Files["private-key"] = file
	require.ErrorContains(t, cfg.Validate(), "safe file name")
}

func TestValidateRejectsInvalidOutputFileMode(t *testing.T) {
	target := validTarget("nginx", filepath.Join(t.TempDir(), "tls"))
	file := target.Output.Files["private-key"]
	file.Mode = FileMode("9999")
	target.Output.Files["private-key"] = file
	cfg := singleSourceConfig(target)
	require.ErrorContains(t, cfg.Validate(), "mode is invalid")
}

func TestValidatePKCS12AppliesIdentityDefaults(t *testing.T) {
	target := validTarget("client", filepath.Join(t.TempDir(), "client"))
	target.Type = bundle.TypeTLSClient
	target.Output.PKCS12 = &PKCS12{Password: "secret"}
	cfg := singleSourceConfig(target)

	require.NoError(t, cfg.Validate())
	pkcs12 := cfg.Normalized().Agent.Targets[0].Output.PKCS12
	require.Equal(t, "keystore.p12", pkcs12.Name)
	require.Equal(t, FileMode("0600"), pkcs12.Mode)
	require.Equal(t, PKCS12ProfileModern2023, pkcs12.Profile)
}

func TestValidatePKCS12TrustAllowsPasswordless(t *testing.T) {
	target := validTarget("trust", filepath.Join(t.TempDir(), "trust"))
	target.Type = bundle.TypeTrust
	target.Output.Files = map[string]OutputFile{
		bundle.RoleCACertificate: {Name: bundle.NameCABundle, Mode: FileMode("0644")},
	}
	target.Output.PKCS12 = &PKCS12{}
	cfg := singleSourceConfig(target)

	require.NoError(t, cfg.Validate())
	pkcs12 := cfg.Normalized().Agent.Targets[0].Output.PKCS12
	require.Equal(t, "truststore.p12", pkcs12.Name)
	require.Equal(t, FileMode("0644"), pkcs12.Mode)
	require.Equal(t, DerivedKindTruststore, target.Output.OrderedDerivedFiles()[0].Kind)
}

func TestValidatePKCS12PasswordFilesApplyDefaults(t *testing.T) {
	target := validTarget("client", filepath.Join(t.TempDir(), "client"))
	target.Type = bundle.TypeTLSClient
	target.Output.PKCS12 = &PKCS12{
		Password:        "secret",
		PasswordFile:    &CredentialFile{},
		KeyPasswordFile: &CredentialFile{},
	}
	cfg := singleSourceConfig(target)

	require.NoError(t, cfg.Validate())
	pkcs12 := cfg.Normalized().Agent.Targets[0].Output.PKCS12
	require.Equal(t, "keystore.password", pkcs12.PasswordFile.Name)
	require.Equal(t, FileMode("0600"), pkcs12.PasswordFile.Mode)
	require.Equal(t, "key.password", pkcs12.KeyPasswordFile.Name)
	require.Equal(t, FileMode("0600"), pkcs12.KeyPasswordFile.Mode)

	derived := cfg.Normalized().Agent.Targets[0].Output.OrderedDerivedFiles()
	require.Len(t, derived, 3)
	require.Equal(t, "keystore.p12", derived[0].Name)
	require.Equal(t, DerivedKindKeystore, derived[0].Kind)
	require.Equal(t, "keystore.password", derived[1].Name)
	require.Equal(t, DerivedKindPasswordFile, derived[1].Kind)
	require.Equal(t, "secret", derived[1].Password)
	require.Equal(t, "key.password", derived[2].Name)
	require.Equal(t, DerivedKindPasswordFile, derived[2].Kind)
}

func TestValidatePKCS12PasswordFileDerivesFromStoreName(t *testing.T) {
	target := validTarget("client", filepath.Join(t.TempDir(), "client"))
	target.Type = bundle.TypeTLSClient
	target.Output.PKCS12 = &PKCS12{
		Name:         "my-store.p12",
		Password:     "secret",
		PasswordFile: &CredentialFile{},
	}
	cfg := singleSourceConfig(target)

	require.NoError(t, cfg.Validate())
	pkcs12 := cfg.Normalized().Agent.Targets[0].Output.PKCS12
	require.Equal(t, "my-store.password", pkcs12.PasswordFile.Name)
}

func TestValidateRejectsPasswordFilesOnTrust(t *testing.T) {
	target := validTarget("trust", filepath.Join(t.TempDir(), "trust"))
	target.Type = bundle.TypeTrust
	target.Output.Files = map[string]OutputFile{
		bundle.RoleCACertificate: {Name: bundle.NameCABundle, Mode: FileMode("0644")},
	}
	target.Output.PKCS12 = &PKCS12{
		PasswordFile: &CredentialFile{Name: "keystore.password", Mode: FileMode("0600")},
	}
	cfg := singleSourceConfig(target)

	require.ErrorContains(t, cfg.Validate(), "only valid for identity")
}

func TestValidateCombinedPEMAppliesIdentityDefaults(t *testing.T) {
	target := validTarget("client", filepath.Join(t.TempDir(), "client"))
	target.Type = bundle.TypeTLSClient
	target.Output.CombinedPEM = &CombinedPEM{}
	cfg := singleSourceConfig(target)

	require.NoError(t, cfg.Validate())
	combined := cfg.Normalized().Agent.Targets[0].Output.CombinedPEM
	require.Equal(t, "identity.pem", combined.Name)
	require.Equal(t, FileMode("0600"), combined.Mode)
	require.Equal(t, DerivedKindCombinedPEM, target.Output.OrderedDerivedFiles()[0].Kind)
}

func TestValidateRejectsCombinedPEMOnTrust(t *testing.T) {
	target := validTarget("trust", filepath.Join(t.TempDir(), "trust"))
	target.Type = bundle.TypeTrust
	target.Output.Files = map[string]OutputFile{
		bundle.RoleCACertificate: {Name: bundle.NameCABundle, Mode: FileMode("0644")},
	}
	target.Output.CombinedPEM = &CombinedPEM{Name: "identity.pem", Mode: FileMode("0600")}
	cfg := singleSourceConfig(target)

	require.ErrorContains(t, cfg.Validate(), "only valid for identity")
}

func TestValidateRejectsInvalidCombinedPEM(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(target *Target)
		message string
	}{
		{
			name: "duplicate role name",
			mutate: func(target *Target) {
				target.Output.CombinedPEM = &CombinedPEM{
					Name: bundle.NamePrivateKey, Mode: FileMode("0600"),
				}
			},
			message: "duplicated",
		},
		{
			name: "reserved name",
			mutate: func(target *Target) {
				target.Output.CombinedPEM = &CombinedPEM{
					Name: DefaultCurrentLink, Mode: FileMode("0600"),
				}
			},
			message: "reserved",
		},
		{
			name: "unsafe name",
			mutate: func(target *Target) {
				target.Output.CombinedPEM = &CombinedPEM{
					Name: "nested/identity.pem", Mode: FileMode("0600"),
				}
			},
			message: "safe file name",
		},
		{
			name: "zero mode",
			mutate: func(target *Target) {
				target.Output.CombinedPEM = &CombinedPEM{
					Name: "identity.pem", Mode: FileMode("0000"),
				}
			},
			message: "must not be zero",
		},
		{
			name: "duplicate with PKCS12",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "identity.pem", Mode: FileMode("0600"), Password: "secret",
				}
				target.Output.CombinedPEM = &CombinedPEM{
					Name: "identity.pem", Mode: FileMode("0600"),
				}
			},
			message: "duplicated",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			target := validTarget("client", filepath.Join(t.TempDir(), "client"))
			test.mutate(&target)
			cfg := singleSourceConfig(target)
			require.ErrorContains(t, cfg.Validate(), test.message)
		})
	}
}

func TestValidateRejectsInvalidPKCS12(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(target *Target)
		message string
	}{
		{
			name: "identity password required",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{Name: "keystore.p12", Mode: FileMode("0600")}
			},
			message: "password is required",
		},
		{
			name: "invalid profile",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "keystore.p12", Mode: FileMode("0600"), Password: "secret", Profile: "legacy-rc2",
				}
			},
			message: "profile must be",
		},
		{
			name: "duplicate role name",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: bundle.NamePrivateKey, Mode: FileMode("0600"), Password: "secret",
				}
			},
			message: "duplicated",
		},
		{
			name: "remote role name collision",
			mutate: func(target *Target) {
				certificate := target.Output.Files["certificate-chain"]
				certificate.Name = "tls.crt"
				target.Output.Files["certificate-chain"] = certificate
				target.Output.PKCS12 = &PKCS12{
					Name: bundle.NameCertificateChain, Mode: FileMode("0600"), Password: "secret",
				}
			},
			message: "reserved for a bundle role",
		},
		{
			name: "reserved name",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: DefaultCurrentLink, Mode: FileMode("0600"), Password: "secret",
				}
			},
			message: "reserved",
		},
		{
			name: "reserved digest marker",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: ".pemcast-digest", Mode: FileMode("0600"), Password: "secret",
				}
			},
			message: "reserved",
		},
		{
			name: "reserved derivation marker",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: ".pemcast-derivation", Mode: FileMode("0600"), Password: "secret",
				}
			},
			message: "reserved",
		},
		{
			name: "unsafe name",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "nested/keystore.p12", Mode: FileMode("0600"), Password: "secret",
				}
			},
			message: "safe file name",
		},
		{
			name: "zero mode",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "keystore.p12", Mode: FileMode("0000"), Password: "secret",
				}
			},
			message: "must not be zero",
		},
		{
			name: "password file duplicates keystore",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "keystore.p12", Mode: FileMode("0600"), Password: "secret",
					PasswordFile: &CredentialFile{Name: "keystore.p12", Mode: FileMode("0600")},
				}
			},
			message: "duplicated",
		},
		{
			name: "password files share a name",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "keystore.p12", Mode: FileMode("0600"), Password: "secret",
					PasswordFile:    &CredentialFile{Name: "creds", Mode: FileMode("0600")},
					KeyPasswordFile: &CredentialFile{Name: "creds", Mode: FileMode("0600")},
				}
			},
			message: "different names",
		},
		{
			name: "password file duplicates role",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "keystore.p12", Mode: FileMode("0600"), Password: "secret",
					PasswordFile: &CredentialFile{Name: bundle.NamePrivateKey, Mode: FileMode("0600")},
				}
			},
			message: "duplicated",
		},
		{
			name: "password file unsafe name",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "keystore.p12", Mode: FileMode("0600"), Password: "secret",
					PasswordFile: &CredentialFile{Name: "nested/creds", Mode: FileMode("0600")},
				}
			},
			message: "safe file name",
		},
		{
			name: "password file zero mode",
			mutate: func(target *Target) {
				target.Output.PKCS12 = &PKCS12{
					Name: "keystore.p12", Mode: FileMode("0600"), Password: "secret",
					PasswordFile: &CredentialFile{Name: "keystore_creds", Mode: FileMode("0000")},
				}
			},
			message: "must not be zero",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			target := validTarget("client", filepath.Join(t.TempDir(), "client"))
			test.mutate(&target)
			cfg := singleSourceConfig(target)
			require.ErrorContains(t, cfg.Validate(), test.message)
		})
	}
}

func TestValidateRejectsEmptyEtcdEndpointElement(t *testing.T) {
	target := validTarget("nginx", filepath.Join(t.TempDir(), "tls"))
	cfg := singleSourceConfig(target)
	cfg.Agent.Etcds[0].Endpoints = "https://etcd-a.example:2379,,https://etcd-b.example:2379"

	require.ErrorContains(t, cfg.Validate(), "endpoints[1] is empty")
}

func TestValidateRejectsOverlappingOutputRootsAcrossSources(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "tls")
	cfg := DefaultConfig()
	cfg.Agent.Etcds = []Source{source("one"), source("two")}
	cfg.Agent.Targets = []Target{
		targetForSource("one", validTarget("one", parent)),
		targetForSource("two", validTarget("two", filepath.Join(parent, "nested"))),
	}
	require.ErrorContains(t, cfg.Validate(), "overlap")

	cfg.Agent.Targets[1].Output.Root = parent + "-two"
	require.NoError(t, cfg.Validate())
}

func TestValidateAndBuildMultipleSourceRuntimes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Agent.Etcds = []Source{
		validSourceEtcd("tenant-a", "/tenants/tenant-a", "tenant-a-agent:secret-one"),
		validSourceEtcd("tenant-b", "/tenants/tenant-b", "tenant-b-agent:secret-two"),
	}
	cfg.Agent.Targets = []Target{
		targetForSource("tenant-a", validTarget("shared", filepath.Join(t.TempDir(), "tenant-a"))),
		targetForSource("tenant-b", validTarget("shared", filepath.Join(t.TempDir(), "tenant-b"))),
	}

	require.NoError(t, cfg.Validate())
	runtimes, err := cfg.Agent.SourceRuntimes()
	require.NoError(t, err)
	require.Len(t, runtimes, 2)
	require.Equal(t, "tenant-a", runtimes[0].Name)
	require.Equal(t, "/tenants/tenant-a", runtimes[0].Etcd.Prefix)
	require.Equal(t, []string{"shared"}, targetIDs(runtimes[0].Targets))
	require.Equal(t, "tenant-b", runtimes[1].Name)
	require.Equal(t, []string{"shared"}, targetIDs(runtimes[1].Targets))
}

func TestSelectEtcdRequiresExplicitNameAndMatchesName(t *testing.T) {
	cfg := DefaultConfig()
	first := validSourceEtcd("first", "/tenants/first", "first-agent:first-secret")
	defaultEtcd := validSourceEtcd("default", "/tenants/default", "default-agent:default-secret")
	second := validSourceEtcd("second", "/tenants/second", "second-agent:second-secret")
	cfg.Agent.Etcds = []Source{first, defaultEtcd, second}

	_, err := cfg.Agent.SelectEtcd("")
	require.ErrorContains(t, err, "agent etcd name is required")

	selected, err := cfg.Agent.SelectEtcd("second")
	require.NoError(t, err)
	require.Equal(t, "second", selected.Name)

	_, err = cfg.Agent.SelectEtcd("missing")
	require.ErrorContains(t, err, "does not exist")
}

func TestManagementConfigUsesDedicatedCredential(t *testing.T) {
	source := validSourceEtcd("default", "/tenants/default", "agent:agent-secret")
	source.ManagementUser = "publisher:publisher-secret"

	agentConfig := source.ClientConfig()
	managementConfig := source.ManagementConfig()
	require.Equal(t, "agent:agent-secret", agentConfig.User)
	require.Equal(t, "publisher:publisher-secret", managementConfig.User)
	require.Equal(t, agentConfig.Prefix, managementConfig.Prefix)
	require.Equal(t, agentConfig.Endpoints, managementConfig.Endpoints)
}

func TestClientConfigAppliesEtcdTimeoutDefaults(t *testing.T) {
	source := validSourceEtcd("default", "/tenants/default", "")
	source.DialTimeout = 0
	source.RequestTimeout = 0

	etcd := source.ClientConfig()
	require.Equal(t, DefaultEtcdDialTimeout, etcd.DialTimeout)
	require.Equal(t, DefaultEtcdRequestTimeout, etcd.RequestTimeout)

	source.DialTimeout = -time.Second
	source.RequestTimeout = -time.Second
	etcd = source.ClientConfig()
	require.Equal(t, -time.Second, etcd.DialTimeout)
	require.Equal(t, -time.Second, etcd.RequestTimeout)
}

func TestValidateRejectsMissingOrUnusedSourceReferences(t *testing.T) {
	cfg := singleSourceConfig(validTarget("shared", filepath.Join(t.TempDir(), "tls")))
	cfg.Agent.Targets[0].Etcd = "missing"
	require.ErrorContains(t, cfg.Validate(), "does not exist")

	cfg = DefaultConfig()
	cfg.Agent.Etcds = []Source{source("tenant-a"), source("tenant-b")}
	cfg.Agent.Targets = []Target{targetForSource("tenant-a", validTarget("shared", filepath.Join(t.TempDir(), "tls")))}
	require.ErrorContains(t, cfg.Validate(), `agent etcd "tenant-b" has no targets`)

	cfg.Agent.Etcds = nil
	require.ErrorContains(t, cfg.Validate(), "agent.etcds is required")

	cfg.Agent.Etcds = []Source{source("tenant-a")}
	cfg.Agent.Targets = nil
	require.ErrorContains(t, cfg.Validate(), "agent.targets is required")
}

func TestValidateRejectsDuplicateTargetsSourcesAndInvalidUsers(t *testing.T) {
	root := filepath.Join(t.TempDir(), "tls")
	cfg := singleSourceConfig(
		validTarget("shared", root),
		validTarget("shared", root+"-two"),
	)
	require.ErrorContains(t, cfg.Validate(), "configured more than once")

	cfg = DefaultConfig()
	cfg.Agent.Etcds = []Source{
		validSourceEtcd("tenant-a", "/tenants/tenant-a", ""),
		validSourceEtcd("tenant-a", "/tenants/other", ""),
	}
	cfg.Agent.Targets = []Target{targetForSource("tenant-a", validTarget("shared", root))}
	require.ErrorContains(t, cfg.Validate(), "configured more than once")

	cfg = DefaultConfig()
	cfg.Agent.Etcds = []Source{validSourceEtcd("../unsafe", "/tenants/tenant-a", "")}
	cfg.Agent.Targets = []Target{targetForSource("../unsafe", validTarget("shared", root))}
	require.ErrorContains(t, cfg.Validate(), "safe etcd name")

	cfg = DefaultConfig()
	cfg.Agent.Etcds = []Source{validSourceEtcd("tenant-a", "/tenants/tenant-a", "missing-password")}
	cfg.Agent.Targets = []Target{targetForSource("tenant-a", validTarget("shared", root))}
	require.ErrorContains(t, cfg.Validate(), "etcd user")

	cfg.Agent.Etcds[0].User = "agent:agent-secret"
	cfg.Agent.Etcds[0].ManagementUser = "missing-management-password"
	require.ErrorContains(t, cfg.Validate(), "management-user")
}

func singleSourceConfig(targets ...Target) Config {
	cfg := DefaultConfig()
	cfg.Agent.Etcds = []Source{source("default")}
	for index := range targets {
		targets[index].Etcd = "default"
	}
	cfg.Agent.Targets = targets
	return cfg
}

func source(name string) Source {
	return validSourceEtcd(name, "/tenants/"+name, "")
}

func targetForSource(name string, target Target) Target {
	target.Etcd = name
	return target
}

func validTarget(id, root string) Target {
	return Target{
		ID: id, Type: bundle.TypeTLSServer,
		Output: Output{Root: root, Files: map[string]OutputFile{
			"certificate-chain": {Name: bundle.NameCertificateChain, Mode: FileMode("0644")},
			"private-key":       {Name: bundle.NamePrivateKey, Mode: FileMode("0600")},
		}},
	}
}

func publicFileNames(output Output) []string {
	files := output.OrderedFiles()
	names := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, file.Name)
	}
	return names
}

func validSourceEtcd(name, prefix, user string) Source {
	return Source{
		Name: name, Prefix: prefix, Endpoints: "https://etcd.example:2379", User: user,
		DialTimeout: time.Second, RequestTimeout: time.Second,
	}
}

func targetIDs(targets []Target) []string {
	ids := make([]string, 0, len(targets))
	for _, target := range targets {
		ids = append(ids, target.ID)
	}
	return ids
}
