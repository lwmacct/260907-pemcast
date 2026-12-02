package status

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
	"github.com/lwmacct/260907-pemcast/internal/config"
	"github.com/lwmacct/260907-pemcast/internal/deploy"
)

func statusConfig(t *testing.T) (config.Config, string) {
	t.Helper()

	outputRoot := filepath.Join(t.TempDir(), "tls")
	cfg := config.DefaultConfig()
	cfg.Agent.Targets = []config.Target{{
		ID:   "nginx",
		Etcd: "default",
		Type: bundle.TypeTLSServer,
		Output: config.Output{Root: outputRoot, Files: map[string]config.OutputFile{
			"certificate-chain": {Name: bundle.NameCertificateChain, Mode: config.FileMode("0644")},
			"private-key":       {Name: bundle.NamePrivateKey, Mode: config.FileMode("0600")},
		}},
	}}
	cfg.Agent.Etcds = []config.Source{{
		Name: "default", Prefix: "/pemcast", Endpoints: "http://127.0.0.1:1",
		DialTimeout: time.Second, RequestTimeout: time.Second,
	}}
	return cfg, outputRoot
}

func TestBuildReportsMissingCurrentWithoutWriting(t *testing.T) {
	cfg, outputRoot := statusConfig(t)
	report := Build(cfg)

	require.Len(t, report.Targets, 1)
	require.Equal(t, "default", report.Targets[0].Etcd)
	require.Equal(t, "missing", report.Targets[0].Current.Status)
	require.Empty(t, report.Targets[0].Current.Error)
	require.NoDirExists(t, outputRoot)
}

func TestBuildReportsActiveTarget(t *testing.T) {
	cfg, _ := statusConfig(t)
	target := cfg.Agent.Targets[0]
	material := &bundle.Material{
		Digest: "digest",
		Files: map[string][]byte{
			bundle.NameCertificateChain: []byte("certificate"), bundle.NamePrivateKey: []byte("private-key"),
		},
	}
	_, err := deploy.New().Activate(material, target.Output)
	require.NoError(t, err)

	report := Build(cfg)
	require.Equal(t, "active", report.Targets[0].Current.Status)
	require.Equal(t, "digest", report.Targets[0].Current.LocalDigest)
	require.Contains(t, report.Targets[0].Current.ReleaseDir, "sha256-digest")

	data, err := json.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(data), `"data"`)
}

func TestBuildReportsInvalidCurrent(t *testing.T) {
	cfg, outputRoot := statusConfig(t)
	require.NoError(t, os.MkdirAll(outputRoot, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(outputRoot, "current"), nil, 0o600))

	report := Build(cfg)
	require.Equal(t, "invalid", report.Targets[0].Current.Status)
	require.NotEmpty(t, report.Targets[0].Current.Error)
}

func TestBuildReportsDerivedFilesWithoutPassword(t *testing.T) {
	cfg, _ := statusConfig(t)
	cfg.Agent.Targets[0].Output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: config.FileMode("0600"),
		Password: "secret", Profile: config.PKCS12ProfileModern2023,
	}

	report := Build(cfg)
	require.Len(t, report.Targets, 1)
	require.Len(t, report.Targets[0].DerivedFiles, 1)
	require.Equal(t, "keystore.p12", report.Targets[0].DerivedFiles[0].Name)
	require.Equal(t, config.FileMode("0600"), report.Targets[0].DerivedFiles[0].Mode)
	require.Equal(t, config.DerivedKindKeystore, report.Targets[0].DerivedFiles[0].Kind)
	require.Equal(t, config.PKCS12ProfileModern2023, report.Targets[0].DerivedFiles[0].Profile)
	require.False(t, report.Targets[0].DerivedFiles[0].Passwordless)

	data, err := json.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(data), "secret")
}

func TestBuildReportsCombinedPEM(t *testing.T) {
	cfg, _ := statusConfig(t)
	cfg.Agent.Targets[0].Output.CombinedPEM = &config.CombinedPEM{
		Name: "identity.pem", Mode: config.FileMode("0600"),
	}

	report := Build(cfg)
	require.Len(t, report.Targets[0].DerivedFiles, 1)
	require.Equal(t, "identity.pem", report.Targets[0].DerivedFiles[0].Name)
	require.Equal(t, config.FileMode("0600"), report.Targets[0].DerivedFiles[0].Mode)
	require.Equal(t, config.DerivedKindCombinedPEM, report.Targets[0].DerivedFiles[0].Kind)
	require.Empty(t, report.Targets[0].DerivedFiles[0].Profile)
	require.True(t, report.Targets[0].DerivedFiles[0].Passwordless)
}

func TestBuildReportsPasswordlessTruststore(t *testing.T) {
	cfg, _ := statusConfig(t)
	target := &cfg.Agent.Targets[0]
	target.Type = bundle.TypeTrust
	target.Output.Files = map[string]config.OutputFile{
		bundle.RoleCACertificate: {Name: bundle.NameCABundle, Mode: config.FileMode("0644")},
	}
	target.Output.PKCS12 = &config.PKCS12{Name: "truststore.p12", Mode: config.FileMode("0644")}

	report := Build(cfg)
	require.Len(t, report.Targets[0].DerivedFiles, 1)
	require.Equal(t, config.DerivedKindTruststore, report.Targets[0].DerivedFiles[0].Kind)
	require.Empty(t, report.Targets[0].DerivedFiles[0].Profile)
	require.True(t, report.Targets[0].DerivedFiles[0].Passwordless)
}

func TestBuildReportsPasswordFilesWithoutPassword(t *testing.T) {
	cfg, _ := statusConfig(t)
	cfg.Agent.Targets[0].Output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: config.FileMode("0600"),
		Password: "secret", Profile: config.PKCS12ProfileModern2023,
		PasswordFile:    &config.CredentialFile{Name: "keystore.password", Mode: config.FileMode("0600")},
		KeyPasswordFile: &config.CredentialFile{Name: "key.password", Mode: config.FileMode("0600")},
	}

	report := Build(cfg)
	require.Len(t, report.Targets[0].DerivedFiles, 3)
	require.Equal(t, "keystore.password", report.Targets[0].DerivedFiles[1].Name)
	require.Equal(t, config.DerivedKindPasswordFile, report.Targets[0].DerivedFiles[1].Kind)
	require.False(t, report.Targets[0].DerivedFiles[1].Passwordless)

	data, err := json.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(data), "secret")
}
