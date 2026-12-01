package deploy

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/lwmacct/260907-pemcast/internal/config"
)

func TestActivateCombinedPEM(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.CombinedPEM = &config.CombinedPEM{Name: "identity.pem", Mode: "0600"}
	material := pkcs12IdentityMaterial(t)
	deployer := New()

	result, err := deployer.Activate(material, output)
	require.NoError(t, err)
	require.True(t, result.Changed)
	require.Equal(t, []string{"privkey.pem", "fullchain.pem", "identity.pem"}, result.ChangedFiles)
	require.True(t, strings.HasSuffix(result.ReleaseDir, "-"+pkcs12Derivation(t, result.ReleaseDir)))

	path := filepath.Join(root, "current", "identity.pem")
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	data := mustRead(t, path)
	block, rest := pem.Decode(data)
	require.NotNil(t, block)
	require.Equal(t, "PRIVATE KEY", block.Type)
	_, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	certificates := decodeDeployCertificates(t, rest)
	require.Len(t, certificates, 2)
	require.True(t, certificates[0].Equal(material.Leaf))
	require.True(t, certificates[1].Equal(material.Certificates[1]))

	link, err := os.Readlink(filepath.Join(root, "identity.pem"))
	require.NoError(t, err)
	require.Equal(t, "current/identity.pem", link)

	identity, err := deployer.CurrentIdentity(output)
	require.NoError(t, err)
	require.Equal(t, material.Digest, identity.Digest)
	require.NotEmpty(t, identity.Derivation)

	result, err = deployer.Activate(material, output)
	require.NoError(t, err)
	require.False(t, result.Changed)
	require.Empty(t, result.ChangedFiles)
}

func TestActivateCombinedPEMNormalizesTraditionalKey(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.CombinedPEM = &config.CombinedPEM{Name: "identity.pem", Mode: "0600"}
	material := pkcs12IdentityMaterialWithKey(t, true)

	_, err := New().Activate(material, output)
	require.NoError(t, err)

	data := mustRead(t, filepath.Join(root, "current", "identity.pem"))
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	require.Equal(t, "PRIVATE KEY", block.Type)
	_, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
}

func TestActivateCombinedPEMAndPKCS12(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: "0600", Password: "secret",
		Profile: config.PKCS12ProfileModern2023,
	}
	output.CombinedPEM = &config.CombinedPEM{Name: "identity.pem", Mode: "0600"}
	material := pkcs12IdentityMaterial(t)

	result, err := New().Activate(material, output)
	require.NoError(t, err)
	require.Equal(t, []string{
		"privkey.pem", "fullchain.pem", "keystore.p12", "identity.pem",
	}, result.ChangedFiles)
	require.FileExists(t, filepath.Join(root, "current", "keystore.p12"))
	require.FileExists(t, filepath.Join(root, "current", "identity.pem"))
	require.FileExists(t, filepath.Join(root, "keystore.p12"))
	require.FileExists(t, filepath.Join(root, "identity.pem"))
}

func TestActivateRemovesCombinedPEMAliasWhenDisabled(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.CombinedPEM = &config.CombinedPEM{Name: "identity.pem", Mode: "0600"}
	material := pkcs12IdentityMaterial(t)
	deployer := New()

	_, err := deployer.Activate(material, output)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(root, "identity.pem"))

	output.CombinedPEM = nil
	_, err = deployer.Activate(material, output)
	require.NoError(t, err)
	require.NoFileExists(t, filepath.Join(root, "identity.pem"))
}

func decodeDeployCertificates(t *testing.T, data []byte) []*x509.Certificate {
	t.Helper()
	var certificates []*x509.Certificate
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		require.Equal(t, "CERTIFICATE", block.Type)
		certificate, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		certificates = append(certificates, certificate)
		data = rest
	}
	return certificates
}
