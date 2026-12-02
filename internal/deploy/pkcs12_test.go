package deploy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
	"github.com/lwmacct/260907-pemcast/internal/config"
)

func TestActivatePKCS12Keystore(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: "0600", Password: "secret", Profile: config.PKCS12ProfileModern2023,
	}
	material := pkcs12IdentityMaterial(t)
	deployer := New()

	result, err := deployer.Activate(material, output)
	require.NoError(t, err)
	require.True(t, result.Changed)
	require.Equal(t, []string{"privkey.pem", "fullchain.pem", "keystore.p12"}, result.ChangedFiles)
	require.True(t, strings.HasSuffix(result.ReleaseDir, "-"+pkcs12Derivation(t, result.ReleaseDir)))

	keystorePath := filepath.Join(root, "current", "keystore.p12")
	info, err := os.Stat(keystorePath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	data := mustRead(t, keystorePath)
	key, leaf, chain, err := pkcs12.DecodeChain(data, "secret")
	require.NoError(t, err)
	require.NotNil(t, key)
	require.True(t, leaf.Equal(material.Leaf))
	require.Len(t, chain, 1)
	require.True(t, chain[0].Equal(material.Certificates[1]))

	link, err := os.Readlink(filepath.Join(root, "keystore.p12"))
	require.NoError(t, err)
	require.Equal(t, "current/keystore.p12", link)
	require.Equal(t, data, mustRead(t, filepath.Join(root, "keystore.p12")))

	identity, err := deployer.CurrentIdentity(output)
	require.NoError(t, err)
	require.Equal(t, material.Digest, identity.Digest)
	require.NotEmpty(t, identity.Derivation)

	result, err = deployer.Activate(material, output)
	require.NoError(t, err)
	require.False(t, result.Changed)
	require.Empty(t, result.ChangedFiles)

	output.PKCS12.Password = "rotated"
	result, err = deployer.Activate(material, output)
	require.NoError(t, err)
	require.True(t, result.Changed)
	require.Equal(t, []string{"keystore.p12"}, result.ChangedFiles)
	require.Equal(t, "sha256-"+material.Digest, result.PreviousGeneration)
	require.DirExists(t, filepath.Join(root, ".pemcast", "releases", "sha256-"+material.Digest+"-"+identity.Derivation))
	require.True(t, strings.HasSuffix(result.ReleaseDir, "-"+pkcs12Derivation(t, result.ReleaseDir)))
	_, _, _, err = pkcs12.DecodeChain(mustRead(t, keystorePath), "rotated")
	require.NoError(t, err)
}

func TestActivatePKCS12Truststore(t *testing.T) {
	root := t.TempDir()
	output := config.Output{
		Root: root,
		Files: map[string]config.OutputFile{
			bundle.RoleCACertificate: {Name: bundle.NameCABundle, Mode: "0644"},
		},
		PKCS12: &config.PKCS12{Name: "truststore.p12", Mode: "0644"},
	}
	material := pkcs12TrustMaterial(t)

	result, err := New().Activate(material, output)
	require.NoError(t, err)
	require.True(t, result.Changed)
	require.Equal(t, []string{"ca-bundle.pem", "truststore.p12"}, result.ChangedFiles)

	truststorePath := filepath.Join(root, "current", "truststore.p12")
	info, err := os.Stat(truststorePath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	certificates, err := pkcs12.DecodeTrustStore(mustRead(t, truststorePath), "")
	require.NoError(t, err)
	require.Len(t, certificates, 1)
	require.True(t, certificates[0].Equal(material.Certificates[0]))
}

func TestActivateRejectsCorruptPKCS12(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: "0600", Password: "secret", Profile: config.PKCS12ProfileModern2023,
	}
	material := pkcs12IdentityMaterial(t)
	deployer := New()
	_, err := deployer.Activate(material, output)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(
		filepath.Join(root, "current", "keystore.p12"), []byte("corrupt"), 0o600,
	))
	_, err = deployer.Activate(material, output)
	require.ErrorContains(t, err, "content mismatch")
}

func TestActivateRemovesPKCS12AliasWhenDisabled(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: "0600", Password: "secret", Profile: config.PKCS12ProfileModern2023,
	}
	material := pkcs12IdentityMaterial(t)
	deployer := New()
	_, err := deployer.Activate(material, output)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(root, "keystore.p12"))

	output.PKCS12 = nil
	result, err := deployer.Activate(material, output)
	require.NoError(t, err)
	require.True(t, result.Changed)
	require.NoFileExists(t, filepath.Join(root, "keystore.p12"))
	require.FileExists(t, filepath.Join(root, "fullchain.pem"))

	entries, err := os.ReadDir(filepath.Join(root, ".pemcast", "releases"))
	require.NoError(t, err)
	require.Len(t, entries, 2, "the old derived release remains until pruned")
}

func TestActivatePKCS12PasswordFiles(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: "0600", Password: "secret", Profile: config.PKCS12ProfileModern2023,
		PasswordFile:    &config.CredentialFile{Name: "keystore.password", Mode: "0600"},
		KeyPasswordFile: &config.CredentialFile{Name: "key.password", Mode: "0600"},
	}
	material := pkcs12IdentityMaterial(t)
	deployer := New()

	result, err := deployer.Activate(material, output)
	require.NoError(t, err)
	require.True(t, result.Changed)
	require.Equal(t, []string{
		"privkey.pem", "fullchain.pem", "keystore.p12", "keystore.password", "key.password",
	}, result.ChangedFiles)

	for _, name := range []string{"keystore.password", "key.password"} {
		path := filepath.Join(root, "current", name)
		require.Equal(t, "secret", string(mustRead(t, path)))
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		link, err := os.Readlink(filepath.Join(root, name))
		require.NoError(t, err)
		require.Equal(t, "current/"+name, link)
	}

	output.PKCS12.Password = "rotated"
	result, err = deployer.Activate(material, output)
	require.NoError(t, err)
	require.True(t, result.Changed)
	require.Equal(t, []string{"keystore.p12", "keystore.password", "key.password"}, result.ChangedFiles)
	require.Equal(t, "rotated", string(mustRead(t, filepath.Join(root, "keystore.password"))))
	require.Equal(t, "rotated", string(mustRead(t, filepath.Join(root, "key.password"))))

	output.PKCS12.PasswordFile = nil
	output.PKCS12.KeyPasswordFile = nil
	result, err = deployer.Activate(material, output)
	require.NoError(t, err)
	require.True(t, result.Changed)
	require.NoFileExists(t, filepath.Join(root, "keystore.password"))
	require.NoFileExists(t, filepath.Join(root, "key.password"))
}

func TestActivateRejectsCorruptPasswordFile(t *testing.T) {
	root := t.TempDir()
	output := identityOutput(root)
	output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: "0600", Password: "secret", Profile: config.PKCS12ProfileModern2023,
		PasswordFile: &config.CredentialFile{Name: "keystore.password", Mode: "0600"},
	}
	material := pkcs12IdentityMaterial(t)
	deployer := New()
	_, err := deployer.Activate(material, output)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(
		filepath.Join(root, "current", "keystore.password"), []byte("wrong"), 0o600,
	))
	_, err = deployer.Activate(material, output)
	require.ErrorContains(t, err, "content mismatch")
}

func pkcs12Derivation(t *testing.T, releaseDir string) string {
	t.Helper()
	name := filepath.Base(releaseDir)
	_, derivation, found := strings.Cut(name, "-"+strings.Repeat("a", 64)+"-")
	require.True(t, found, "release %q does not contain the digest separator", name)
	return derivation
}

func pkcs12IdentityMaterial(t *testing.T) *bundle.Material {
	return pkcs12IdentityMaterialWithKey(t, false)
}

func pkcs12IdentityMaterialWithKey(t *testing.T, traditional bool) *bundle.Material {
	t.Helper()
	caKey, caCertificate := pkcs12CreateCA(t)
	privateKey, leaf := pkcs12CreateLeaf(t, caKey, caCertificate)
	var keyDER []byte
	var err error
	var keyType string
	if traditional {
		keyDER, err = x509.MarshalECPrivateKey(privateKey)
		keyType = "EC PRIVATE KEY"
	} else {
		keyDER, err = x509.MarshalPKCS8PrivateKey(privateKey)
		keyType = "PRIVATE KEY"
	}
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: keyType, Bytes: keyDER})
	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertificate.Raw})...,
	)
	return &bundle.Material{
		Digest:       strings.Repeat("a", 64),
		Manifest:     bundle.Manifest{Schema: bundle.SchemaV6, Type: bundle.TypeTLSServer},
		Files:        map[string][]byte{bundle.NameCertificateChain: chainPEM, bundle.NamePrivateKey: keyPEM},
		Certificates: []*x509.Certificate{leaf, caCertificate},
		Leaf:         leaf,
	}
}

func pkcs12TrustMaterial(t *testing.T) *bundle.Material {
	t.Helper()
	_, caCertificate := pkcs12CreateCA(t)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertificate.Raw})
	return &bundle.Material{
		Digest:       strings.Repeat("b", 64),
		Manifest:     bundle.Manifest{Schema: bundle.SchemaV6, Type: bundle.TypeTrust},
		Files:        map[string][]byte{bundle.NameCABundle: caPEM},
		Certificates: []*x509.Certificate{caCertificate},
	}
}

func pkcs12CreateCA(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pemcast deploy test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, certificate
}

func pkcs12CreateLeaf(
	t *testing.T, caKey *rsa.PrivateKey, caCertificate *x509.Certificate,
) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCertificate, &key.PublicKey, caKey)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, certificate
}
