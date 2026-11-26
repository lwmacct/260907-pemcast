package pack

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/v2"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
)

func TestBuildProducesDeterministicArtifacts(t *testing.T) {
	certificatePath, privateKeyPath := writeKeyPair(t)
	options := Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "nginx",
		EtcdPrefix:      "/tenants/example/",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	}

	first, err := Build(options)
	require.NoError(t, err)
	second, err := Build(options)
	require.NoError(t, err)
	require.Equal(t, first, second)

	manifest, files, digest, err := bundle.Decode(first.Bundle)
	require.NoError(t, err)
	require.Equal(t, bundle.SchemaV6, manifest.Schema)
	require.Equal(t, PackSchema, first.Pack.Schema)
	require.Equal(t, "/tenants/example", first.Pack.EtcdPrefix)
	require.Equal(t, "nginx", first.Pack.TargetID)
	require.Equal(t, bundle.TypeTLSServer, first.Pack.Type)
	require.Equal(t, bundle.Generation(digest), first.Pack.Generation)
	require.Contains(t, files, "fullchain.pem")
	require.Contains(t, files, "privkey.pem")
}

func TestBuildSupportsClientAndTrustTypes(t *testing.T) {
	certificatePath, privateKeyPath := writeKeyPairWithUsage(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	client, err := Build(Options{
		Type:            bundle.TypeTLSClient,
		TargetID:        "etcd-client",
		EtcdPrefix:      "/pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	})
	require.NoError(t, err)

	manifest, files, digest, err := bundle.Decode(client.Bundle)
	require.NoError(t, err)
	require.Equal(t, bundle.TypeTLSClient, client.Pack.Type)
	require.Equal(t, bundle.TypeTLSClient, manifest.Type)
	require.Equal(t, bundle.Generation(digest), client.Pack.Generation)
	require.Len(t, files, 2)

	caPath := writeCACertificate(t)
	trust, err := Build(Options{
		Type:       bundle.TypeTrust,
		TargetID:   "internal-ca",
		EtcdPrefix: "/pemcast",
		CAPath:     caPath,
	})
	require.NoError(t, err)

	manifest, files, digest, err = bundle.Decode(trust.Bundle)
	require.NoError(t, err)
	require.Equal(t, bundle.TypeTrust, trust.Pack.Type)
	require.Equal(t, bundle.TypeTrust, manifest.Type)
	require.Equal(t, bundle.Generation(digest), trust.Pack.Generation)
	require.Len(t, files, 1)
	require.NotContains(t, files, bundle.NamePrivateKey)
}

func TestBuildRejectsMismatchedTLSKeyPair(t *testing.T) {
	certificatePath, _ := writeKeyPair(t)
	_, otherPrivateKeyPath := writeKeyPair(t)

	_, err := Build(Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "nginx",
		EtcdPrefix:      "/pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  otherPrivateKeyPath,
	})
	require.ErrorContains(t, err, "parse TLS key pair")
}

func TestBuildRejectsUnsafeTargetAndPrefix(t *testing.T) {
	certificatePath, privateKeyPath := writeKeyPair(t)

	_, err := Build(Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "../nginx",
		EtcdPrefix:      "/pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	})
	require.ErrorContains(t, err, "unsafe")

	_, err = Build(Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "nginx",
		EtcdPrefix:      "pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	})
	require.ErrorContains(t, err, "must be absolute")
}

func TestWriteCreatesTwoPrivateArtifactsAndRefusesReplacement(t *testing.T) {
	certificatePath, privateKeyPath := writeKeyPair(t)
	result, err := Build(Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "nginx",
		EtcdPrefix:      "/pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	})
	require.NoError(t, err)

	outputDir := filepath.Join(t.TempDir(), "pack")
	require.NoError(t, Write(outputDir, result))
	for _, name := range []string{BundleFileName, PackFileName} {
		info, err := os.Stat(filepath.Join(outputDir, name))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	require.NoFileExists(t, filepath.Join(outputDir, "metadata.json"))
	require.NoFileExists(t, filepath.Join(outputDir, "stage.txn"))
	require.Equal(t, result.Bundle, mustRead(t, filepath.Join(outputDir, BundleFileName)))

	var written Pack
	require.NoError(t, json.Unmarshal(mustRead(t, filepath.Join(outputDir, PackFileName)), &written))
	require.Equal(t, result.Pack, written)

	err = Write(outputDir, result)
	require.ErrorContains(t, err, "already exists")
}

func TestWriteRejectsUnsafeOutputDirectory(t *testing.T) {
	err := Write("relative-output", Result{})
	require.ErrorContains(t, err, "must be a clean absolute non-root path")

	err = Write(string(filepath.Separator), Result{})
	require.ErrorContains(t, err, "must be a clean absolute non-root path")
}

func TestWriteRejectsInvalidPack(t *testing.T) {
	certificatePath, privateKeyPath := writeKeyPair(t)
	result, err := Build(Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "nginx",
		EtcdPrefix:      "/pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	})
	require.NoError(t, err)
	result.Bundle = append([]byte(nil), result.Bundle...)
	result.Bundle[len(result.Bundle)-2]++

	outputDir := filepath.Join(t.TempDir(), "pack")
	err = Write(outputDir, result)
	require.ErrorContains(t, err, "refuse invalid pack")
	require.NoDirExists(t, outputDir)
}

func TestReadValidatesTwoFilePack(t *testing.T) {
	certificatePath, privateKeyPath := writeKeyPair(t)
	result, err := Build(Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "nginx",
		EtcdPrefix:      "/pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	})
	require.NoError(t, err)

	outputDir := filepath.Join(t.TempDir(), "pack")
	require.NoError(t, Write(outputDir, result))

	read, err := Read(outputDir)
	require.NoError(t, err)
	require.Equal(t, result.Pack, read.Pack)
	require.Equal(t, result.Bundle, read.Bundle)
}

func TestReadRejectsTamperedBundleAndUnknownPackField(t *testing.T) {
	certificatePath, privateKeyPath := writeKeyPair(t)
	result, err := Build(Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "nginx",
		EtcdPrefix:      "/pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	})
	require.NoError(t, err)

	tampered := result
	tampered.Bundle = append([]byte(nil), result.Bundle...)
	tampered.Bundle[len(tampered.Bundle)-2]++
	err = Validate(tampered)
	require.Error(t, err)

	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, BundleFileName), result.Bundle, 0o600))
	invalidPack := `{"schema":"pemcast-pack/v1","extra":true}`
	require.NoError(t, os.WriteFile(filepath.Join(directory, PackFileName), []byte(invalidPack), 0o600))
	_, err = Read(directory)
	require.ErrorContains(t, err, "unknown")
}

func TestValidateRejectsInconsistentManifest(t *testing.T) {
	certificatePath, privateKeyPath := writeKeyPair(t)
	result, err := Build(Options{
		Type:            bundle.TypeTLSServer,
		TargetID:        "nginx",
		EtcdPrefix:      "/pemcast",
		CertificatePath: certificatePath,
		PrivateKeyPath:  privateKeyPath,
	})
	require.NoError(t, err)

	wrongGeneration := result
	wrongGeneration.Pack.Generation = "sha256-" + string(make([]byte, 64))
	err = Validate(wrongGeneration)
	require.ErrorContains(t, err, "generation")

	wrongType := result
	wrongType.Pack.Type = bundle.TypeTLSClient
	err = Validate(wrongType)
	require.ErrorContains(t, err, "does not match bundle type")

	wrongPrefix := result
	wrongPrefix.Pack.EtcdPrefix = "relative"
	err = Validate(wrongPrefix)
	require.ErrorContains(t, err, "must be absolute")
}

func writeKeyPair(t *testing.T) (string, string) {
	return writeKeyPairWithUsage(t, nil)
}

func writeKeyPairWithUsage(t *testing.T, usage []x509.ExtKeyUsage) (string, string) {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pack-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  usage,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)

	dir := t.TempDir()
	certificatePath := filepath.Join(dir, "fullchain.pem")
	privateKeyPath := filepath.Join(dir, "privkey.pem")
	require.NoError(t, os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}), 0o600))
	require.NoError(t, os.WriteFile(privateKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certificatePath, privateKeyPath
}

func writeCACertificate(t *testing.T) string {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "pack-test-ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	directory := t.TempDir()
	path := filepath.Join(directory, "ca-bundle.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return path
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}
