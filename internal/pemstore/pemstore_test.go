package pemstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
)

func TestGenerateCombinesKeyAndChain(t *testing.T) {
	for _, keyType := range []string{"rsa", "ecdsa", "ed25519"} {
		t.Run(keyType, func(t *testing.T) {
			material := identityMaterial(t, keyType, false)
			data, err := Generate(material)
			require.NoError(t, err)

			block, rest := pem.Decode(data)
			require.NotNil(t, block)
			require.Equal(t, "PRIVATE KEY", block.Type)
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			require.NoError(t, err)
			require.NoError(t, verifyPublicKey(key, material.Leaf))

			certificates := decodeCertificates(t, rest)
			require.Len(t, certificates, 2)
			require.True(t, certificates[0].Equal(material.Leaf))
			require.True(t, certificates[1].Equal(material.Certificates[1]))
		})
	}
}

func TestGenerateNormalizesTraditionalKeys(t *testing.T) {
	for _, keyType := range []string{"rsa", "ecdsa"} {
		t.Run(keyType, func(t *testing.T) {
			material := identityMaterial(t, keyType, true)
			data, err := Generate(material)
			require.NoError(t, err)

			block, _ := pem.Decode(data)
			require.NotNil(t, block)
			require.Equal(t, "PRIVATE KEY", block.Type)
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			require.NoError(t, err)
			require.NoError(t, verifyPublicKey(key, material.Leaf))
		})
	}
}

func TestGenerateDeterministic(t *testing.T) {
	material := identityMaterial(t, "rsa", false)
	first, err := Generate(material)
	require.NoError(t, err)
	second, err := Generate(material)
	require.NoError(t, err)
	require.Equal(t, first, second)
}

func TestGenerateRejectsKeyMismatch(t *testing.T) {
	caKey, caCertificate := createCA(t)
	firstKey, _ := createLeaf(t, "rsa", caCertificate, caKey)
	_, secondCertificate := createLeaf(t, "rsa", caCertificate, caKey)

	material := &bundle.Material{
		Manifest: bundle.Manifest{Schema: bundle.SchemaV6, Type: bundle.TypeTLSClient},
		Files: map[string][]byte{
			bundle.NamePrivateKey:       encodePrivateKey(t, firstKey, false),
			bundle.NameCertificateChain: encodeChain(t, secondCertificate, caCertificate),
		},
		Certificates: []*x509.Certificate{secondCertificate, caCertificate},
		Leaf:         secondCertificate,
	}

	_, err := Generate(material)
	require.ErrorContains(t, err, "does not match certificate")
}

func TestGenerateRejectsMissingMaterial(t *testing.T) {
	_, err := Generate(nil)
	require.ErrorContains(t, err, "nil")

	material := identityMaterial(t, "rsa", false)
	material.Files[bundle.NamePrivateKey] = nil
	_, err = Generate(material)
	require.ErrorContains(t, err, "no private key")

	material = identityMaterial(t, "rsa", false)
	material.Files[bundle.NameCertificateChain] = nil
	_, err = Generate(material)
	require.ErrorContains(t, err, "no certificate chain")
}

func TestValidateMatchesGenerate(t *testing.T) {
	material := identityMaterial(t, "ecdsa", false)
	require.NoError(t, Validate(material))

	material.Leaf = nil
	require.ErrorContains(t, Validate(material), "leaf")
}

func decodeCertificates(t *testing.T, data []byte) []*x509.Certificate {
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

func identityMaterial(t *testing.T, keyType string, traditional bool) *bundle.Material {
	t.Helper()
	caKey, caCertificate := createCA(t)
	leafKey, leafCertificate := createLeaf(t, keyType, caCertificate, caKey)

	return &bundle.Material{
		Manifest: bundle.Manifest{Schema: bundle.SchemaV6, Type: bundle.TypeTLSClient},
		Files: map[string][]byte{
			bundle.NamePrivateKey:       encodePrivateKey(t, leafKey, traditional),
			bundle.NameCertificateChain: encodeChain(t, leafCertificate, caCertificate),
		},
		Certificates: []*x509.Certificate{leafCertificate, caCertificate},
		Leaf:         leafCertificate,
	}
}

func createCA(t *testing.T) (crypto.Signer, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pemstore-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, certificate
}

func createLeaf(
	t *testing.T,
	keyType string,
	caCertificate *x509.Certificate,
	caKey crypto.Signer,
) (crypto.Signer, *x509.Certificate) {
	t.Helper()
	var key crypto.Signer
	var err error
	switch keyType {
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ecdsa":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("unsupported key type %q", keyType)
	}
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pemstore-test-" + keyType},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCertificate, key.Public(), caKey)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return key, certificate
}

func encodePrivateKey(t *testing.T, key crypto.Signer, traditional bool) []byte {
	t.Helper()
	if traditional {
		switch typed := key.(type) {
		case *rsa.PrivateKey:
			return pem.EncodeToMemory(&pem.Block{
				Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(typed),
			})
		case *ecdsa.PrivateKey:
			der, err := x509.MarshalECPrivateKey(typed)
			require.NoError(t, err)
			return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		default:
			t.Fatalf("traditional encoding is not supported for %T", key)
		}
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func encodeChain(t *testing.T, certificates ...*x509.Certificate) []byte {
	t.Helper()
	var chain []byte
	for _, certificate := range certificates {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: certificate.Raw,
		})...)
	}
	return chain
}
