package keystore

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
	"software.sslmate.com/src/go-pkcs12"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
)

func TestGenerateKeystoreRSAAndECDSA(t *testing.T) {
	for _, keyType := range []string{"rsa", "ecdsa"} {
		t.Run(keyType, func(t *testing.T) {
			material := identityMaterial(t, keyType)
			data, err := Generate(material, Options{
				Password: "secret", Profile: "modern2023",
			}, "seed")
			require.NoError(t, err)

			key, leaf, chain, err := pkcs12.DecodeChain(data, "secret")
			require.NoError(t, err)
			require.NotNil(t, key)
			require.True(t, leaf.Equal(material.Leaf))
			require.Len(t, chain, 1)
			require.True(t, chain[0].Equal(material.Certificates[1]))
		})
	}
}

func TestGenerateKeystoreProfiles(t *testing.T) {
	material := identityMaterial(t, "ecdsa")
	for _, profile := range []string{"modern2023", "legacy-des"} {
		t.Run(profile, func(t *testing.T) {
			data, err := Generate(material, Options{
				Password: "secret", Profile: profile,
			}, "seed")
			require.NoError(t, err)
			_, leaf, _, err := pkcs12.DecodeChain(data, "secret")
			require.NoError(t, err)
			require.True(t, leaf.Equal(material.Leaf))
		})
	}
}

func TestGenerateKeystoreDeterministic(t *testing.T) {
	material := identityMaterial(t, "rsa")
	options := Options{Password: "secret", Profile: "modern2023"}

	first, err := Generate(material, options, "seed-a")
	require.NoError(t, err)
	second, err := Generate(material, options, "seed-a")
	require.NoError(t, err)
	require.Equal(t, first, second)

	other, err := Generate(material, options, "seed-b")
	require.NoError(t, err)
	require.NotEqual(t, first, other)
}

func TestGenerateTruststorePasswordless(t *testing.T) {
	material := trustMaterial(t)
	data, err := Generate(material, Options{Profile: "modern2023"}, "seed")
	require.NoError(t, err)

	certificates, err := pkcs12.DecodeTrustStore(data, "")
	require.NoError(t, err)
	require.Len(t, certificates, 1)
	require.True(t, certificates[0].Equal(material.Certificates[0]))
}

func TestGenerateTruststorePasswordProfiles(t *testing.T) {
	material := trustMaterial(t)
	for _, profile := range []string{"modern2023", "legacy-des"} {
		t.Run(profile, func(t *testing.T) {
			data, err := Generate(material, Options{
				Password: "secret", Profile: profile,
			}, "seed")
			require.NoError(t, err)

			certificates, err := pkcs12.DecodeTrustStore(data, "secret")
			require.NoError(t, err)
			require.Len(t, certificates, 1)
			require.True(t, certificates[0].Equal(material.Certificates[0]))
		})
	}
}

func TestGenerateTruststoreDuplicateSubjects(t *testing.T) {
	_, first := createCA(t)
	_, second := createCA(t)
	material := &bundle.Material{
		Manifest:     bundle.Manifest{Schema: bundle.SchemaV6, Type: bundle.TypeTrust},
		Certificates: []*x509.Certificate{first, second},
	}

	for _, password := range []string{"", "secret"} {
		t.Run("password="+password, func(t *testing.T) {
			data, err := Generate(material, Options{
				Password: password, Profile: "modern2023",
			}, "seed")
			require.NoError(t, err)

			certificates, err := pkcs12.DecodeTrustStore(data, password)
			require.NoError(t, err)
			require.Len(t, certificates, 2)
			require.True(t, certificates[0].Equal(first))
			require.True(t, certificates[1].Equal(second))
		})
	}
}

func TestValidateRejectsEd25519(t *testing.T) {
	material := identityMaterial(t, "ed25519")
	err := Validate(material, Options{Password: "secret", Profile: "modern2023"})
	require.ErrorContains(t, err, "not supported by PKCS12")

	_, err = Generate(material, Options{Password: "secret", Profile: "modern2023"}, "seed")
	require.ErrorContains(t, err, "not supported by PKCS12")
}

func TestValidateRejectsInvalidProfile(t *testing.T) {
	material := identityMaterial(t, "rsa")
	err := Validate(material, Options{Password: "secret", Profile: "invalid"})
	require.ErrorContains(t, err, "unsupported PKCS12 profile")

	require.NoError(t, Validate(material, Options{Password: "secret"}))
}

func TestValidateRejectsEmptyMaterial(t *testing.T) {
	require.ErrorContains(t, Validate(nil, Options{}), "nil")
	_, err := Generate(nil, Options{}, "seed")
	require.ErrorContains(t, err, "nil")
}

func identityMaterial(t *testing.T, keyType string) *bundle.Material {
	t.Helper()
	caKey, caCertificate := createCA(t)
	privateKey, leaf := createLeaf(t, keyType, caKey, caCertificate)

	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertificate.Raw})...,
	)
	return &bundle.Material{
		Manifest: bundle.Manifest{Schema: bundle.SchemaV6, Type: bundle.TypeTLSServer},
		Files: map[string][]byte{
			bundle.NameCertificateChain: chainPEM,
			bundle.NamePrivateKey:       keyPEM,
		},
		Certificates: []*x509.Certificate{leaf, caCertificate},
		Leaf:         leaf,
	}
}

func trustMaterial(t *testing.T) *bundle.Material {
	t.Helper()
	_, caCertificate := createCA(t)
	return &bundle.Material{
		Manifest:     bundle.Manifest{Schema: bundle.SchemaV6, Type: bundle.TypeTrust},
		Certificates: []*x509.Certificate{caCertificate},
	}
}

func createCA(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pemcast test CA"},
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

func createLeaf(
	t *testing.T, keyType string, caKey *rsa.PrivateKey, caCertificate *x509.Certificate,
) (crypto.PrivateKey, *x509.Certificate) {
	t.Helper()
	var (
		privateKey crypto.PrivateKey
		publicKey  crypto.PublicKey
	)
	switch keyType {
	case "rsa":
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		privateKey, publicKey = key, &key.PublicKey
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		privateKey, publicKey = key, &key.PublicKey
	case "ed25519":
		public, private, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		privateKey, publicKey = private, public
	default:
		t.Fatalf("unsupported key type %q", keyType)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCertificate, publicKey, caKey)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return privateKey, certificate
}
