// Package keystore derives PKCS12 keystores and truststores from verified
// pemcast bundles. Derivation happens at activation time so the v6 bundle
// protocol, remote generation, and etcd value remain PEM-only.
package keystore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
	"github.com/lwmacct/260907-pemcast/internal/config"
)

// Options selects the PKCS12 password and encryption profile.
type Options struct {
	Password string
	Profile  string
}

// Validate reports whether material can be represented by the configured
// PKCS12 store. It performs no encoding and is safe for dry-run reconciliation.
func Validate(material *bundle.Material, options Options) error {
	if material == nil {
		return fmt.Errorf("bundle material is nil")
	}
	if _, err := encoderFor(options.Profile); err != nil {
		return err
	}
	switch material.Manifest.Type {
	case bundle.TypeTLSServer, bundle.TypeTLSClient:
		if options.Password == "" {
			return fmt.Errorf("password is required for identity PKCS12 keystores")
		}
		_, err := parsePrivateKey(material.Files[bundle.NamePrivateKey])
		return err
	case bundle.TypeTrust:
		if len(material.Certificates) == 0 {
			return fmt.Errorf("trust bundle contains no certificates")
		}
		return nil
	default:
		return fmt.Errorf("unsupported bundle type %q", material.Manifest.Type)
	}
}

// Generate derives one deterministic PKCS12 store from verified material.
// The seed makes encryption salts and IVs reproducible without making the
// password part of the release name. The same material, options, and seed
// always produce identical bytes.
func Generate(material *bundle.Material, options Options, seed string) ([]byte, error) {
	if material == nil {
		return nil, fmt.Errorf("bundle material is nil")
	}
	switch material.Manifest.Type {
	case bundle.TypeTLSServer, bundle.TypeTLSClient:
		if options.Password == "" {
			return nil, fmt.Errorf("password is required for identity PKCS12 keystores")
		}
		return encodeKeystore(material, options, seed)
	case bundle.TypeTrust:
		return encodeTruststore(material, options, seed)
	default:
		return nil, fmt.Errorf("unsupported bundle type %q", material.Manifest.Type)
	}
}

func encodeKeystore(material *bundle.Material, options Options, seed string) ([]byte, error) {
	key, err := parsePrivateKey(material.Files[bundle.NamePrivateKey])
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	if material.Leaf == nil {
		return nil, fmt.Errorf("bundle has no leaf certificate")
	}
	encoder, err := encoderFor(options.Profile)
	if err != nil {
		return nil, err
	}
	var chain []*x509.Certificate
	if len(material.Certificates) > 1 {
		chain = material.Certificates[1:]
	}
	data, err := encoder.WithRand(newDeterministicReader(seed)).Encode(
		key, material.Leaf, chain, options.Password,
	)
	if err != nil {
		return nil, fmt.Errorf("encode PKCS12 keystore: %w", err)
	}
	if err := verifyKeystore(data, options.Password, material); err != nil {
		return nil, fmt.Errorf("verify generated PKCS12 keystore: %w", err)
	}
	return data, nil
}

func encodeTruststore(material *bundle.Material, options Options, seed string) ([]byte, error) {
	if len(material.Certificates) == 0 {
		return nil, fmt.Errorf("trust bundle contains no certificates")
	}
	entries := trustStoreEntries(material.Certificates)
	var (
		data []byte
		err  error
	)
	if options.Password == "" {
		data, err = pkcs12.Passwordless.EncodeTrustStoreEntries(entries, "")
	} else {
		var encoder *pkcs12.Encoder
		encoder, err = encoderFor(options.Profile)
		if err != nil {
			return nil, err
		}
		data, err = encoder.WithRand(newDeterministicReader(seed)).
			EncodeTrustStoreEntries(entries, options.Password)
	}
	if err != nil {
		return nil, fmt.Errorf("encode PKCS12 truststore: %w", err)
	}
	if err := verifyTruststore(data, options.Password, material); err != nil {
		return nil, fmt.Errorf("verify generated PKCS12 truststore: %w", err)
	}
	return data, nil
}

func trustStoreEntries(certificates []*x509.Certificate) []pkcs12.TrustStoreEntry {
	entries := make([]pkcs12.TrustStoreEntry, 0, len(certificates))
	for index, certificate := range certificates {
		entries = append(entries, pkcs12.TrustStoreEntry{
			Cert:         certificate,
			FriendlyName: fmt.Sprintf("%s-%d", certificate.Subject.String(), index),
		})
	}
	return entries
}

func encoderFor(profile string) (*pkcs12.Encoder, error) {
	switch profile {
	case "", config.PKCS12ProfileModern2023:
		return pkcs12.Modern2023, nil
	case config.PKCS12ProfileLegacyDES:
		return pkcs12.LegacyDES, nil
	default:
		return nil, fmt.Errorf("unsupported PKCS12 profile %q", profile)
	}
}

func parsePrivateKey(data []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("private key contains no PEM data")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return supportedPrivateKey(key)
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("private key type is not supported by PKCS12 output")
}

func supportedPrivateKey(key any) (crypto.PrivateKey, error) {
	switch typed := key.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey:
		return typed, nil
	default:
		return nil, fmt.Errorf("private key type %T is not supported by PKCS12 output", key)
	}
}

func verifyKeystore(data []byte, password string, material *bundle.Material) error {
	key, leaf, chain, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		return err
	}
	if !leaf.Equal(material.Leaf) {
		return fmt.Errorf("leaf certificate mismatch")
	}
	if len(chain) != max(0, len(material.Certificates)-1) {
		return fmt.Errorf("certificate chain length mismatch")
	}
	for index := range chain {
		if !chain[index].Equal(material.Certificates[index+1]) {
			return fmt.Errorf("certificate chain position %d mismatch", index)
		}
	}
	return verifyPrivateKey(key, material.Leaf)
}

func verifyPrivateKey(key crypto.PrivateKey, leaf *x509.Certificate) error {
	switch typed := key.(type) {
	case *rsa.PrivateKey:
		public, ok := leaf.PublicKey.(*rsa.PublicKey)
		if !ok || typed.PublicKey.E != public.E || typed.PublicKey.N.Cmp(public.N) != 0 {
			return fmt.Errorf("private key does not match certificate")
		}
	case *ecdsa.PrivateKey:
		public, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok || !typed.PublicKey.Equal(public) {
			return fmt.Errorf("private key does not match certificate")
		}
	default:
		return fmt.Errorf("private key type %T is not supported", key)
	}
	return nil
}

func verifyTruststore(data []byte, password string, material *bundle.Material) error {
	certificates, err := pkcs12.DecodeTrustStore(data, password)
	if err != nil {
		return err
	}
	if len(certificates) != len(material.Certificates) {
		return fmt.Errorf("certificate count mismatch")
	}
	for index := range certificates {
		if !certificates[index].Equal(material.Certificates[index]) {
			return fmt.Errorf("certificate %d mismatch", index)
		}
	}
	return nil
}

// deterministicReader expands a seed into a reproducible byte stream. PKCS12
// only uses it for salts and IVs, which are public; deterministic values keep
// a release byte-identical across verification and repeated activation.
type deterministicReader struct {
	prefix  []byte
	counter uint64
	buffer  []byte
}

func newDeterministicReader(seed string) *deterministicReader {
	return &deterministicReader{prefix: []byte(seed)}
}

func (r *deterministicReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.buffer) < len(p) {
		r.counter++
		var counter [8]byte
		binary.BigEndian.PutUint64(counter[:], r.counter)
		block := sha256.New()
		_, _ = block.Write(r.prefix)
		_, _ = block.Write(counter[:])
		r.buffer = append(r.buffer, block.Sum(nil)...)
	}
	copied := copy(p, r.buffer)
	r.buffer = r.buffer[copied:]
	return copied, nil
}
