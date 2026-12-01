// Package pemstore derives a combined PEM file from verified identity
// material. The file contains one PKCS#8 private key followed by the full
// certificate chain. It is a local output-side artifact and does not change
// the v6 bundle protocol.
package pemstore

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
)

// Generate returns a deterministic combined PEM file for one identity bundle.
// The private key is normalized to PKCS#8 even when the bundle contains a
// PKCS#1 or SEC1 PEM block. This is required by consumers such as Kafka 4.4+
// whose default SSL engine only accepts PKCS#8 PEM keys.
func Generate(material *bundle.Material) ([]byte, error) {
	if material == nil {
		return nil, fmt.Errorf("bundle material is nil")
	}
	if material.Leaf == nil {
		return nil, fmt.Errorf("bundle has no leaf certificate")
	}

	keyData := material.Files[bundle.NamePrivateKey]
	chainData := material.Files[bundle.NameCertificateChain]
	if len(keyData) == 0 {
		return nil, fmt.Errorf("bundle has no private key")
	}
	if len(chainData) == 0 {
		return nil, fmt.Errorf("bundle has no certificate chain")
	}

	key, err := parsePrivateKey(keyData)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	if err := verifyPublicKey(key, material.Leaf); err != nil {
		return nil, err
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode private key as PKCS#8: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	combined := make([]byte, 0, len(keyPEM)+len(chainData)+1)
	combined = append(combined, keyPEM...)
	if chainData[len(chainData)-1] != '\n' {
		combined = append(combined, '\n')
	}
	combined = append(combined, chainData...)
	if combined[len(combined)-1] != '\n' {
		combined = append(combined, '\n')
	}
	return combined, nil
}

// Validate reports whether material can be represented as a combined PEM
// file. It performs no file I/O and is safe for dry-run reconciliation.
func Validate(material *bundle.Material) error {
	_, err := Generate(material)
	return err
}

func parsePrivateKey(data []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("private key contains no PEM data")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("private key type is not supported")
}

func verifyPublicKey(key crypto.PrivateKey, leaf *x509.Certificate) error {
	private, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return fmt.Errorf("private key type %T is not supported", key)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		return fmt.Errorf("encode private key public key: %w", err)
	}
	leafDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("encode certificate public key: %w", err)
	}
	if !bytes.Equal(publicDER, leafDER) {
		return fmt.Errorf("private key does not match certificate")
	}
	return nil
}
