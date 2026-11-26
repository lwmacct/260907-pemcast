// Package pack builds local immutable v6 certificate bundles.
package pack

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
	"github.com/lwmacct/260907-pemcast/internal/keyspace"
)

// PackSchema is the manifest schema for the two-file local pack format.
const PackSchema = "pemcast-pack/v1"

const (
	// BundleFileName is the exact etcd bundle value.
	BundleFileName = "bundle.json"
	// PackFileName is the minimal publication manifest.
	PackFileName = "pack.json"
)

// Options describes one local packing operation. Packing never contacts etcd.
type Options struct {
	Type            string
	TargetID        string
	EtcdPrefix      string
	CertificatePath string
	PrivateKeyPath  string
	CAPath          string
}

// Pack contains only placement and human-readable identity fields. Every hash
// and file role lives in bundle.json and is recomputed during validation.
type Pack struct {
	Schema     string `json:"schema"`
	EtcdPrefix string `json:"etcd-prefix"`
	TargetID   string `json:"target-id"`
	Type       string `json:"type"`
	Generation string `json:"generation"`
}

// Result contains the complete bundle bytes and its publication manifest.
type Result struct {
	Pack   Pack
	Bundle []byte
}

// Build validates local certificate material and derives every publication artifact.
func Build(options Options) (Result, error) {
	if !bundle.SafeName(options.TargetID) {
		return Result{}, fmt.Errorf("target id %q is unsafe", options.TargetID)
	}
	keys, err := keyspace.NewKeys(options.EtcdPrefix)
	if err != nil {
		return Result{}, err
	}

	var manifest bundle.Manifest
	var digest string
	switch options.Type {
	case bundle.TypeTLSServer, bundle.TypeTLSClient:
		certificate, err := readFile(options.CertificatePath)
		if err != nil {
			return Result{}, fmt.Errorf("read certificate: %w", err)
		}
		privateKey, err := readFile(options.PrivateKeyPath)
		if err != nil {
			return Result{}, fmt.Errorf("read private key: %w", err)
		}
		manifest, digest = bundle.NewTLSManifest(options.Type, certificate, privateKey)
	case bundle.TypeTrust:
		certificate, err := readFile(options.CAPath)
		if err != nil {
			return Result{}, fmt.Errorf("read CA bundle: %w", err)
		}
		manifest, digest = bundle.NewTrustManifest(certificate)
	default:
		return Result{}, fmt.Errorf("unsupported certificate bundle type %q", options.Type)
	}

	encoded, err := bundle.Encode(manifest)
	if err != nil {
		return Result{}, err
	}
	generation := bundle.Generation(digest)
	return Result{
		Pack: Pack{
			Schema:     PackSchema,
			EtcdPrefix: keys.Prefix(),
			TargetID:   options.TargetID,
			Type:       options.Type,
			Generation: generation,
		},
		Bundle: encoded,
	}, nil
}

// Read loads and strictly validates a two-file pack directory.
func Read(directory string) (Result, error) {
	if strings.TrimSpace(directory) == "" {
		return Result{}, fmt.Errorf("pack directory is empty")
	}
	packData, err := os.ReadFile(filepath.Join(directory, PackFileName))
	if err != nil {
		return Result{}, fmt.Errorf("read pack manifest: %w", err)
	}
	var manifest Pack
	if err := json.Unmarshal(packData, &manifest, json.RejectUnknownMembers(true)); err != nil {
		return Result{}, fmt.Errorf("decode pack manifest: %w", err)
	}
	bundleData, err := os.ReadFile(filepath.Join(directory, BundleFileName))
	if err != nil {
		return Result{}, fmt.Errorf("read pack bundle: %w", err)
	}
	result := Result{Pack: manifest, Bundle: bundleData}
	if err := Validate(result); err != nil {
		return Result{}, err
	}
	return result, nil
}

// Validate independently derives and checks every pack field used by publish.
func Validate(result Result) error {
	packManifest := result.Pack
	if packManifest.Schema != PackSchema {
		return fmt.Errorf("unsupported pack schema %q", packManifest.Schema)
	}
	if _, err := keyspace.NewKeys(packManifest.EtcdPrefix); err != nil {
		return err
	}
	if !bundle.SafeName(packManifest.TargetID) {
		return fmt.Errorf("pack target id %q is unsafe", packManifest.TargetID)
	}

	manifest, _, digest, err := bundle.Decode(result.Bundle)
	if err != nil {
		return fmt.Errorf("decode pack bundle: %w", err)
	}
	if err := bundle.ValidateGeneration(packManifest.Generation, digest); err != nil {
		return fmt.Errorf("pack generation is invalid: %w", err)
	}
	if packManifest.Type != manifest.Type {
		return fmt.Errorf("pack type %q does not match bundle type %q", packManifest.Type, manifest.Type)
	}
	return nil
}

// Write creates a new two-file output directory. It refuses to replace an
// existing directory.
func Write(outputDir string, result Result) error {
	outputDir = filepath.Clean(outputDir)
	if outputDir == "." || outputDir == string(filepath.Separator) || !filepath.IsAbs(outputDir) {
		return fmt.Errorf("output directory %q must be a clean absolute non-root path", outputDir)
	}
	if err := Validate(result); err != nil {
		return fmt.Errorf("refuse invalid pack: %w", err)
	}
	if _, err := os.Stat(outputDir); err == nil {
		return fmt.Errorf("output directory %q already exists", outputDir)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect output directory: %w", err)
	}

	parent := filepath.Dir(outputDir)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return fmt.Errorf("create output parent: %w", err)
	}
	staging, err := os.MkdirTemp(parent, ".pemcast-pack-*")
	if err != nil {
		return fmt.Errorf("create staging output: %w", err)
	}
	keepStaging := true
	defer func() {
		if keepStaging {
			_ = os.RemoveAll(staging)
		}
	}()

	packData, err := json.Marshal(result.Pack)
	if err != nil {
		return fmt.Errorf("encode pack manifest: %w", err)
	}
	if err := writeFile(filepath.Join(staging, BundleFileName), result.Bundle, 0o600); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(staging, PackFileName), append(packData, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(staging, outputDir); err != nil {
		return fmt.Errorf("publish pack output: %w", err)
	}
	keepStaging = false
	return nil
}

func readFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("path is empty")
	}
	return os.ReadFile(path)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create file %q: %w", path, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write file %q: %w", path, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync file %q: %w", path, err)
	}
	return file.Close()
}
