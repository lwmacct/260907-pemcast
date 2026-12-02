package config

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
)

func (t Target) Validate() error {
	if strings.TrimSpace(t.ID) == "" || strings.Contains(t.ID, "/") {
		return fmt.Errorf("id must be non-empty and contain no slash")
	}
	if !validBundleType(t.Type) {
		return fmt.Errorf("type must be one of tls-server, tls-client, or trust")
	}
	if t.DeletePolicy != "retain" && t.DeletePolicy != "fail" {
		return fmt.Errorf("delete-policy must be retain or fail")
	}
	if !filepath.IsAbs(t.Output.Root) {
		return fmt.Errorf("output.root must be absolute")
	}
	if filepath.Clean(t.Output.Root) != t.Output.Root || t.Output.Root == string(filepath.Separator) {
		return fmt.Errorf("output.root must be a clean, absolute, non-root path")
	}
	if t.Output.Group < 0 || uint64(t.Output.Group) > 4294967294 {
		return fmt.Errorf("output.group must be a gid between 0 and 4294967294")
	}
	expectedRoles := expectedOutputRoles(t.Type)
	if len(expectedRoles) == 0 {
		return fmt.Errorf("type must be one of tls-server, tls-client, or trust")
	}
	if len(t.Output.Files) != len(expectedRoles) {
		return fmt.Errorf("type %q requires exactly %d output files", t.Type, len(expectedRoles))
	}
	for role := range t.Output.Files {
		if _, ok := expectedRoles[role]; !ok {
			return fmt.Errorf("output.files role %q is not valid for type %q", role, t.Type)
		}
	}
	names := make(map[string]struct{}, len(t.Output.Files))
	for role, file := range t.Output.Files {
		if !safeBundleName(file.Name) {
			return fmt.Errorf("output.files[%s].name must be a safe file name", role)
		}
		if reservedOutputName(file.Name) {
			return fmt.Errorf("output.files[%s].name %q is reserved", role, file.Name)
		}
		if err := file.Mode.validate(); err != nil {
			return fmt.Errorf("output.files[%s].mode is invalid: %w", role, err)
		}
		if file.Mode.Perm() == 0 {
			return fmt.Errorf("output.files[%s].mode must not be zero", role)
		}
		if _, exists := names[file.Name]; exists {
			return fmt.Errorf("output file name %q is duplicated", file.Name)
		}
		names[file.Name] = struct{}{}
	}
	if t.Output.PKCS12 != nil {
		pkcs12 := t.Output.PKCS12.normalized(t.Type)
		if err := pkcs12.validate(t.Type); err != nil {
			return fmt.Errorf("output.pkcs12: %w", err)
		}
		remoteNames := outputRemoteNames(t.Output.Files)
		for _, name := range pkcs12.outputNames() {
			if _, exists := names[name]; exists {
				return fmt.Errorf("output file name %q is duplicated", name)
			}
			if _, exists := remoteNames[name]; exists {
				return fmt.Errorf("output file name %q is reserved for a bundle role", name)
			}
			names[name] = struct{}{}
		}
	}
	if t.Output.CombinedPEM != nil {
		combined := t.Output.CombinedPEM.normalized()
		if err := combined.validate(t.Type); err != nil {
			return fmt.Errorf("output.combined-pem: %w", err)
		}
		if _, exists := names[combined.Name]; exists {
			return fmt.Errorf("output file name %q is duplicated", combined.Name)
		}
		if _, exists := outputRemoteNames(t.Output.Files)[combined.Name]; exists {
			return fmt.Errorf("output file name %q is reserved for a bundle role", combined.Name)
		}
		names[combined.Name] = struct{}{}
	}
	if t.Validation.MinimumValidity <= 0 {
		return fmt.Errorf("validation.minimum-validity must be positive")
	}
	if t.Type != bundle.TypeTLSServer && len(t.Validation.ServerNames) > 0 {
		return fmt.Errorf("validation.server-names is only valid for tls-server targets")
	}
	seenServerName := make(map[string]struct{}, len(t.Validation.ServerNames))
	for index, name := range t.Validation.ServerNames {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("validation.server-names[%d] must not be empty", index)
		}
		if _, exists := seenServerName[name]; exists {
			return fmt.Errorf("validation server name %q is duplicated", name)
		}
		seenServerName[name] = struct{}{}
	}
	if t.Hook.Timeout < 0 {
		return fmt.Errorf("hook.timeout must not be negative")
	}
	if strings.TrimSpace(t.Hook.Path) != "" && t.Hook.Timeout <= 0 {
		return fmt.Errorf("hook.timeout must be positive when hook.path is configured")
	}
	for index, name := range t.Hook.PassEnvironment {
		if !validEnvironmentName(name) {
			return fmt.Errorf("hook.pass-environment[%d] must be a valid environment variable name", index)
		}
	}
	return nil
}

func validBundleType(value string) bool {
	return value == bundle.TypeTLSServer || value == bundle.TypeTLSClient || value == bundle.TypeTrust
}

func reservedOutputName(name string) bool {
	switch name {
	case DefaultCurrentLink, ".pemcast", ".pemcast-digest", ".pemcast-derivation":
		return true
	default:
		return false
	}
}

func outputRemoteNames(files map[string]OutputFile) map[string]struct{} {
	names := make(map[string]struct{}, len(files))
	for role := range files {
		switch role {
		case bundle.RoleCertificateChain:
			names[bundle.NameCertificateChain] = struct{}{}
		case bundle.RolePrivateKey:
			names[bundle.NamePrivateKey] = struct{}{}
		case bundle.RoleCACertificate:
			names[bundle.NameCABundle] = struct{}{}
		}
	}
	return names
}

func (p PKCS12) normalized(bundleType string) PKCS12 {
	if p.Name == "" {
		p.Name = defaultPKCS12Name(bundleType)
	}
	if p.Mode == "" {
		p.Mode = defaultPKCS12Mode(bundleType)
	}
	if p.Profile == "" {
		p.Profile = PKCS12ProfileModern2023
	}
	if p.PasswordFile != nil {
		passwordFile := *p.PasswordFile
		if passwordFile.Name == "" {
			passwordFile.Name = strings.TrimSuffix(p.Name, filepath.Ext(p.Name)) + ".password"
		}
		if passwordFile.Mode == "" {
			passwordFile.Mode = FileMode("0600")
		}
		p.PasswordFile = &passwordFile
	}
	if p.KeyPasswordFile != nil {
		keyPasswordFile := *p.KeyPasswordFile
		if keyPasswordFile.Name == "" {
			keyPasswordFile.Name = "key.password"
		}
		if keyPasswordFile.Mode == "" {
			keyPasswordFile.Mode = FileMode("0600")
		}
		p.KeyPasswordFile = &keyPasswordFile
	}
	return p
}

func (p CombinedPEM) normalized() CombinedPEM {
	if p.Name == "" {
		p.Name = "identity.pem"
	}
	if p.Mode == "" {
		p.Mode = FileMode("0600")
	}
	return p
}

func (p PKCS12) validate(bundleType string) error {
	if !safeBundleName(p.Name) {
		return fmt.Errorf("name must be a safe file name")
	}
	if reservedOutputName(p.Name) {
		return fmt.Errorf("name %q is reserved", p.Name)
	}
	if err := p.Mode.validate(); err != nil {
		return fmt.Errorf("mode is invalid: %w", err)
	}
	if p.Mode.Perm() == 0 {
		return fmt.Errorf("mode must not be zero")
	}
	switch p.Profile {
	case PKCS12ProfileModern2023, PKCS12ProfileLegacyDES:
	default:
		return fmt.Errorf("profile must be %q or %q", PKCS12ProfileModern2023, PKCS12ProfileLegacyDES)
	}
	if bundleType != bundle.TypeTrust && p.Password == "" {
		return fmt.Errorf("password is required for %s targets", bundleType)
	}
	if bundleType == bundle.TypeTrust && (p.PasswordFile != nil || p.KeyPasswordFile != nil) {
		return fmt.Errorf("password files are only valid for identity targets")
	}
	if p.PasswordFile != nil {
		if err := p.PasswordFile.validate("password-file"); err != nil {
			return err
		}
	}
	if p.KeyPasswordFile != nil {
		if err := p.KeyPasswordFile.validate("key-password-file"); err != nil {
			return err
		}
	}
	if p.PasswordFile != nil && p.KeyPasswordFile != nil && p.PasswordFile.Name == p.KeyPasswordFile.Name {
		return fmt.Errorf("password-file and key-password-file must use different names")
	}
	return nil
}

// outputNames returns every public file name owned by this PKCS12 output.
func (p PKCS12) outputNames() []string {
	names := []string{p.Name}
	if p.PasswordFile != nil {
		names = append(names, p.PasswordFile.Name)
	}
	if p.KeyPasswordFile != nil {
		names = append(names, p.KeyPasswordFile.Name)
	}
	return names
}

func (c CredentialFile) validate(field string) error {
	if !safeBundleName(c.Name) {
		return fmt.Errorf("%s.name must be a safe file name", field)
	}
	if reservedOutputName(c.Name) {
		return fmt.Errorf("%s.name %q is reserved", field, c.Name)
	}
	if err := c.Mode.validate(); err != nil {
		return fmt.Errorf("%s.mode is invalid: %w", field, err)
	}
	if c.Mode.Perm() == 0 {
		return fmt.Errorf("%s.mode must not be zero", field)
	}
	return nil
}

func (p CombinedPEM) validate(bundleType string) error {
	if bundleType == bundle.TypeTrust {
		return fmt.Errorf("combined-pem is only valid for identity targets")
	}
	if !safeBundleName(p.Name) {
		return fmt.Errorf("name must be a safe file name")
	}
	if reservedOutputName(p.Name) {
		return fmt.Errorf("name %q is reserved", p.Name)
	}
	if err := p.Mode.validate(); err != nil {
		return fmt.Errorf("mode is invalid: %w", err)
	}
	if p.Mode.Perm() == 0 {
		return fmt.Errorf("mode must not be zero")
	}
	return nil
}

func defaultPKCS12Name(bundleType string) string {
	if bundleType == bundle.TypeTrust {
		return "truststore.p12"
	}
	return "keystore.p12"
}

func defaultPKCS12Mode(bundleType string) FileMode {
	if bundleType == bundle.TypeTrust {
		return FileMode("0644")
	}
	return FileMode("0600")
}

func expectedOutputRoles(bundleType string) map[string]struct{} {
	switch bundleType {
	case bundle.TypeTLSServer, bundle.TypeTLSClient:
		return map[string]struct{}{bundle.RoleCertificateChain: {}, bundle.RolePrivateKey: {}}
	case bundle.TypeTrust:
		return map[string]struct{}{bundle.RoleCACertificate: {}}
	default:
		return nil
	}
}

func normalizeOutputFiles(bundleType string, files map[string]OutputFile) map[string]OutputFile {
	defaults := defaultOutputFiles(bundleType)
	if defaults == nil {
		if files == nil {
			return nil
		}
		result := make(map[string]OutputFile, len(files))
		for role, file := range files {
			result[role] = file
		}
		return result
	}
	result := make(map[string]OutputFile, len(defaults))
	for role, file := range files {
		if _, exists := defaults[role]; !exists {
			result[role] = file
		}
	}
	for role, resolved := range defaults {
		if override, exists := files[role]; exists {
			if override.Name != "" {
				resolved.Name = override.Name
			}
			if override.Mode != "" {
				resolved.Mode = override.Mode
			}
		}
		result[role] = resolved
	}
	return result
}

func defaultOutputFiles(bundleType string) map[string]OutputFile {
	switch bundleType {
	case bundle.TypeTLSServer, bundle.TypeTLSClient:
		return map[string]OutputFile{
			bundle.RoleCertificateChain: {Name: bundle.NameCertificateChain, Mode: FileMode("0644")},
			bundle.RolePrivateKey:       {Name: bundle.NamePrivateKey, Mode: FileMode("0600")},
		}
	case bundle.TypeTrust:
		return map[string]OutputFile{
			bundle.RoleCACertificate: {Name: bundle.NameCABundle, Mode: FileMode("0644")},
		}
	default:
		return nil
	}
}

func validEnvironmentName(name string) bool {
	if name == "" {
		return false
	}
	for index, character := range name {
		valid := character == '_' ||
			(character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(index > 0 && character >= '0' && character <= '9')
		if !valid {
			return false
		}
	}
	return true
}

func safeBundleName(value string) bool {
	return value != "" && value != "." && value != ".." && filepath.Base(value) == value && !strings.ContainsAny(value, `/\\`)
}
