// Package deploy atomically activates verified bundles using release directories.
package deploy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
	"github.com/lwmacct/260907-pemcast/internal/config"
	"github.com/lwmacct/260907-pemcast/internal/keystore"
	"github.com/lwmacct/260907-pemcast/internal/pemstore"
)

const managedDirectory = ".pemcast"
const stableLinkTmpSuffix = ".pemcast-tmp"
const currentLinkName = "current"
const derivationMarker = ".pemcast-derivation"

// Result describes an active local release.
type Result struct {
	Changed            bool
	PreviousGeneration string
	ChangedFiles       []string
	ReleaseDir         string
	CurrentDir         string
}

// Deployer installs immutable local release directories and switches one symlink.
type Deployer struct{}

func New() *Deployer { return &Deployer{} }

// ReleaseIdentity identifies the selected local release. Digest is the remote
// bundle digest; Derivation is the content hash of derived files and is empty
// for releases that contain only canonical bundle roles.
type ReleaseIdentity struct {
	Digest     string
	Derivation string
}

// CurrentIdentity reads the content identity stored in the selected release
// and rejects a current path that is not a safely scoped managed symlink.
func (d *Deployer) CurrentIdentity(output config.Output) (ReleaseIdentity, error) {
	linkPath := filepath.Join(output.Root, currentLinkName)
	info, err := os.Lstat(linkPath)
	if errors.Is(err, os.ErrNotExist) {
		return ReleaseIdentity{}, nil
	}
	if err != nil {
		return ReleaseIdentity{}, err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return ReleaseIdentity{}, fmt.Errorf("current path is not a symlink")
	}
	target, err := os.Readlink(linkPath)
	if err != nil {
		return ReleaseIdentity{}, err
	}
	if filepath.IsAbs(target) || filepath.Clean(target) != target {
		return ReleaseIdentity{}, fmt.Errorf("current symlink target %q must be clean and relative", target)
	}
	release, ok := managedReleaseTarget(target)
	if !ok {
		return ReleaseIdentity{}, fmt.Errorf("current symlink target %q is outside managed releases", target)
	}
	digest, derivation, err := parseReleaseName(release)
	if err != nil {
		return ReleaseIdentity{}, fmt.Errorf("current symlink target %q: %w", target, err)
	}
	data, err := os.ReadFile(filepath.Join(linkPath, ".pemcast-digest"))
	if err != nil {
		return ReleaseIdentity{}, err
	}
	markerDigest := strings.TrimSpace(string(data))
	if markerDigest == "" || markerDigest != digest {
		return ReleaseIdentity{}, fmt.Errorf(
			"current release digest %q does not match symlink release %q", markerDigest, digest,
		)
	}
	if derivation != "" {
		data, err = os.ReadFile(filepath.Join(linkPath, derivationMarker))
		if err != nil {
			return ReleaseIdentity{}, err
		}
		markerDerivation := strings.TrimSpace(string(data))
		if markerDerivation != derivation {
			return ReleaseIdentity{}, fmt.Errorf(
				"current release derivation %q does not match symlink release %q",
				markerDerivation, derivation,
			)
		}
	}
	return ReleaseIdentity{Digest: digest, Derivation: derivation}, nil
}

// CurrentDigest returns the remote bundle digest of the selected release.
func (d *Deployer) CurrentDigest(output config.Output) (string, error) {
	identity, err := d.CurrentIdentity(output)
	if err != nil {
		return "", err
	}
	return identity.Digest, nil
}

func parseReleaseName(release string) (string, string, error) {
	rest, ok := strings.CutPrefix(release, "sha256-")
	if !ok || rest == "" || strings.ContainsAny(rest, `/\`) {
		return "", "", fmt.Errorf("release name %q is not content-addressed", release)
	}
	digest, derivation, hasDerivation := strings.Cut(rest, "-")
	if !safeReleaseComponent(digest) {
		return "", "", fmt.Errorf("release name %q has an invalid digest", release)
	}
	if !hasDerivation {
		return digest, "", nil
	}
	if !safeReleaseComponent(derivation) {
		return "", "", fmt.Errorf("release name %q has an invalid derivation", release)
	}
	return digest, derivation, nil
}

func safeReleaseComponent(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.ContainsAny(value, `/\`)
}

func releaseName(digest, derivation string) string {
	if derivation == "" {
		return "sha256-" + digest
	}
	return "sha256-" + digest + "-" + derivation
}

type releaseContent struct {
	material   *bundle.Material
	output     config.Output
	derived    map[string][]byte
	derivation string
}

func prepareRelease(material *bundle.Material, output config.Output) (*releaseContent, error) {
	content := &releaseContent{
		material: material, output: output, derived: make(map[string][]byte),
	}
	files := output.OrderedDerivedFiles()
	for _, file := range files {
		var data []byte
		var err error
		switch file.Kind {
		case config.DerivedKindKeystore, config.DerivedKindTruststore:
			seed := material.Digest + "\x00" + file.Kind + "\x00" + file.Password
			data, err = keystore.Generate(material, keystore.Options{
				Password: file.Password, Profile: file.Profile,
			}, seed)
		case config.DerivedKindCombinedPEM:
			data, err = pemstore.Generate(material)
		case config.DerivedKindPasswordFile:
			data = []byte(file.Password)
		default:
			return nil, fmt.Errorf("unsupported derived file kind %q", file.Kind)
		}
		if err != nil {
			return nil, fmt.Errorf("generate derived file %q: %w", file.Name, err)
		}
		content.derived[file.Name] = data
	}
	content.derivation = derivationDigest(output, content.derived)
	return content, nil
}

// derivationDigest binds the release identity to the output materialization
// configuration. It stays empty for a default output without derived files so
// existing release names remain stable; any group or role-mode change, and
// every derived file, produces a digest and therefore a new immutable release.
func derivationDigest(output config.Output, derived map[string][]byte) string {
	if len(derived) == 0 && !output.HasNonDefaultPermissions() {
		return ""
	}
	hasher := sha256.New()
	_, _ = fmt.Fprintf(hasher, "group\x00%d\x00", output.Group)
	for _, file := range output.OrderedFiles() {
		_, _ = fmt.Fprintf(hasher, "role\x00%s\x00%s\x00%s\x00", file.Role, file.Name, file.Mode)
	}
	for _, file := range output.OrderedDerivedFiles() {
		profile := file.Profile
		if file.Password == "" {
			profile = ""
		}
		_, _ = fmt.Fprintf(
			hasher, "%s\x00%s\x00%s\x00%s\x00",
			file.Kind, file.Name, file.Mode, profile,
		)
		_, _ = hasher.Write(derived[file.Name])
		_, _ = hasher.Write([]byte{0})
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

// Activate writes a complete release and atomically replaces the current link.
func (d *Deployer) Activate(material *bundle.Material, output config.Output) (Result, error) {
	if material == nil {
		return Result{}, fmt.Errorf("bundle material is nil")
	}
	if err := ensureDirectory(output.Root, output.DirectoryMode(), output.Group); err != nil {
		return Result{}, fmt.Errorf("prepare output root: %w", err)
	}
	if err := ensureDirectory(
		filepath.Join(output.Root, managedDirectory), output.DirectoryMode(), output.Group,
	); err != nil {
		return Result{}, fmt.Errorf("prepare managed directory: %w", err)
	}
	releasesRoot := filepath.Join(output.Root, managedDirectory, "releases")
	if err := ensureDirectory(releasesRoot, output.DirectoryMode(), output.Group); err != nil {
		return Result{}, fmt.Errorf("create releases directory: %w", err)
	}
	identity, err := d.CurrentIdentity(output)
	if err != nil {
		return Result{}, fmt.Errorf("read active release identity: %w", err)
	}
	previousGeneration := ""
	if identity.Digest != "" {
		previousGeneration = bundle.Generation(identity.Digest)
	}
	currentDir := filepath.Join(output.Root, currentLinkName)
	content, err := prepareRelease(material, output)
	if err != nil {
		return Result{}, err
	}
	if identity.Digest == material.Digest && identity.Derivation == content.derivation {
		releaseDir := filepath.Join(
			output.Root, managedDirectory, "releases", releaseName(identity.Digest, identity.Derivation),
		)
		if err := verifyRelease(releaseDir, content); err != nil {
			return Result{}, fmt.Errorf("verify active release: %w", err)
		}
		if err := updateStableLinks(output, false); err != nil {
			return Result{}, fmt.Errorf("repair stable links: %w", err)
		}
		return Result{PreviousGeneration: previousGeneration, CurrentDir: currentDir}, nil
	}
	changedFiles := changedPublicFiles(output, content)
	name := releaseName(material.Digest, content.derivation)
	releaseDir := filepath.Join(releasesRoot, name)
	if err := d.ensureRelease(releaseDir, content); err != nil {
		return Result{}, err
	}
	if err := switchSymlink(
		output.Root, currentLinkName, filepath.Join(managedDirectory, "releases", name),
		output.DirectoryMode(), output.Group,
	); err != nil {
		return Result{}, fmt.Errorf("activate release: %w", err)
	}
	if err := updateStableLinks(output, true); err != nil {
		return Result{}, fmt.Errorf("update stable links: %w", err)
	}
	if err := pruneReleases(releasesRoot, name, config.DefaultRetainReleases); err != nil {
		return Result{}, fmt.Errorf("prune old releases: %w", err)
	}
	return Result{
		Changed: true, PreviousGeneration: previousGeneration, ChangedFiles: changedFiles,
		ReleaseDir: releaseDir, CurrentDir: currentDir,
	}, nil
}

// changedPublicFiles reports the root-level public aliases whose bytes differ
// from the currently active release. It runs before the current symlink moves.
func changedPublicFiles(output config.Output, content *releaseContent) []string {
	changed := make([]string, 0, len(output.Files)+len(content.derived))
	for _, file := range output.OrderedFiles() {
		current, err := os.ReadFile(filepath.Join(output.Root, currentLinkName, file.Remote))
		if err != nil || !bytes.Equal(current, content.material.Files[file.Remote]) {
			changed = append(changed, file.Name)
		}
	}
	for _, file := range output.OrderedDerivedFiles() {
		current, err := os.ReadFile(filepath.Join(output.Root, currentLinkName, file.Name))
		if err != nil || !bytes.Equal(current, content.derived[file.Name]) {
			changed = append(changed, file.Name)
		}
	}
	return changed
}

// updateStableLinks ensures each public role file has a root-level symlink
// through current. A changed generation forces replacement even when the link
// text is unchanged, producing Create events for fsnotify consumers. An
// unchanged generation only repairs missing or incorrect links.
func updateStableLinks(output config.Output, force bool) error {
	expected := make(map[string]struct{}, len(output.Files)+1)
	for _, file := range output.OrderedFiles() {
		expected[file.Name] = struct{}{}
	}
	for _, file := range output.OrderedDerivedFiles() {
		expected[file.Name] = struct{}{}
	}
	if err := removeStaleManagedAliases(output.Root, expected); err != nil {
		return err
	}
	for _, file := range output.OrderedFiles() {
		if err := updateStableLink(output.Root, file.Name, file.Remote, force, output.Group); err != nil {
			return err
		}
	}
	for _, file := range output.OrderedDerivedFiles() {
		if err := updateStableLink(output.Root, file.Name, file.Name, force, output.Group); err != nil {
			return err
		}
	}
	return syncDirectory(output.Root)
}

func updateStableLink(root, name, remote string, force bool, gid int) error {
	linkPath := filepath.Join(root, name)
	target := filepath.Join(currentLinkName, remote)
	if !force {
		if existing, err := os.Readlink(linkPath); err == nil && existing == target {
			if err := lchownPath(linkPath, gid); err != nil {
				return err
			}
			return nil
		}
	}
	if info, err := os.Lstat(linkPath); err == nil && info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("public file %q is not a symlink", name)
	}
	tmpPath := filepath.Join(root, "."+name+stableLinkTmpSuffix)
	_ = os.Remove(tmpPath)
	if err := os.Symlink(target, tmpPath); err != nil {
		return fmt.Errorf("create stable link staging %q: %w", tmpPath, err)
	}
	if err := lchownPath(tmpPath, gid); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, linkPath); err != nil {
		return fmt.Errorf("activate stable link %q: %w", linkPath, err)
	}
	return nil
}

func removeStaleManagedAliases(root string, expected map[string]struct{}) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	removed := false
	for _, entry := range entries {
		name := entry.Name()
		if name == currentLinkName || name == managedDirectory {
			continue
		}
		if _, exists := expected[name]; exists {
			continue
		}
		path := filepath.Join(root, name)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("output root contains unexpected unmanaged entry %q", name)
		}
		target, err := os.Readlink(path)
		if err != nil {
			return err
		}
		if !isManagedAliasTarget(target) {
			return fmt.Errorf("output root contains unexpected unmanaged entry %q", name)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove stale public alias %q: %w", name, err)
		}
		removed = true
	}
	if removed {
		return syncDirectory(root)
	}
	return nil
}

func isManagedAliasTarget(target string) bool {
	if target == "" || filepath.IsAbs(target) || filepath.Clean(target) != target {
		return false
	}
	first, _, found := strings.Cut(target, string(filepath.Separator))
	return found && (first == currentLinkName || first == managedDirectory)
}

func (d *Deployer) ensureRelease(releaseDir string, content *releaseContent) error {
	if info, err := os.Lstat(releaseDir); err == nil && info.IsDir() {
		return verifyRelease(releaseDir, content)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary, err := os.MkdirTemp(filepath.Dir(releaseDir), ".staging-*")
	if err != nil {
		return fmt.Errorf("create release staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	directoryMode := content.output.DirectoryMode()
	gid := content.output.Group
	if err := os.Chmod(temporary, directoryMode); err != nil {
		return err
	}
	if err := chownPath(temporary, gid); err != nil {
		return err
	}
	for _, file := range content.output.OrderedFiles() {
		data, ok := content.material.Files[file.Remote]
		if !ok {
			return fmt.Errorf("bundle file %q is missing", file.Remote)
		}
		destination := filepath.Join(temporary, file.Remote)
		if err := writeReleaseFile(destination, data, file.Mode.Perm(), directoryMode, gid); err != nil {
			return fmt.Errorf("write release file %q: %w", file.Remote, err)
		}
	}
	for _, file := range content.output.OrderedDerivedFiles() {
		data := content.derived[file.Name]
		if len(data) == 0 {
			return fmt.Errorf("derived file %q has no content", file.Name)
		}
		destination := filepath.Join(temporary, file.Name)
		if err := writeReleaseFile(destination, data, file.Mode.Perm(), directoryMode, gid); err != nil {
			return fmt.Errorf("write derived file %q: %w", file.Name, err)
		}
	}
	if err := writeReleaseFile(
		filepath.Join(temporary, ".pemcast-digest"),
		[]byte(content.material.Digest+"\n"), 0o600, directoryMode, gid,
	); err != nil {
		return err
	}
	if content.derivation != "" {
		if err := writeReleaseFile(
			filepath.Join(temporary, derivationMarker),
			[]byte(content.derivation+"\n"), 0o600, directoryMode, gid,
		); err != nil {
			return err
		}
	}
	if err := syncDirectoryTree(temporary); err != nil {
		return err
	}
	if err := os.Rename(temporary, releaseDir); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return verifyRelease(releaseDir, content)
		}
		return fmt.Errorf("commit release directory: %w", err)
	}
	return syncDirectory(filepath.Dir(releaseDir))
}

func managedReleaseTarget(target string) (string, bool) {
	prefix := filepath.Join(managedDirectory, "releases") + string(filepath.Separator)
	release, ok := strings.CutPrefix(target, prefix)
	return release, ok && release != "." && release != ".."
}

func verifyRelease(releaseDir string, content *releaseContent) error {
	if content == nil || content.material == nil {
		return fmt.Errorf("bundle material is nil")
	}
	material := content.material
	output := content.output
	directoryMode := output.DirectoryMode()
	gid := output.Group
	if err := verifyGroup(releaseDir, gid); err != nil {
		return err
	}
	digestPath := filepath.Join(releaseDir, ".pemcast-digest")
	digestData, err := os.ReadFile(digestPath)
	if err != nil {
		return fmt.Errorf("read release digest: %w", err)
	}
	if strings.TrimSpace(string(digestData)) != material.Digest {
		return fmt.Errorf("release digest mismatch: got %q want %q", strings.TrimSpace(string(digestData)), material.Digest)
	}
	digestInfo, err := os.Lstat(digestPath)
	if err != nil {
		return fmt.Errorf("stat release digest: %w", err)
	}
	if !digestInfo.Mode().IsRegular() || digestInfo.Mode().Perm() != 0o600 {
		return fmt.Errorf("release digest must be a regular file with mode 0600")
	}
	if err := verifyGroup(digestPath, gid); err != nil {
		return err
	}

	expected := map[string]fs.FileMode{".pemcast-digest": 0o600}
	for _, file := range output.OrderedFiles() {
		relative := file.Remote
		if _, duplicate := expected[relative]; duplicate {
			return fmt.Errorf("duplicate output role %q", file.Role)
		}
		mode := file.Mode.Perm()
		if mode == 0 {
			return fmt.Errorf("output file %q has zero mode", relative)
		}
		expected[relative] = mode
		content := material.Files[file.Remote]
		path := filepath.Join(releaseDir, relative)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("stat release file %q: %w", relative, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("release file %q is not a regular file", relative)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read release file %q: %w", relative, err)
		}
		if !bytes.Equal(data, content) {
			return fmt.Errorf("release file %q content mismatch", relative)
		}
		if info.Mode().Perm() != expected[relative] {
			return fmt.Errorf("release file %q mode mismatch: got %o want %o", relative, info.Mode().Perm(), expected[relative])
		}
		if err := verifyGroup(path, gid); err != nil {
			return err
		}
	}
	for _, file := range output.OrderedDerivedFiles() {
		relative := file.Name
		if _, duplicate := expected[relative]; duplicate {
			return fmt.Errorf("duplicate output role %q", file.Name)
		}
		mode := file.Mode.Perm()
		if mode == 0 {
			return fmt.Errorf("output file %q has zero mode", relative)
		}
		expected[relative] = mode
		data := content.derived[relative]
		if len(data) == 0 {
			return fmt.Errorf("derived file %q has no content", relative)
		}
		path := filepath.Join(releaseDir, relative)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("stat release file %q: %w", relative, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("release file %q is not a regular file", relative)
		}
		actual, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read release file %q: %w", relative, err)
		}
		if !bytes.Equal(actual, data) {
			return fmt.Errorf("release file %q content mismatch", relative)
		}
		if info.Mode().Perm() != expected[relative] {
			return fmt.Errorf("release file %q mode mismatch: got %o want %o", relative, info.Mode().Perm(), expected[relative])
		}
		if err := verifyGroup(path, gid); err != nil {
			return err
		}
	}
	if content.derivation != "" {
		expected[derivationMarker] = 0o600
		derivationPath := filepath.Join(releaseDir, derivationMarker)
		derivationData, err := os.ReadFile(derivationPath)
		if err != nil {
			return fmt.Errorf("read release derivation: %w", err)
		}
		if strings.TrimSpace(string(derivationData)) != content.derivation {
			return fmt.Errorf(
				"release derivation mismatch: got %q want %q",
				strings.TrimSpace(string(derivationData)), content.derivation,
			)
		}
		derivationInfo, err := os.Lstat(derivationPath)
		if err != nil {
			return fmt.Errorf("stat release derivation: %w", err)
		}
		if !derivationInfo.Mode().IsRegular() || derivationInfo.Mode().Perm() != 0o600 {
			return fmt.Errorf("release derivation must be a regular file with mode 0600")
		}
		if err := verifyGroup(derivationPath, gid); err != nil {
			return err
		}
	}

	seen := make(map[string]struct{}, len(expected))
	err = filepath.WalkDir(releaseDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(releaseDir, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if relative == "." {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.IsDir() || info.Mode().Perm() != directoryMode {
				return fmt.Errorf("release root mode mismatch: got %o want %o", info.Mode().Perm(), directoryMode)
			}
			return nil
		}
		if entry.IsDir() {
			return fmt.Errorf("release contains unexpected directory %q", relative)
		}
		if _, ok := expected[filepath.FromSlash(relative)]; !ok {
			return fmt.Errorf("release contains unexpected entry %q", relative)
		}
		if _, duplicate := seen[relative]; duplicate {
			return fmt.Errorf("release entry %q visited more than once", relative)
		}
		seen[relative] = struct{}{}
		return nil
	})
	if err != nil {
		return err
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("release contains %d expected files, want %d", len(seen), len(expected))
	}
	return nil
}

func writeReleaseFile(path string, content []byte, mode, directoryMode fs.FileMode, gid int) error {
	if err := os.MkdirAll(filepath.Dir(path), directoryMode); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if gid != 0 {
		if err := file.Chown(-1, gid); err != nil {
			_ = file.Close()
			return err
		}
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// chownPath applies the output group to a regular file or directory while
// preserving the owner uid. A zero group is the agent default and is a no-op.
func chownPath(path string, gid int) error {
	if gid == 0 {
		return nil
	}
	return os.Chown(path, -1, gid)
}

// lchownPath applies the output group to a symlink itself, not its target.
func lchownPath(path string, gid int) error {
	if gid == 0 {
		return nil
	}
	return os.Lchown(path, -1, gid)
}

// verifyGroup reports whether path carries the configured output group.
func verifyGroup(path string, gid int) error {
	if gid == 0 {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("stat %q: unsupported metadata", path)
	}
	if stat.Gid != uint32(gid) {
		return fmt.Errorf("%s group mismatch: got %d want %d", path, stat.Gid, gid)
	}
	return nil
}

func switchSymlink(root, name, target string, directoryMode fs.FileMode, gid int) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), directoryMode); err != nil {
		return err
	}
	temporary := filepath.Join(root, fmt.Sprintf(".%s.pemcast-new", filepath.Base(name)))
	_ = os.Remove(temporary)
	if err := os.Symlink(target, temporary); err != nil {
		return err
	}
	defer func() { _ = os.Remove(temporary) }()
	if err := lchownPath(temporary, gid); err != nil {
		return err
	}
	if err := os.Rename(temporary, filepath.Join(root, name)); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(filepath.Join(root, name)))
}

func pruneReleases(root, active string, retain int) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	type release struct {
		name    string
		modTime int64
	}
	var releases []release
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == active || !strings.HasPrefix(entry.Name(), "sha256-") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		releases = append(releases, release{name: entry.Name(), modTime: info.ModTime().UnixNano()})
	}
	sort.Slice(releases, func(i, j int) bool { return releases[i].modTime > releases[j].modTime })
	removed := false
	for _, release := range releases[min(retain, len(releases)):] {
		if err := os.RemoveAll(filepath.Join(root, release.name)); err != nil {
			return err
		}
		removed = true
	}
	if removed {
		return syncDirectory(root)
	}
	return nil
}

func syncDirectoryTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return syncDirectory(path)
		}
		return nil
	})
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
