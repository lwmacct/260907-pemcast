package reconcile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/lwmacct/260907-pemcast/internal/bundle"
	"github.com/lwmacct/260907-pemcast/internal/config"
	"github.com/lwmacct/260907-pemcast/internal/deploy"
	"github.com/lwmacct/260907-pemcast/internal/etcdsource"
	"github.com/lwmacct/260907-pemcast/internal/hook"
)

type fetchCall struct {
	target     string
	generation string
	revision   int64
}

type fakeSource struct {
	mu       sync.Mutex
	calls    []fetchCall
	material *bundle.Material
	err      error
	delay    time.Duration
	active   atomic.Int64
	max      atomic.Int64
}

func (s *fakeSource) FetchBundle(_ context.Context, target, generation string, revision int64) (*bundle.Material, error) {
	call := fetchCall{target: target, generation: generation, revision: revision}
	s.mu.Lock()
	s.calls = append(s.calls, call)
	s.mu.Unlock()

	if s.delay > 0 {
		timer := time.NewTimer(s.delay)
		defer timer.Stop()
		<-timer.C
	}
	active := s.active.Add(1)
	for {
		observed := s.max.Load()
		if active <= observed || s.max.CompareAndSwap(observed, active) {
			break
		}
	}
	defer s.active.Add(-1)

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.material, s.err
}

func (s *fakeSource) recorded() []fetchCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]fetchCall(nil), s.calls...)
}

type fakeDeployer struct {
	mu           sync.Mutex
	calls        []string
	changedCalls int
	result       deploy.Result
	err          error
}

func (d *fakeDeployer) Activate(_ *bundle.Material, _ config.Output) (deploy.Result, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, d.callsName())
	if d.result.Changed {
		d.changedCalls++
	}
	return d.result, d.err
}

func (d *fakeDeployer) callsName() string {
	if len(d.calls) == 0 {
		return "first"
	}
	return fmt.Sprintf("call-%d", len(d.calls)+1)
}

func (d *fakeDeployer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.calls)
}

func (d *fakeDeployer) changedCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.changedCalls
}

type fakeHookRunner struct {
	mu    sync.Mutex
	calls []hook.Event
	errs  []error
}

func (r *fakeHookRunner) Run(_ context.Context, _ config.Hook, event hook.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, event)
	var err error
	if len(r.errs) > 0 {
		err = r.errs[0]
		r.errs = r.errs[1:]
	}
	return err
}

func (r *fakeHookRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *fakeHookRunner) events() []hook.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]hook.Event(nil), r.calls...)
}

func testCertificatePEM(t *testing.T) ([]byte, []byte) {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pemcast-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certificate, key
}

func testMaterial(t *testing.T, digest string) *bundle.Material {
	t.Helper()

	certificate, privateKey := testCertificatePEM(t)
	manifest, _ := bundle.NewTLSManifest(bundle.TypeTLSServer, certificate, privateKey)
	encoded, err := bundle.Encode(manifest)
	require.NoError(t, err)
	_, files, _, err := bundle.Decode(encoded)
	require.NoError(t, err)
	certificates, leaf, err := manifest.ValidateFiles(files)
	require.NoError(t, err)
	return &bundle.Material{
		TargetID: "nginx", Generation: "generation-1", Revision: 42,
		Manifest: manifest, Files: files, Digest: digest,
		Certificates: certificates, Leaf: leaf,
	}
}

func testControllerConfig(targets ...config.Target) Config {
	if len(targets) == 0 {
		targets = []config.Target{testTarget("nginx")}
	}
	return Config{MaxConcurrent: 4, Targets: targets}
}

func testTarget(id string) config.Target {
	return config.Target{
		ID:           id,
		Type:         bundle.TypeTLSServer,
		DeletePolicy: "retain",
		Output: config.Output{Root: "/tmp/pemcast/" + id, Files: map[string]config.OutputFile{
			"certificate-chain": {Name: bundle.NameCertificateChain, Mode: config.FileMode("0644")},
			"private-key":       {Name: bundle.NamePrivateKey, Mode: config.FileMode("0600")},
		}},
	}
}

func newTestController(source Source, deployer Deployer, hooks HookRunner, cfg Config) *Controller {
	return New(source, deployer, hooks, cfg, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)))
}

func TestReconcileFetchFailureDoesNotTouchLocalState(t *testing.T) {
	source := &fakeSource{err: errors.New("remote unavailable")}
	deployer := &fakeDeployer{}
	hooks := &fakeHookRunner{}
	controller := newTestController(source, deployer, hooks, testControllerConfig())

	err := controller.Reconcile(t.Context(), "nginx", "generation-1", 42)
	if err == nil || !errors.Is(err, source.err) {
		t.Fatalf("Reconcile() error = %v, want %v", err, source.err)
	}
	if deployer.count() != 0 || hooks.count() != 0 {
		t.Fatalf("deploy/hooks ran after fetch failure: deploy=%d hooks=%d", deployer.count(), hooks.count())
	}
}

func TestReconcileValidationFailureStopsBeforeState(t *testing.T) {
	material := testMaterial(t, "digest")
	material.Manifest.Type = bundle.TypeTrust
	source := &fakeSource{material: material}
	deployer := &fakeDeployer{}
	hooks := &fakeHookRunner{}
	controller := newTestController(source, deployer, hooks, testControllerConfig())

	err := controller.Reconcile(t.Context(), "nginx", "generation-1", 42)
	if err == nil {
		t.Fatal("Reconcile() succeeded with mismatched bundle type")
	}
	if deployer.count() != 0 || hooks.count() != 0 {
		t.Fatalf("deploy/hooks ran after validation failure: deploy=%d hooks=%d", deployer.count(), hooks.count())
	}
}

func TestReconcileDryRunDoesNotWrite(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest")}
	deployer := &fakeDeployer{}
	hooks := &fakeHookRunner{}
	cfg := testControllerConfig()
	cfg.DryRun = true
	controller := newTestController(source, deployer, hooks, cfg)

	if err := controller.Reconcile(t.Context(), "nginx", "generation-1", 42); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if deployer.count() != 0 || hooks.count() != 0 {
		t.Fatalf("dry-run deployed or ran hook: deploy=%d hooks=%d", deployer.count(), hooks.count())
	}

}

func TestReconcileDryRunRejectsUnsupportedPKCS12Key(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest")}
	deployer := &fakeDeployer{}
	hooks := &fakeHookRunner{}
	target := testTarget("nginx")
	target.Output.PKCS12 = &config.PKCS12{
		Name: "keystore.p12", Mode: config.FileMode("0600"),
		Password: "secret", Profile: config.PKCS12ProfileModern2023,
	}
	cfg := testControllerConfig(target)
	cfg.DryRun = true
	controller := newTestController(source, deployer, hooks, cfg)

	err := controller.Reconcile(t.Context(), "nginx", "generation-1", 42)
	require.ErrorContains(t, err, "PKCS12")
	require.Zero(t, deployer.count())
	require.Zero(t, hooks.count())
}

func TestReconcileDryRunAcceptsCombinedPEM(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest")}
	deployer := &fakeDeployer{}
	hooks := &fakeHookRunner{}
	target := testTarget("nginx")
	target.Output.CombinedPEM = &config.CombinedPEM{
		Name: "identity.pem", Mode: config.FileMode("0600"),
	}
	cfg := testControllerConfig(target)
	cfg.DryRun = true
	controller := newTestController(source, deployer, hooks, cfg)

	require.NoError(t, controller.Reconcile(t.Context(), "nginx", "generation-1", 42))
	require.Zero(t, deployer.count())
	require.Zero(t, hooks.count())
}

func TestReconcileDryRunRejectsInvalidCombinedPEM(t *testing.T) {
	material := testMaterial(t, "digest")
	material.Files[bundle.NamePrivateKey] = nil
	source := &fakeSource{material: material}
	deployer := &fakeDeployer{}
	hooks := &fakeHookRunner{}
	target := testTarget("nginx")
	target.Output.CombinedPEM = &config.CombinedPEM{
		Name: "identity.pem", Mode: config.FileMode("0600"),
	}
	cfg := testControllerConfig(target)
	cfg.DryRun = true
	controller := newTestController(source, deployer, hooks, cfg)

	err := controller.Reconcile(t.Context(), "nginx", "generation-1", 42)
	require.ErrorContains(t, err, "combined PEM")
	require.Zero(t, deployer.count())
	require.Zero(t, hooks.count())
}

func TestReconcileChangedDigestRunsHookAndSavesState(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest")}
	deployer := &fakeDeployer{result: deploy.Result{
		Changed: true, PreviousGeneration: "sha256-previous",
		ChangedFiles: []string{"privkey.pem", "fullchain.pem"},
		ReleaseDir:   "/tmp/pemcast/nginx/.pemcast/releases/digest", CurrentDir: "/tmp/pemcast/nginx/current",
	}}
	hooks := &fakeHookRunner{}
	controller := newTestController(source, deployer, hooks, testControllerConfig())

	if err := controller.Reconcile(t.Context(), "nginx", "generation-1", 42); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	events := hooks.events()
	if len(events) != 1 {
		t.Fatalf("hook call count = %d, want 1", len(events))
	}
	event := events[0]
	if event.TargetID != "nginx" || event.Generation != "generation-1" ||
		event.PreviousGeneration != "sha256-previous" {
		t.Fatalf("unexpected hook event: %#v", event)
	}
	if event.ChangedFiles[0] != "privkey.pem" || event.ChangedFiles[1] != "fullchain.pem" {
		t.Fatalf("unexpected changed files: %#v", event.ChangedFiles)
	}

}

func TestReconcileRecordsHookFailureAndRetriesWithoutRewritingRelease(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest")}
	current := deploy.Result{CurrentDir: "/tmp/pemcast/nginx/current"}
	deployer := &fakeDeployer{result: deploy.Result{
		Changed: true, ReleaseDir: "/tmp/pemcast/nginx/.pemcast/releases/digest", CurrentDir: current.CurrentDir,
	}}
	hookFailure := errors.New("reload failed")
	hooks := &fakeHookRunner{errs: []error{hookFailure, nil}}
	controller := newTestController(source, deployer, hooks, testControllerConfig())
	controller.hookRetryMin = time.Nanosecond
	controller.hookRetryMax = time.Nanosecond

	err := controller.Reconcile(t.Context(), "nginx", "generation-1", 42)
	if err == nil || !errors.Is(err, hookFailure) {
		t.Fatalf("first Reconcile() error = %v, want %v", err, hookFailure)
	}
	if _, ok := controller.hookDue["nginx"]; !ok {
		t.Fatal("hook failure was not recorded in memory")
	}

	deployer.result = current
	deadline, exists := controller.NextHookRetry()
	require.True(t, exists)
	require.False(t, deadline.IsZero())
	next := controller.RetryDueHooks(t.Context(), deadline)
	require.True(t, next.IsZero())
	if deployer.changedCount() != 1 {
		t.Fatalf("retry rewrote release: changed activations=%d", deployer.changedCount())
	}
	if hooks.count() != 2 {
		t.Fatalf("hook calls after retry=%d, want 2", hooks.count())
	}
	if _, ok := controller.hookDue["nginx"]; ok {
		t.Fatal("hook error was not cleared from memory")
	}
}

func TestReconcileSnapshotCanRunUnchangedHook(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest")}
	deployer := &fakeDeployer{result: deploy.Result{
		PreviousGeneration: "sha256-same", CurrentDir: "/tmp/pemcast/nginx/current",
	}}
	hooks := &fakeHookRunner{}
	controller := newTestController(source, deployer, hooks, testControllerConfig())

	err := controller.ReconcileSnapshot(t.Context(), etcdsource.Snapshot{
		Active: map[string]string{"nginx": "generation-1"}, Revision: 42,
	}, true)
	require.NoError(t, err)
	require.Equal(t, 1, deployer.count())
	require.Equal(t, 1, hooks.count())
	events := hooks.events()
	require.Len(t, events, 1)
	require.Equal(t, "sha256-same", events[0].PreviousGeneration)
	require.Empty(t, events[0].ChangedFiles)
}

func TestNewTargetEventReplacesPendingHook(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest-old")}
	deployer := &fakeDeployer{result: deploy.Result{
		Changed: true, ReleaseDir: "/tmp/pemcast/nginx/.pemcast/releases/digest-old",
		CurrentDir: "/tmp/pemcast/nginx/current",
	}}
	hooks := &fakeHookRunner{errs: []error{errors.New("reload failed")}}
	controller := newTestController(source, deployer, hooks, testControllerConfig())

	require.Error(t, controller.Reconcile(t.Context(), "nginx", "generation-1", 42))
	require.Contains(t, controller.hookDue, "nginx")

	source.material = testMaterial(t, "digest-new")
	deployer.result = deploy.Result{
		Changed: true, ReleaseDir: "/tmp/pemcast/nginx/.pemcast/releases/digest-new",
		CurrentDir: "/tmp/pemcast/nginx/current",
	}
	hooks.errs = nil
	require.NoError(t, controller.Reconcile(t.Context(), "nginx", "generation-2", 43))
	require.NotContains(t, controller.hookDue, "nginx")
	events := hooks.events()
	require.Len(t, events, 2)
	require.Equal(t, "generation-2", events[1].Generation)
}

func TestHookRetryVerifiesReleaseBeforeRunningHook(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest")}
	deployer := &fakeDeployer{result: deploy.Result{
		Changed: true, ReleaseDir: "/tmp/pemcast/nginx/.pemcast/releases/digest",
		CurrentDir: "/tmp/pemcast/nginx/current",
	}}
	hooks := &fakeHookRunner{errs: []error{errors.New("reload failed")}}
	controller := newTestController(source, deployer, hooks, testControllerConfig())
	controller.hookRetryMin = time.Nanosecond
	controller.hookRetryMax = time.Nanosecond

	require.Error(t, controller.Reconcile(t.Context(), "nginx", "generation-1", 42))
	deployer.result = deploy.Result{CurrentDir: "/tmp/pemcast/nginx/current"}
	deployer.err = errors.New("release mismatch")
	deadline, exists := controller.NextHookRetry()
	require.True(t, exists)
	controller.RetryDueHooks(t.Context(), deadline)

	require.Equal(t, 1, hooks.count())
	require.Contains(t, controller.hookDue, "nginx")

	deployer.err = nil
	deadline, exists = controller.NextHookRetry()
	require.True(t, exists)
	controller.RetryDueHooks(t.Context(), deadline)
	require.Equal(t, 2, hooks.count())
	require.NotContains(t, controller.hookDue, "nginx")
}

func TestValidityBoundaryIsCheckedWithoutAnotherRemoteFetch(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest")}
	deployer := &fakeDeployer{result: deploy.Result{CurrentDir: "/tmp/pemcast/nginx/current"}}
	cfg := testControllerConfig()
	cfg.Targets[0].Validation.MinimumValidity = 30 * time.Minute
	controller := newTestController(source, deployer, &fakeHookRunner{}, cfg)
	controller.hookRetryMin = time.Hour
	controller.hookRetryMax = time.Hour

	require.NoError(t, controller.Reconcile(t.Context(), "nginx", "generation-1", 42))
	deadline, exists := controller.NextValidityCheck()
	require.True(t, exists)
	require.WithinDuration(t, time.Now().Add(30*time.Minute), deadline, time.Minute)

	controller.CheckValidity(t.Context(), time.Now().Add(31*time.Minute))
	deadline, exists = controller.NextValidityCheck()
	require.True(t, exists)
	require.WithinDuration(t, time.Now().Add(time.Hour), deadline, time.Minute)

	controller.CheckValidity(t.Context(), time.Now().Add(time.Hour+time.Minute))
	_, exists = controller.NextValidityCheck()
	require.False(t, exists)
	require.Len(t, source.recorded(), 1)
}

func TestReconcileSnapshotDeletePolicies(t *testing.T) {
	cfg := testControllerConfig(testTarget("retain"))
	cfg.Targets[0].DeletePolicy = "retain"
	controller := newTestController(&fakeSource{}, &fakeDeployer{}, &fakeHookRunner{}, cfg)
	if err := controller.ReconcileSnapshot(t.Context(), etcdsource.Snapshot{Active: map[string]string{}}, false); err != nil {
		t.Fatalf("retain policy returned error: %v", err)
	}

	cfg = testControllerConfig(testTarget("fail"))
	cfg.Targets[0].DeletePolicy = "fail"
	controller = newTestController(&fakeSource{}, &fakeDeployer{}, &fakeHookRunner{}, cfg)
	err := controller.ReconcileSnapshot(t.Context(), etcdsource.Snapshot{Active: map[string]string{}}, false)
	if err == nil || !strings.Contains(err.Error(), "active pointer was deleted") {
		t.Fatalf("fail policy error = %v, want deletion error", err)
	}
}

func TestReconcileSerializesSameTarget(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest"), delay: 10 * time.Millisecond}
	deployer := &fakeDeployer{result: deploy.Result{CurrentDir: "/tmp/pemcast/nginx/current"}}
	controller := newTestController(source, deployer, &fakeHookRunner{}, testControllerConfig())

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := controller.Reconcile(t.Context(), "nginx", "generation-1", 42); err != nil {
				t.Errorf("Reconcile() error = %v", err)
			}
		})
	}
	wg.Wait()

	if got := source.max.Load(); got != 1 {
		t.Fatalf("maximum concurrent fetches for one target=%d, want 1", got)
	}
	if len(source.recorded()) != 4 {
		t.Fatalf("fetch count=%d, want 4", len(source.recorded()))
	}
}

func TestReconcileSnapshotLimitsGlobalConcurrency(t *testing.T) {
	source := &fakeSource{material: testMaterial(t, "digest"), delay: 10 * time.Millisecond}
	deployer := &fakeDeployer{result: deploy.Result{CurrentDir: "/tmp/pemcast/nginx/current"}}
	cfg := testControllerConfig(testTarget("one"), testTarget("two"), testTarget("three"))
	cfg.MaxConcurrent = 1
	controller := newTestController(source, deployer, &fakeHookRunner{}, cfg)

	err := controller.ReconcileSnapshot(t.Context(), etcdsource.Snapshot{
		Active: map[string]string{"one": "g", "two": "g", "three": "g"},
	}, false)
	if err != nil {
		t.Fatalf("ReconcileSnapshot() error = %v", err)
	}
	if got := source.max.Load(); got != 1 {
		t.Fatalf("maximum concurrent fetches=%d, want 1", got)
	}
}
