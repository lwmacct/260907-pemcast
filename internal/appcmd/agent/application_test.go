package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/lwmacct/260907-pemcast/internal/config"
)

func dryRunConfig(t *testing.T) config.Config {
	t.Helper()

	cfg := config.ExampleConfig()
	cfg.Agent.DryRun = true
	cfg.Agent.Etcds[0].User = ""
	cfg.Agent.Etcds[0].ManagementUser = ""
	cfg.Agent.Etcds[0].Endpoints = "http://127.0.0.1:1"
	cfg.Agent.Etcds[0].DialTimeout = 10 * time.Millisecond
	cfg.Agent.Etcds[0].RequestTimeout = 10 * time.Millisecond
	_root := t.TempDir()
	for _i := range cfg.Agent.Targets {
		cfg.Agent.Targets[_i].Output.Root = filepath.Join(_root, fmt.Sprintf("target-%d", _i))
		// Group ownership is exercised by the deploy package tests. Keeping the
		// example's representative group here would make chown fail on non-root CI.
		cfg.Agent.Targets[_i].Output.Group = 0
	}
	return cfg
}

func TestNewDryRunDoesNotCreateLocalDirectories(t *testing.T) {
	cfg := dryRunConfig(t)

	application, err := New(cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer func() { require.NoError(t, application.Close()) }()

	require.NoDirExists(t, cfg.Agent.Targets[0].Output.Root)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_ = application.Run(ctx)

	require.NoDirExists(t, cfg.Agent.Targets[0].Output.Root)
}

func TestNewCreatesOutputDirectoriesOutsideDryRun(t *testing.T) {
	cfg := dryRunConfig(t)
	cfg.Agent.DryRun = false

	application, err := New(cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer func() { require.NoError(t, application.Close()) }()

	require.FileExists(t, filepath.Join(cfg.Agent.Targets[0].Output.Root, ".pemcast", "agent.lock"))

	require.NoError(t, err)
	rootInfo, err := os.Stat(cfg.Agent.Targets[0].Output.Root)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), rootInfo.Mode().Perm())
	managedInfo, err := os.Stat(filepath.Join(cfg.Agent.Targets[0].Output.Root, ".pemcast"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), managedInfo.Mode().Perm())
}

func TestNewRejectsCompetingProcessForSameOutputRoot(t *testing.T) {
	cfg := dryRunConfig(t)
	cfg.Agent.DryRun = false

	first, err := New(cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer func() { require.NoError(t, first.Close()) }()

	_, err = New(cfg, slog.New(slog.DiscardHandler))
	require.ErrorContains(t, err, "already managed")

	require.NoError(t, first.Close())
	second, err := New(cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.NoError(t, second.Close())
}

func TestNextWatchFailuresEscalatesUntilLivenessIsProven(t *testing.T) {
	require.Equal(t, 1, nextWatchFailures(0, false))
	require.Equal(t, 2, nextWatchFailures(1, false))
	require.Equal(t, 3, nextWatchFailures(2, false))
	require.Equal(t, 0, nextWatchFailures(3, true))
}
