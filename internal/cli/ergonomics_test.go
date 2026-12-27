package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/pipeline"
	"github.com/The-darknova/agent-cortex/internal/store"
)

type missingCrontabRunner struct{}

func (missingCrontabRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, string, error) {
	return "", "", exec.ErrNotFound
}

func TestCLIErgonomicsEntityIngestRememberAndScheduler(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	cfgText := "[core]\ndata_dir = \"" + dataDir + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	// 1. entity set with attr + alias, then --unset-attr and --remove-alias, then delete by alias.
	if code := ExecuteArgs([]string{"--config", cfgPath, "entity", "set", "proxmox", "--type", "host", "--attr", "os=debian", "--attr", "gpu=rtx", "--alias", "pve", "--alias", "pve01"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("entity set failed: code=%d err=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "entity", "set", "proxmox", "--unset-attr", "gpu", "--remove-alias", "pve01"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("entity unset/remove failed: code=%d err=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "gpu=rtx") || strings.Contains(out.String(), "pve01") || !strings.Contains(out.String(), "os=debian") || !strings.Contains(out.String(), "aliases=pve") {
		t.Fatalf("unexpected entity state after unset/remove:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "entity", "delete", "pve"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("entity delete by alias failed: code=%d err=%s", code, errBuf.String())
	}

	// 2. ingest auto-detects a real piped os.File stdin without explicit --stdin.
	out.Reset()
	errBuf.Reset()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw.WriteString("hello piped ingest")
	_ = pw.Close()
	code := ExecuteArgs([]string{"--config", cfgPath, "ingest", "--harness", "generic", "--session", "s-pipe"}, pr, &out, &errBuf)
	_ = pr.Close()
	if code != 0 {
		t.Fatalf("ingest piped auto-detect failed: code=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ingested=1") {
		t.Fatalf("expected ingested=1, got %q", out.String())
	}

	// 3. remember rejects inapplicable --scope on entity and --attr on rule with exit 2.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "remember", "Node X", "--type", "entity", "--scope", "prod"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("remember entity --scope exit = %d, want 2 (err=%q)", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "remember", "Rule X", "--type", "constraint", "--attr", "k=v"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("remember constraint --attr exit = %d, want 2 (err=%q)", code, errBuf.String())
	}

	// 4. Fresh default config (sync.backend = "none", auto_sync_on_digest = false) emits no auto-sync warning.
	cfg := config.DefaultConfig()
	cfg.Core.DataDir = dataDir
	cs, err := store.OpenCortex(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	ss, err := store.OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()
	if _, err := ss.IngestChunks(context.Background(), "s-warn", "generic", "/repo", []store.ChunkInput{
		{Role: "user", Content: "trigger clean default digest"},
	}); err != nil {
		t.Fatal(err)
	}
	var warnBuf bytes.Buffer
	res, err := pipeline.RunDigest(context.Background(), cfg, cs, ss, pipeline.DigestOptions{
		Worker: stubDigestWorker{},
		Stderr: &warnBuf,
	})
	if err != nil {
		t.Fatalf("RunDigest (default): %v", err)
	}
	if res.AutoSyncWarning != "" || warnBuf.Len() != 0 {
		t.Fatalf("expected zero auto-sync warnings on default config, warn=%q res.AutoSyncWarning=%q", warnBuf.String(), res.AutoSyncWarning)
	}

	// Explicit unconfigured auto-sync still records AutoSyncWarning and emits a non-fatal warning.
	cfg.Sync.Backend = "ssh"
	cfg.Sync.AutoSyncOnDigest = true
	if _, err := ss.IngestChunks(context.Background(), "s-warn-2", "generic", "/repo", []store.ChunkInput{
		{Role: "user", Content: "trigger explicit auto-sync warning check"},
	}); err != nil {
		t.Fatal(err)
	}
	warnBuf.Reset()
	res, err = pipeline.RunDigest(context.Background(), cfg, cs, ss, pipeline.DigestOptions{
		Worker: stubDigestWorker{},
		Stderr: &warnBuf,
	})
	if err != nil {
		t.Fatalf("RunDigest (explicit unconfigured): %v", err)
	}
	if !strings.Contains(res.AutoSyncWarning, "not configured") || !strings.Contains(warnBuf.String(), "warning:") {
		t.Fatalf("expected AutoSyncWarning populated with non-fatal warning, warn=%q res.AutoSyncWarning=%q", warnBuf.String(), res.AutoSyncWarning)
	}

	// 5. Missing crontab produces clean error without empty trailing ().
	cb := &pipeline.CronBackend{Runner: missingCrontabRunner{}}
	_, cerr := cb.Status(context.Background())
	if cerr == nil || strings.Contains(cerr.Error(), "()") || !strings.Contains(cerr.Error(), "crontab binary not found") {
		t.Fatalf("unexpected missing crontab error: %v", cerr)
	}

	// 6. Generated systemd service includes optional EnvironmentFile=-<configDir>/env.
	home := t.TempDir()
	sb := &pipeline.SystemdBackend{Runner: noopSystemdRunner{}, HomeDir: home}
	if err := sb.Install(context.Background(), "0 */6 * * *", "/usr/local/bin/cortex", cfgPath); err != nil {
		t.Fatalf("systemd install: %v", err)
	}
	svcRaw, err := os.ReadFile(filepath.Join(home, ".config/systemd/user/cortex-digest.service"))
	if err != nil {
		t.Fatal(err)
	}
	wantEnv := "EnvironmentFile=-" + filepath.Join(filepath.Dir(cfgPath), "env")
	if !strings.Contains(string(svcRaw), wantEnv) {
		t.Fatalf("expected %q in systemd unit:\n%s", wantEnv, string(svcRaw))
	}
}

type stubDigestWorker struct{}

func (stubDigestWorker) Consolidate(ctx context.Context, req pipeline.DigestRequest) (*pipeline.DigestResponse, error) {
	return &pipeline.DigestResponse{}, nil
}

type noopSystemdRunner struct{}

func (noopSystemdRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, string, error) {
	if name == "systemctl" {
		return "running\n", "", nil
	}
	return "", "", errors.New("unexpected command")
}
