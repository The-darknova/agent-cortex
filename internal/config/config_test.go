package config

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfigValidates(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.ExpandPaths(); err != nil {
		t.Fatalf("ExpandPaths failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig failed validation: %v", err)
	}
	if cfg.Sync.Backend != "none" || cfg.Sync.AutoSyncOnDigest {
		t.Fatalf("unexpected default sync config: backend=%q auto_sync_on_digest=%t", cfg.Sync.Backend, cfg.Sync.AutoSyncOnDigest)
	}
}

func TestResolveConfigPathPrecedence(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}

	t.Setenv("CORTEX_CONFIG", "/tmp/env-config.toml")
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdg")

	// 1. Flag beats all
	p, explicit, err := ResolveConfigPath("/tmp/flag-config.toml")
	if err != nil {
		t.Fatalf("flag path: %v", err)
	}
	if !explicit || p != "/tmp/flag-config.toml" {
		t.Fatalf("got (%q, %v), want (/tmp/flag-config.toml, true)", p, explicit)
	}

	// 2. CORTEX_CONFIG beats XDG_CONFIG_HOME
	p, explicit, err = ResolveConfigPath("")
	if err != nil {
		t.Fatalf("env path: %v", err)
	}
	if !explicit || p != "/tmp/env-config.toml" {
		t.Fatalf("got (%q, %v), want (/tmp/env-config.toml, true)", p, explicit)
	}

	// 3. XDG_CONFIG_HOME beats ~/.config
	t.Setenv("CORTEX_CONFIG", "")
	p, explicit, err = ResolveConfigPath("")
	if err != nil {
		t.Fatalf("xdg path: %v", err)
	}
	wantXDG := filepath.Join("/tmp/xdg", "cortex", "config.toml")
	if explicit || p != wantXDG {
		t.Fatalf("got (%q, %v), want (%q, false)", p, explicit, wantXDG)
	}

	// 4. Fallback ~/.config/cortex/config.toml
	t.Setenv("XDG_CONFIG_HOME", "")
	p, explicit, err = ResolveConfigPath("")
	if err != nil {
		t.Fatalf("default path: %v", err)
	}
	wantDef := filepath.Join(home, ".config", "cortex", "config.toml")
	if explicit || p != wantDef {
		t.Fatalf("got (%q, %v), want (%q, false)", p, explicit, wantDef)
	}
}

func TestExpandPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	got, err := ExpandPath("~")
	if err != nil || got != home {
		t.Fatalf("ExpandPath(~) = (%q, %v), want (%q, nil)", got, err, home)
	}
	got, err = ExpandPath("~/.local/share/cortex")
	want := filepath.Join(home, ".local/share/cortex")
	if err != nil || got != want {
		t.Fatalf("ExpandPath(~/.local/share/cortex) = (%q, %v), want (%q, nil)", got, err, want)
	}
	got, err = ExpandPath("/var/lib/cortex")
	if err != nil || got != "/var/lib/cortex" {
		t.Fatalf("ExpandPath(/var/lib/cortex) = (%q, %v)", got, err)
	}
}

func TestWriteDefaultAndLoad(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "conf", "config.toml")

	written, err := WriteDefault(cfgPath, false)
	if err != nil {
		t.Fatalf("WriteDefault: %v", err)
	}
	if !written {
		t.Fatalf("expected written=true on fresh path")
	}

	// Check permissions (0700 dir, 0600 file)
	dirInfo, err := os.Stat(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm = %o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("file perm = %o, want 0600", fileInfo.Mode().Perm())
	}

	// Non-force second write should be no-op
	written2, err := WriteDefault(cfgPath, false)
	if err != nil || written2 {
		t.Fatalf("second WriteDefault = (%v, %v), want (false, nil)", written2, err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	home, _ := os.UserHomeDir()
	if cfg.Core.DataDir != filepath.Join(home, ".local/share/cortex") {
		t.Fatalf("DataDir = %q", cfg.Core.DataDir)
	}
	if cfg.Sync.SSHKnownHostsPath != filepath.Join(home, ".ssh/known_hosts") {
		t.Fatalf("SSHKnownHostsPath = %q", cfg.Sync.SSHKnownHostsPath)
	}
}

func TestValidationRules(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		sub    string
	}{
		{"empty data_dir", func(c *Config) { c.Core.DataDir = "" }, "core.data_dir"},
		{"bad output_default", func(c *Config) { c.Core.OutputDefault = "yaml" }, "output_default"},
		{"bad capture_mode", func(c *Config) { c.Harnesses.CaptureMode = "polling" }, "capture_mode"},
		{"watch_poll_seconds zero", func(c *Config) { c.Harnesses.WatchPollSeconds = 0 }, "watch_poll_seconds"},
		{"ttl zero", func(c *Config) { c.Pipeline.StagingTTLHours = 0 }, "staging_ttl_hours"},
		{"bad provider", func(c *Config) { c.Pipeline.WorkerProvider = "anthropic" }, "worker_provider"},
		{"empty model", func(c *Config) { c.Pipeline.WorkerModel = "" }, "worker_model"},
		{"confidence > 1", func(c *Config) { c.Pipeline.AutoMergeConfidence = 1.2 }, "auto_merge_confidence"},
		{"confidence < 0", func(c *Config) { c.Pipeline.AutoMergeConfidence = -0.1 }, "auto_merge_confidence"},
		{"confidence NaN", func(c *Config) { c.Pipeline.AutoMergeConfidence = math.NaN() }, "auto_merge_confidence"},
		{"confidence Inf", func(c *Config) { c.Pipeline.AutoMergeConfidence = math.Inf(1) }, "auto_merge_confidence"},
		{"empty api_key_env gemini", func(c *Config) { c.Pipeline.WorkerProvider = "gemini"; c.Pipeline.WorkerAPIKeyEnv = "" }, "worker_api_key_env"},
		{"bad worker_base_url", func(c *Config) { c.Pipeline.WorkerBaseURL = "ftp://bad.host" }, "worker_base_url"},
		{"bad s3_endpoint", func(c *Config) { c.Sync.S3Endpoint = "not-a-url" }, "s3_endpoint"},
		{"bad turso_url", func(c *Config) { c.Sync.TursoURL = "ws://example.com" }, "turso_url"},
		{"impossible cron feb 31", func(c *Config) { c.Pipeline.Schedule = "0 0 31 2 *" }, "impossible calendar date"},
		{"max_chunks 0", func(c *Config) { c.Pipeline.MaxChunksPerDigest = 0 }, "max_chunks_per_digest"},
		{"bad cron 4 fields", func(c *Config) { c.Pipeline.Schedule = "* * * *" }, "schedule"},
		{"bad cron minute", func(c *Config) { c.Pipeline.Schedule = "60 * * * *" }, "schedule"},
		{"bad scheduler_backend", func(c *Config) { c.Pipeline.SchedulerBackend = "taskschd" }, "scheduler_backend"},
		{"bad unlock_method", func(c *Config) { c.Secrets.UnlockMethod = "magic" }, "unlock_method"},
		{"empty scrub_encodings", func(c *Config) { c.Secrets.ScrubEncodings = nil }, "scrub_encodings"},
		{"invalid scrub_encoding", func(c *Config) { c.Secrets.ScrubEncodings = []string{"rot13"} }, "scrub_encodings"},
		{"dup scrub_encoding", func(c *Config) { c.Secrets.ScrubEncodings = []string{"raw", "raw"} }, "duplicate"},
		{"bad sync backend", func(c *Config) { c.Sync.Backend = "gdrive" }, "sync.backend"},
		{"local backend empty local_dir", func(c *Config) { c.Sync.Backend = "local"; c.Sync.LocalDir = "  " }, "sync.local_dir"},
		{"local backend equals data_dir", func(c *Config) { c.Sync.Backend = "local"; c.Sync.LocalDir = c.Core.DataDir }, "core.data_dir"},
		{"local backend control char", func(c *Config) { c.Sync.LocalDir = "/tmp/bad\ndir" }, "sync.local_dir"},
		{"ssh_port 0", func(c *Config) { c.Sync.SSHPort = 0 }, "ssh_port"},
		{"ssh_port > 65535", func(c *Config) { c.Sync.SSHPort = 70000 }, "ssh_port"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			_ = cfg.ExpandPaths()
			tc.mutate(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.sub)
			}
			if !strings.Contains(err.Error(), tc.sub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.sub)
			}
		})
	}
}

func TestLoadUnknownKeyRejected(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "bad.toml")
	if err := os.WriteFile(p, []byte("[core]\nunknown_key = 123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for unknown config key")
	}
}

func TestExpandWatchDirs(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	cfg := DefaultConfig()
	cfg.Harnesses.CaptureMode = "log_watcher"
	cfg.Harnesses.WatchPollSeconds = 5
	cfg.Harnesses.WatchDirs = []string{
		"~/logs/generic",
		"claude-code:~/.claude/projects",
		"codex:/var/log/codex",
		"./relative-logs",
		"  ",
	}
	if err := cfg.ExpandPaths(); err != nil {
		t.Fatalf("ExpandPaths: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	want := []string{
		filepath.Join(home, "logs/generic"),
		"claude-code:" + filepath.Join(home, ".claude/projects"),
		"codex:/var/log/codex",
		"./relative-logs",
		"  ",
	}
	for i := range want {
		if cfg.Harnesses.WatchDirs[i] != want[i] {
			t.Fatalf("WatchDirs[%d] = %q, want %q", i, cfg.Harnesses.WatchDirs[i], want[i])
		}
	}
}

func TestConfigWorkerHarnessValidationAndDefaultModelClearing(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	raw := `[core]
data_dir = "` + filepath.Join(tmp, "data") + `"
[pipeline]
worker_provider = "harness"
worker_harness = "claude"
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load harness config failed: %v", err)
	}
	if cfg.Pipeline.WorkerModel != "" {
		t.Fatalf("expected omitted worker_model to clear for harness provider, got %q", cfg.Pipeline.WorkerModel)
	}
	if NormalizeWorkerHarness(cfg.Pipeline.WorkerHarness) != "claude-code" {
		t.Fatalf("NormalizeWorkerHarness(claude) = %q, want claude-code", NormalizeWorkerHarness(cfg.Pipeline.WorkerHarness))
	}

	// Leading '-' in worker_model rejected for harness provider.
	cfg.Pipeline.WorkerModel = "--dangerously-skip-permissions"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected leading '-' worker_model rejection for harness")
	}
	cfg.Pipeline.WorkerModel = ""

	// Invalid harness name rejected.
	cfg.Pipeline.WorkerHarness = "unknown"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected invalid worker_harness rejection")
	}
	cfg.Pipeline.WorkerHarness = "agy"

	// Newline in worker_harness_args rejected.
	cfg.Pipeline.WorkerHarnessArgs = []string{"--effort\nlow"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected newline in worker_harness_args rejection")
	}
}

func TestConfigLocalSyncTildeExpansion(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Sync.Backend = "local"
	cfg.Sync.LocalDir = "~/custom-cortex-sync"
	if err := cfg.ExpandPaths(); err != nil {
		t.Fatalf("ExpandPaths: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	want := filepath.Join(home, "custom-cortex-sync")
	if cfg.Sync.LocalDir != want {
		t.Fatalf("Sync.LocalDir = %q, want %q", cfg.Sync.LocalDir, want)
	}
}
