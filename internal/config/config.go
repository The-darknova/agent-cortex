package config

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config represents the complete agent-cortex TOML configuration schema.
type Config struct {
	Core      CoreConfig      `toml:"core" json:"core"`
	Harnesses HarnessesConfig `toml:"harnesses" json:"harnesses"`
	Pipeline  PipelineConfig  `toml:"pipeline" json:"pipeline"`
	Secrets   SecretsConfig   `toml:"secrets" json:"secrets"`
	Sync      SyncConfig      `toml:"sync" json:"sync"`
}

type CoreConfig struct {
	DataDir       string `toml:"data_dir" json:"data_dir"`
	OutputDefault string `toml:"output_default" json:"output_default"`
}

type HarnessesConfig struct {
	Enabled          []string `toml:"enabled" json:"enabled"`
	AutoIngest       bool     `toml:"auto_ingest" json:"auto_ingest"`
	CaptureMode      string   `toml:"capture_mode" json:"capture_mode"`
	WatchDirs        []string `toml:"watch_dirs" json:"watch_dirs"`
	WatchPollSeconds int      `toml:"watch_poll_seconds" json:"watch_poll_seconds"`
}

type PipelineConfig struct {
	Schedule            string   `toml:"schedule" json:"schedule"`
	StagingTTLHours     int      `toml:"staging_ttl_hours" json:"staging_ttl_hours"`
	PurgeOnlyProcessed  bool     `toml:"purge_only_processed" json:"purge_only_processed"`
	WorkerProvider      string   `toml:"worker_provider" json:"worker_provider"`
	WorkerModel         string   `toml:"worker_model" json:"worker_model"`
	WorkerAPIKeyEnv     string   `toml:"worker_api_key_env" json:"worker_api_key_env"`
	WorkerBaseURL       string   `toml:"worker_base_url" json:"worker_base_url"`
	WorkerHarness       string   `toml:"worker_harness" json:"worker_harness"`
	WorkerHarnessBin    string   `toml:"worker_harness_bin" json:"worker_harness_bin"`
	WorkerHarnessArgs   []string `toml:"worker_harness_args" json:"worker_harness_args"`
	AutoMergeConfidence float64  `toml:"auto_merge_confidence" json:"auto_merge_confidence"`
	SelfImprove         bool     `toml:"self_improve" json:"self_improve"`
	MaxChunksPerDigest  int      `toml:"max_chunks_per_digest" json:"max_chunks_per_digest"`
	SchedulerBackend    string   `toml:"scheduler_backend" json:"scheduler_backend"`
}

// NormalizeWorkerHarness canonicalizes supported harness worker names and aliases.
func NormalizeWorkerHarness(raw string) string {
	switch s := strings.ToLower(strings.TrimSpace(raw)); s {
	case "agy":
		return "agy"
	case "claude", "claude-code":
		return "claude-code"
	case "codex":
		return "codex"
	case "gemini", "gemini-cli":
		return "gemini-cli"
	default:
		return s
	}
}

type SecretsConfig struct {
	UnlockMethod   string   `toml:"unlock_method" json:"unlock_method"`
	ScrubEncodings []string `toml:"scrub_encodings" json:"scrub_encodings"`
	AuditLog       bool     `toml:"audit_log" json:"audit_log"`
}

type SyncConfig struct {
	Backend           string `toml:"backend" json:"backend"`
	AutoSyncOnDigest  bool   `toml:"auto_sync_on_digest" json:"auto_sync_on_digest"`
	EncryptRemoteDB   bool   `toml:"encrypt_remote_db" json:"encrypt_remote_db"`
	LocalDir          string `toml:"local_dir" json:"local_dir"`
	SSHHost           string `toml:"ssh_host" json:"ssh_host"`
	SSHPort           int    `toml:"ssh_port" json:"ssh_port"`
	SSHUser           string `toml:"ssh_user" json:"ssh_user"`
	SSHKeyPath        string `toml:"ssh_key_path" json:"ssh_key_path"`
	SSHRemoteDir      string `toml:"ssh_remote_dir" json:"ssh_remote_dir"`
	SSHKnownHostsPath string `toml:"ssh_known_hosts_path" json:"ssh_known_hosts_path"`
	S3Endpoint        string `toml:"s3_endpoint" json:"s3_endpoint"`
	S3Region          string `toml:"s3_region" json:"s3_region"`
	S3Bucket          string `toml:"s3_bucket" json:"s3_bucket"`
	S3Prefix          string `toml:"s3_prefix" json:"s3_prefix"`
	S3AccessKeyEnv    string `toml:"s3_access_key_env" json:"s3_access_key_env"`
	S3SecretKeyEnv    string `toml:"s3_secret_key_env" json:"s3_secret_key_env"`
	S3UsePathStyle    bool   `toml:"s3_use_path_style" json:"s3_use_path_style"`
	TursoURL          string `toml:"turso_url" json:"turso_url"`
	TursoAuthTokenEnv string `toml:"turso_auth_token_env" json:"turso_auth_token_env"`
}

// DefaultConfig returns a Config populated with docs/SPEC.md §4 defaults.
func DefaultConfig() *Config {
	return &Config{
		Core: CoreConfig{
			DataDir:       "~/.local/share/cortex",
			OutputDefault: "compact",
		},
		Harnesses: HarnessesConfig{
			Enabled:          []string{},
			AutoIngest:       false,
			CaptureMode:      "post_turn_hook",
			WatchDirs:        []string{},
			WatchPollSeconds: 2,
		},
		Pipeline: PipelineConfig{
			Schedule:            "0 */6 * * *",
			StagingTTLHours:     72,
			PurgeOnlyProcessed:  false,
			WorkerProvider:      "gemini",
			WorkerModel:         "gemini-2.5-flash",
			WorkerAPIKeyEnv:     "CORTEX_LLM_KEY",
			WorkerBaseURL:       "",
			WorkerHarness:       "",
			WorkerHarnessBin:    "",
			WorkerHarnessArgs:   []string{},
			AutoMergeConfidence: 0.85,
			SelfImprove:         true,
			MaxChunksPerDigest:  200,
			SchedulerBackend:    "auto",
		},
		Secrets: SecretsConfig{
			UnlockMethod:   "os_keyring",
			ScrubEncodings: []string{"raw", "base64", "hex", "url"},
			AuditLog:       false,
		},
		Sync: SyncConfig{
			Backend:           "none",
			AutoSyncOnDigest:  false,
			EncryptRemoteDB:   true,
			LocalDir:          "~/.local/share/cortex-sync",
			SSHHost:           "",
			SSHPort:           22,
			SSHUser:           "",
			SSHKeyPath:        "",
			SSHRemoteDir:      "~/.local/share/cortex-sync",
			SSHKnownHostsPath: "~/.ssh/known_hosts",
			S3Endpoint:        "",
			S3Region:          "auto",
			S3Bucket:          "",
			S3Prefix:          "cortex/",
			S3AccessKeyEnv:    "CORTEX_S3_ACCESS_KEY",
			S3SecretKeyEnv:    "CORTEX_S3_SECRET_KEY",
			S3UsePathStyle:    true,
			TursoURL:          "",
			TursoAuthTokenEnv: "CORTEX_TURSO_TOKEN",
		},
	}
}

// ResolveConfigPath determines the config file path and whether it was explicitly specified
// via --config flag or CORTEX_CONFIG environment variable.
// Precedence: flagPath > CORTEX_CONFIG > $XDG_CONFIG_HOME/cortex/config.toml > ~/.config/cortex/config.toml.
func ResolveConfigPath(flagPath string) (path string, explicit bool, err error) {
	if p := strings.TrimSpace(flagPath); p != "" {
		expanded, err := ExpandPath(p)
		if err != nil {
			return "", true, err
		}
		return expanded, true, nil
	}
	if env := strings.TrimSpace(os.Getenv("CORTEX_CONFIG")); env != "" {
		expanded, err := ExpandPath(env)
		if err != nil {
			return "", true, err
		}
		return expanded, true, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		expanded, err := ExpandPath(xdg)
		if err != nil {
			return "", false, err
		}
		return filepath.Join(expanded, "cortex", "config.toml"), false, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "cortex", "config.toml"), false, nil
}

// ExpandPath expands leading "~" or "~/" using os.UserHomeDir().
func ExpandPath(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	if p == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("expand ~: %w", err)
		}
		return home, nil
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("expand ~/: %w", err)
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

// ExpandPaths expands configured filesystem paths in place.
func (c *Config) ExpandPaths() error {
	if c.Core.DataDir != "" {
		expanded, err := ExpandPath(strings.TrimSpace(c.Core.DataDir))
		if err != nil {
			return fmt.Errorf("core.data_dir: %w", err)
		}
		c.Core.DataDir = expanded
	}
	for i, raw := range c.Harnesses.WatchDirs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		expanded, err := expandWatchDirEntry(entry)
		if err != nil {
			return fmt.Errorf("harnesses.watch_dirs[%d]: %w", i, err)
		}
		c.Harnesses.WatchDirs[i] = expanded
	}
	if c.Pipeline.WorkerHarnessBin != "" {
		expanded, err := ExpandPath(strings.TrimSpace(c.Pipeline.WorkerHarnessBin))
		if err != nil {
			return fmt.Errorf("pipeline.worker_harness_bin: %w", err)
		}
		c.Pipeline.WorkerHarnessBin = expanded
	}
	if c.Sync.LocalDir != "" {
		expanded, err := ExpandPath(strings.TrimSpace(c.Sync.LocalDir))
		if err != nil {
			return fmt.Errorf("sync.local_dir: %w", err)
		}
		c.Sync.LocalDir = expanded
	}
	if c.Sync.SSHKeyPath != "" {
		expanded, err := ExpandPath(strings.TrimSpace(c.Sync.SSHKeyPath))
		if err != nil {
			return fmt.Errorf("sync.ssh_key_path: %w", err)
		}
		c.Sync.SSHKeyPath = expanded
	}
	if strings.TrimSpace(c.Sync.SSHKnownHostsPath) == "" {
		c.Sync.SSHKnownHostsPath = "~/.ssh/known_hosts"
	}
	expandedKnownHosts, err := ExpandPath(strings.TrimSpace(c.Sync.SSHKnownHostsPath))
	if err != nil {
		return fmt.Errorf("sync.ssh_known_hosts_path: %w", err)
	}
	c.Sync.SSHKnownHostsPath = expandedKnownHosts
	return nil
}

func isValidHarnessPrefix(s string) bool {
	if len(s) < 2 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func expandWatchDirEntry(entry string) (string, error) {
	if idx := strings.IndexByte(entry, ':'); idx > 1 {
		prefix := entry[:idx]
		rest := entry[idx+1:]
		if isValidHarnessPrefix(prefix) && (rest == "~" || strings.HasPrefix(rest, "~/") || strings.HasPrefix(rest, `~\`) || strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, ".")) {
			expanded, err := ExpandPath(rest)
			if err != nil {
				return "", err
			}
			return prefix + ":" + expanded, nil
		}
	}
	return ExpandPath(entry)
}

// Load reads, parses, expands, and validates the TOML config file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg := DefaultConfig()
	md, err := toml.Decode(string(data), cfg)
	if err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("unknown config key(s) in %q: %s", path, strings.Join(keys, ", "))
	}
	if cfg.Pipeline.WorkerProvider == "harness" && !md.IsDefined("pipeline", "worker_model") {
		cfg.Pipeline.WorkerModel = ""
	}
	if err := cfg.ExpandPaths(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadOrDefault loads config from path if it exists. If the file does not exist and
// explicit is false, it returns DefaultConfig() with expanded paths.
func LoadOrDefault(path string, explicit bool) (*Config, error) {
	cfg, err := Load(path)
	if err == nil {
		return cfg, nil
	}
	if errors.Is(err, os.ErrNotExist) && !explicit {
		def := DefaultConfig()
		if expErr := def.ExpandPaths(); expErr != nil {
			return nil, expErr
		}
		if valErr := def.Validate(); valErr != nil {
			return nil, valErr
		}
		return def, nil
	}
	return nil, err
}

// WriteDefault writes DefaultConfig() to path with 0700 dir and 0600 file permissions.
// If the file already exists and force is false, it leaves it untouched and returns written=false.
func WriteDefault(path string, force bool) (written bool, err error) {
	if !force {
		if _, statErr := os.Stat(path); statErr == nil {
			return false, nil
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return false, fmt.Errorf("stat config %q: %w", path, statErr)
		}
	}
	dir := filepath.Dir(path)
	dirExisted := false
	if _, err := os.Stat(dir); err == nil {
		dirExisted = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("create config dir %q: %w", dir, err)
	}
	if !dirExisted {
		if err := os.Chmod(dir, 0o700); err != nil {
			return false, fmt.Errorf("chmod config dir %q: %w", dir, err)
		}
	}

	var buf bytes.Buffer
	enc := toml.NewEncoder(&buf)
	if err := enc.Encode(DefaultConfig()); err != nil {
		return false, fmt.Errorf("encode default config: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return false, fmt.Errorf("create temp config in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return false, fmt.Errorf("chmod config %q: %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(buf.Bytes()); err != nil {
		cleanup()
		return false, fmt.Errorf("write config %q: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return false, fmt.Errorf("sync config %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("close config %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("rename config %q: %w", path, err)
	}
	return true, nil
}

// Validate enforces all docs/SPEC.md §4 validation rules.
func (c *Config) Validate() error {
	var errs []string

	if strings.TrimSpace(c.Core.DataDir) == "" {
		errs = append(errs, "core.data_dir must not be empty")
	}
	if c.Core.OutputDefault != "compact" && c.Core.OutputDefault != "json" {
		errs = append(errs, fmt.Sprintf("core.output_default must be \"compact\" or \"json\" (got %q)", c.Core.OutputDefault))
	}
	if !slices.Contains([]string{"post_turn_hook", "log_watcher"}, c.Harnesses.CaptureMode) {
		errs = append(errs, fmt.Sprintf("harnesses.capture_mode must be \"post_turn_hook\" or \"log_watcher\" (got %q)", c.Harnesses.CaptureMode))
	}
	if c.Harnesses.WatchPollSeconds < 1 {
		errs = append(errs, fmt.Sprintf("harnesses.watch_poll_seconds must be >= 1 (got %d)", c.Harnesses.WatchPollSeconds))
	}
	if c.Pipeline.StagingTTLHours < 1 || c.Pipeline.StagingTTLHours > 87600 {
		errs = append(errs, fmt.Sprintf("pipeline.staging_ttl_hours must be in [1, 87600] (got %d)", c.Pipeline.StagingTTLHours))
	}
	if !slices.Contains([]string{"gemini", "openai", "ollama", "harness"}, c.Pipeline.WorkerProvider) {
		errs = append(errs, fmt.Sprintf("pipeline.worker_provider must be one of gemini, openai, ollama, harness (got %q)", c.Pipeline.WorkerProvider))
	}
	model := strings.TrimSpace(c.Pipeline.WorkerModel)
	if model == "" && c.Pipeline.WorkerProvider != "harness" {
		errs = append(errs, "pipeline.worker_model must not be empty")
	} else if model != "" {
		if strings.ContainsAny(model, "?#\\\r\n\t \x00") || strings.Contains(model, "..") {
			errs = append(errs, fmt.Sprintf("pipeline.worker_model contains disallowed characters: %q", model))
		} else if c.Pipeline.WorkerProvider == "harness" && strings.HasPrefix(model, "-") {
			errs = append(errs, fmt.Sprintf("pipeline.worker_model must not start with '-': %q", model))
		}
	}
	allowedHarnesses := []string{"agy", "claude-code", "codex", "gemini-cli"}
	if c.Pipeline.WorkerProvider == "harness" {
		nh := NormalizeWorkerHarness(c.Pipeline.WorkerHarness)
		if !slices.Contains(allowedHarnesses, nh) {
			errs = append(errs, fmt.Sprintf("pipeline.worker_harness must be one of agy, claude-code, codex, gemini-cli when worker_provider is \"harness\" (got %q)", c.Pipeline.WorkerHarness))
		}
	} else if strings.TrimSpace(c.Pipeline.WorkerHarness) != "" {
		nh := NormalizeWorkerHarness(c.Pipeline.WorkerHarness)
		if !slices.Contains(allowedHarnesses, nh) {
			errs = append(errs, fmt.Sprintf("pipeline.worker_harness must be one of agy, claude-code, codex, gemini-cli (got %q)", c.Pipeline.WorkerHarness))
		}
	}
	if strings.ContainsAny(c.Pipeline.WorkerHarnessBin, "\r\n\x00") {
		errs = append(errs, "pipeline.worker_harness_bin must not contain newlines or NUL bytes")
	}
	for i, arg := range c.Pipeline.WorkerHarnessArgs {
		if strings.ContainsAny(arg, "\r\n\x00") {
			errs = append(errs, fmt.Sprintf("pipeline.worker_harness_args[%d] must not contain newlines or NUL bytes", i))
		}
	}
	if math.IsNaN(c.Pipeline.AutoMergeConfidence) || math.IsInf(c.Pipeline.AutoMergeConfidence, 0) ||
		c.Pipeline.AutoMergeConfidence < 0.0 || c.Pipeline.AutoMergeConfidence > 1.0 {
		errs = append(errs, fmt.Sprintf("pipeline.auto_merge_confidence must be in [0.0, 1.0] (got %v)", c.Pipeline.AutoMergeConfidence))
	}
	if c.Pipeline.WorkerProvider != "ollama" && c.Pipeline.WorkerProvider != "harness" && strings.TrimSpace(c.Pipeline.WorkerAPIKeyEnv) == "" {
		errs = append(errs, "pipeline.worker_api_key_env must not be empty for non-ollama/non-harness worker_provider")
	}
	if raw := strings.TrimSpace(c.Pipeline.WorkerBaseURL); raw != "" {
		if err := validateEndpointURL(raw, "http", "https"); err != nil {
			errs = append(errs, fmt.Sprintf("pipeline.worker_base_url invalid: %v", err))
		}
	}
	if c.Pipeline.MaxChunksPerDigest < 1 {
		errs = append(errs, fmt.Sprintf("pipeline.max_chunks_per_digest must be >= 1 (got %d)", c.Pipeline.MaxChunksPerDigest))
	}
	if err := ValidateCron(c.Pipeline.Schedule); err != nil {
		errs = append(errs, fmt.Sprintf("pipeline.schedule invalid: %v", err))
	}
	if !slices.Contains([]string{"auto", "systemd", "cron", "launchd"}, c.Pipeline.SchedulerBackend) {
		errs = append(errs, fmt.Sprintf("pipeline.scheduler_backend must be one of auto, systemd, cron, launchd (got %q)", c.Pipeline.SchedulerBackend))
	}
	if !slices.Contains([]string{"os_keyring", "passphrase"}, c.Secrets.UnlockMethod) {
		errs = append(errs, fmt.Sprintf("secrets.unlock_method must be one of os_keyring, passphrase (got %q)", c.Secrets.UnlockMethod))
	}
	if len(c.Secrets.ScrubEncodings) == 0 {
		errs = append(errs, "secrets.scrub_encodings must not be empty")
	} else {
		seen := make(map[string]struct{}, len(c.Secrets.ScrubEncodings))
		for _, enc := range c.Secrets.ScrubEncodings {
			if !slices.Contains([]string{"raw", "base64", "hex", "url"}, enc) {
				errs = append(errs, fmt.Sprintf("secrets.scrub_encodings contains invalid encoding %q", enc))
				continue
			}
			if _, dup := seen[enc]; dup {
				errs = append(errs, fmt.Sprintf("secrets.scrub_encodings contains duplicate encoding %q", enc))
				continue
			}
			seen[enc] = struct{}{}
		}
	}
	if !slices.Contains([]string{"local", "ssh", "s3", "turso", "none"}, c.Sync.Backend) {
		errs = append(errs, fmt.Sprintf("sync.backend must be one of local, ssh, s3, turso, none (got %q)", c.Sync.Backend))
	}
	if strings.ContainsAny(c.Sync.LocalDir, "\r\n\x00") {
		errs = append(errs, "sync.local_dir must not contain newlines or NUL bytes")
	}
	if c.Sync.Backend == "local" {
		localDir := strings.TrimSpace(c.Sync.LocalDir)
		if localDir == "" {
			errs = append(errs, "sync.local_dir must not be empty when sync.backend is \"local\"")
		} else if dataDir := strings.TrimSpace(c.Core.DataDir); dataDir != "" {
			absLocal, err1 := filepath.Abs(localDir)
			absData, err2 := filepath.Abs(dataDir)
			if err1 == nil && err2 == nil && filepath.Clean(absLocal) == filepath.Clean(absData) {
				errs = append(errs, "sync.local_dir must not be the same directory as core.data_dir")
			}
		}
	}
	if c.Sync.SSHPort < 1 || c.Sync.SSHPort > 65535 {
		errs = append(errs, fmt.Sprintf("sync.ssh_port must be in 1..65535 (got %d)", c.Sync.SSHPort))
	}
	if bkt := strings.TrimSpace(c.Sync.S3Bucket); bkt != "" && strings.ContainsAny(bkt, "/?# \t\r\n\\") {
		errs = append(errs, fmt.Sprintf("sync.s3_bucket contains invalid characters: %q", bkt))
	}
	if pfx := strings.TrimSpace(c.Sync.S3Prefix); pfx != "" {
		for _, seg := range strings.Split(strings.Trim(pfx, "/"), "/") {
			if seg == ".." || seg == "." {
				errs = append(errs, fmt.Sprintf("sync.s3_prefix must not contain path traversal segments: %q", pfx))
				break
			}
		}
	}
	if raw := strings.TrimSpace(c.Sync.S3Endpoint); raw != "" {
		if err := validateEndpointURL(raw, "http", "https"); err != nil {
			errs = append(errs, fmt.Sprintf("sync.s3_endpoint invalid: %v", err))
		}
	}
	if raw := strings.TrimSpace(c.Sync.TursoURL); raw != "" {
		if err := validateEndpointURL(raw, "http", "https", "libsql"); err != nil {
			errs = append(errs, fmt.Sprintf("sync.turso_url invalid: %v", err))
		}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func validateEndpointURL(raw string, allowedSchemes ...string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	if u.User != nil {
		return errors.New("must not contain embedded userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must not contain query string or fragment")
	}
	if !slices.Contains(allowedSchemes, u.Scheme) {
		return fmt.Errorf("unsupported scheme %q (expected one of %s)", u.Scheme, strings.Join(allowedSchemes, ", "))
	}
	return nil
}

// ValidateCron validates a standard 5-field cron expression (minute hour dom month dow).
func ValidateCron(expr string) error {
	if strings.ContainsAny(expr, "\r\n\x00") {
		return errors.New("cron expression must not contain newlines or NUL bytes")
	}
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return fmt.Errorf("expected 5 fields, got %d", len(fields))
	}
	bounds := [5][2]int{
		{0, 59}, // minute
		{0, 23}, // hour
		{1, 31}, // day of month
		{1, 12}, // month
		{0, 7},  // day of week (0 and 7 = Sunday)
	}
	for i, f := range fields {
		if err := validateCronField(f, bounds[i][0], bounds[i][1]); err != nil {
			return fmt.Errorf("field %d (%q): %w", i+1, f, err)
		}
	}
	if fields[2] != "*" && fields[3] != "*" {
		doms := expandCronFieldValues(fields[2], 1, 31)
		months := expandCronFieldValues(fields[3], 1, 12)
		if len(doms) > 0 && len(months) > 0 {
			maxDays := [13]int{0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
			possible := false
			for _, m := range months {
				for _, d := range doms {
					if d <= maxDays[m] {
						possible = true
						break
					}
				}
				if possible {
					break
				}
			}
			if !possible {
				return fmt.Errorf("impossible calendar date: day-of-month %q does not occur in month %q", fields[2], fields[3])
			}
		}
	}
	return nil
}

func expandCronFieldValues(field string, minVal, maxVal int) []int {
	var out []int
	for _, part := range strings.Split(field, ",") {
		step := 1
		rangeExpr := part
		if strings.Contains(part, "/") {
			halves := strings.SplitN(part, "/", 2)
			s, err := strconv.Atoi(halves[1])
			if err != nil || s < 1 {
				continue
			}
			step = s
			rangeExpr = halves[0]
		}
		start, end := minVal, maxVal
		if rangeExpr != "*" {
			if strings.Contains(rangeExpr, "-") {
				bounds := strings.SplitN(rangeExpr, "-", 2)
				s, e1 := strconv.Atoi(bounds[0])
				e, e2 := strconv.Atoi(bounds[1])
				if e1 != nil || e2 != nil {
					continue
				}
				start, end = s, e
			} else {
				v, err := strconv.Atoi(rangeExpr)
				if err != nil {
					continue
				}
				start, end = v, v
			}
		}
		for v := start; v <= end; v += step {
			out = append(out, v)
		}
	}
	return out
}

func validateCronField(field string, minVal, maxVal int) error {
	if field == "" {
		return errors.New("empty field")
	}
	parts := strings.Split(field, ",")
	for _, part := range parts {
		if part == "" {
			return errors.New("empty list item")
		}
		rangeExpr := part
		if strings.Contains(part, "/") {
			halves := strings.Split(part, "/")
			if len(halves) != 2 || halves[0] == "" || halves[1] == "" {
				return fmt.Errorf("invalid step expression %q", part)
			}
			if !isAllDigits(halves[1]) {
				return fmt.Errorf("invalid step %q", halves[1])
			}
			step, err := strconv.Atoi(halves[1])
			if err != nil || step < 1 || step > (maxVal-minVal+1) {
				return fmt.Errorf("invalid step %q", halves[1])
			}
			rangeExpr = halves[0]
		}
		if rangeExpr == "*" {
			continue
		}
		if strings.Contains(rangeExpr, "-") {
			bounds := strings.Split(rangeExpr, "-")
			if len(bounds) != 2 || bounds[0] == "" || bounds[1] == "" {
				return fmt.Errorf("invalid range %q", rangeExpr)
			}
			if !isAllDigits(bounds[0]) || !isAllDigits(bounds[1]) {
				return fmt.Errorf("non-numeric range %q", rangeExpr)
			}
			start, err1 := strconv.Atoi(bounds[0])
			end, err2 := strconv.Atoi(bounds[1])
			if err1 != nil || err2 != nil {
				return fmt.Errorf("non-numeric range %q", rangeExpr)
			}
			if start < minVal || end > maxVal || start > end {
				return fmt.Errorf("range %q out of bounds [%d,%d]", rangeExpr, minVal, maxVal)
			}
			continue
		}
		if !isAllDigits(rangeExpr) {
			return fmt.Errorf("value %q out of bounds [%d,%d]", rangeExpr, minVal, maxVal)
		}
		val, err := strconv.Atoi(rangeExpr)
		if err != nil || val < minVal || val > maxVal {
			return fmt.Errorf("value %q out of bounds [%d,%d]", rangeExpr, minVal, maxVal)
		}
	}
	return nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
