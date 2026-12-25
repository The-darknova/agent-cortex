package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionAndCompletionWithoutConfig(t *testing.T) {
	missingCfg := filepath.Join(t.TempDir(), "does-not-exist.toml")
	t.Setenv("CORTEX_CONFIG", missingCfg)

	code, out, errOut := runCLI(t, "", "version")
	if code != 0 || !strings.Contains(out, "cortex ") || !strings.Contains(out, "commit=") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runCLI(t, "", "--json", "version")
	if code != 0 {
		t.Fatalf("version --json failed: code=%d err=%q", code, errOut)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid version json %q: %v", out, err)
	}
	if payload["version"] == "" || payload["commit"] == "" || payload["date"] == "" {
		t.Fatalf("incomplete version payload: %+v", payload)
	}

	code, _, _ = runCLI(t, "", "--compact", "--json", "version")
	if code != 2 {
		t.Fatalf("expected exit 2 for --compact --json version, got %d", code)
	}

	for _, shell := range []string{"bash", "zsh", "fish"} {
		code, out, errOut = runCLI(t, "", "completion", shell)
		if code != 0 || !strings.Contains(out, "cortex") {
			t.Fatalf("completion %s failed: code=%d len=%d err=%q", shell, code, len(out), errOut)
		}
		code, outNoDesc, errOut := runCLI(t, "", "completion", shell, "--no-descriptions")
		if code != 0 || !strings.Contains(outNoDesc, "cortex") {
			t.Fatalf("completion %s --no-descriptions failed: code=%d len=%d err=%q", shell, code, len(outNoDesc), errOut)
		}
	}

	if code, _, _ := runCLI(t, "", "completion", "bash", "extra"); code != 2 {
		t.Fatalf("expected exit 2 for extra completion arg, got %d", code)
	}
	if code, _, _ := runCLI(t, "", "completion", "powershell"); code != 2 {
		t.Fatalf("expected exit 2 for unknown completion shell, got %d", code)
	}
}

func TestHarnessWatchCLI(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	watchDir := filepath.Join(tmp, "logs")
	cfgPath := filepath.Join(tmp, "config.toml")
	if err := os.MkdirAll(watchDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cfgText := "[core]\n" +
		`data_dir = "` + dataDir + "\"\n" +
		`output_default = "compact"` + "\n" +
		"\n[harnesses]\n" +
		`capture_mode = "log_watcher"` + "\n" +
		`watch_dirs = ["claude-code:` + watchDir + "\"]\n" +
		"watch_poll_seconds = 1\n"
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	// Empty watch targets with an empty config must exit 2.
	emptyCfg := filepath.Join(tmp, "empty.toml")
	if err := os.WriteFile(emptyCfg, []byte("[core]\ndata_dir = \""+dataDir+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "", "--config", emptyCfg, "harness", "watch", "--once"); code != 2 {
		t.Fatalf("expected exit 2 when no watch targets configured, got %d", code)
	}
	if code, _, _ := runCLI(t, "", "--config", cfgPath, "harness", "watch", "--once", "--role", "system"); code != 2 {
		t.Fatalf("expected exit 2 for invalid --role, got %d", code)
	}
	if code, _, _ := runCLI(t, "", "--config", cfgPath, "harness", "watch", "--once", "--poll", "0s"); code != 2 {
		t.Fatalf("expected exit 2 for invalid --poll, got %d", code)
	}

	logFile := filepath.Join(watchDir, "session.jsonl")
	if err := os.WriteFile(logFile, []byte(`{"role":"user","content":"watchtest initial turn"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI(t, "", "--config", cfgPath, "harness", "watch", "--once")
	if code != 0 || !strings.Contains(out, "ingested=1") || !strings.Contains(out, "files=1") {
		t.Fatalf("watch --once compact failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// Second run must ingest 0 duplicates.
	code, out, errOut = runCLI(t, "", "--config", cfgPath, "--json", "harness", "watch", "--once")
	if code != 0 {
		t.Fatalf("watch --once --json failed: code=%d err=%q", code, errOut)
	}
	var sum map[string]any
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("invalid watch json %q: %v", out, err)
	}
	if got := int(sum["chunks_ingested"].(float64)); got != 0 {
		t.Fatalf("expected chunks_ingested=0 on replay, got %d", got)
	}

	// Append one new turn and verify incremental catch-up + search.
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"role":"assistant","content":"watchtest followup turn"}` + "\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	code, out, errOut = runCLI(t, "", "--config", cfgPath, "--json", "harness", "watch", "--once")
	if code != 0 {
		t.Fatalf("watch catch-up failed: code=%d err=%q", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("invalid watch catch-up json %q: %v", out, err)
	}
	if got := int(sum["chunks_ingested"].(float64)); got != 1 {
		t.Fatalf("expected chunks_ingested=1 on append, got %d", got)
	}

	code, out, errOut = runCLI(t, "", "--config", cfgPath, "log", "search", "watchtest", "--harness", "claude-code")
	if code != 0 || !strings.Contains(out, "watchtest") {
		t.Fatalf("log search after watch failed: code=%d out=%q err=%q", code, out, errOut)
	}
}
