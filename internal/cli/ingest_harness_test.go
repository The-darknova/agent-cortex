package cli

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/harness"
	"github.com/The-darknova/agent-cortex/internal/store"
)

func TestIngestNativeToolUseSkipAndWorkspaceFallback(t *testing.T) {
	ctx := context.Background()

	// 1. Multi-line parseIngestInputs skips recognized tool_use-only records instead of storing raw JSON.
	raw := []byte(
		`{"type":"assistant","sessionId":"cc-multi-1","cwd":"/work/cc","message":{"role":"assistant","content":[{"type":"tool_use","name":"Bash","input":{"cmd":"uname"}}]}}` + "\n" +
			`{"type":"assistant","sessionId":"cc-multi-1","message":{"role":"assistant","content":[{"type":"text","text":"kernel ready"}]}}` + "\n",
	)
	inputs, meta, err := parseIngestInputs(raw, true, "user", "", nil)
	if err != nil {
		t.Fatalf("parseIngestInputs: %v", err)
	}
	if len(inputs) != 1 || inputs[0].Content != "kernel ready" || meta.SessionID != "cc-multi-1" || meta.Workspace != "/work/cc" {
		t.Fatalf("unexpected parseIngestInputs result: inputs=%+v meta=%+v", inputs, meta)
	}

	// 2. When --workspace is empty (default from hook templates without env override), payload cwd populates session workspace.
	tmp := t.TempDir()
	cfgPath := writeTestConfig(t, tmp, "compact")
	payload := `{"type":"agent-turn-complete","thread-id":"cdx-ws-1","cwd":"/work/from-payload","last-assistant-message":"done"}`
	code, _, errOut := runCLI(t, payload, "--config", cfgPath, "ingest", "--harness", "codex", "--session", "codex-default", "--workspace", "", "--stdin")
	if code != 0 {
		t.Fatalf("cortex ingest failed (code=%d): %s", code, errOut)
	}

	ss, err := store.OpenStaging(filepath.Join(tmp, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()
	var gotWS string
	if err := ss.DB().QueryRowContext(ctx, `SELECT workspace FROM sessions WHERE id = 'cdx-ws-1'`).Scan(&gotWS); err != nil {
		t.Fatalf("query session workspace: %v", err)
	}
	if gotWS != "/work/from-payload" {
		t.Fatalf("session workspace = %q, want /work/from-payload", gotWS)
	}

	// 3. Hook templates leave WORKSPACE empty when env vars are unset so payload cwd fallback works.
	for _, name := range []string{"claude-code", "gemini-cli", "codex"} {
		script, err := harness.PrintHook(name)
		if err != nil {
			t.Fatalf("PrintHook(%s): %v", name, err)
		}
		if strings.Contains(script, `WORKSPACE="${PWD}"`) || strings.Contains(script, ":-$PWD}") {
			t.Fatalf("hook template %s still falls back unconditionally to $PWD:\n%s", name, script)
		}
	}
}

func TestIngestSkipsDigestSubprocess(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeTestConfig(t, tmp, "compact")
	t.Setenv("CORTEX_DIGEST_SUBPROCESS", "1")

	code, out, errOut := runCLI(t, "hello from subprocess", "--config", cfgPath, "--json", "ingest", "--harness", "claude-code", "--session", "s-sub", "--stdin")
	if code != 0 {
		t.Fatalf("expected exit 0 under CORTEX_DIGEST_SUBPROCESS=1, got %d err=%s", code, errOut)
	}
	if !strings.Contains(out, `"skipped":"digest_subprocess"`) {
		t.Fatalf("unexpected stdout: %s", out)
	}
}
