package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/store"
)

func writeTestConfig(t *testing.T, dir, outputDefault string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.toml")
	dataDir := filepath.Join(dir, "data")
	content := fmt.Sprintf(`[core]
data_dir = %q
output_default = %q
`, dataDir, outputDefault)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code := ExecuteArgs(args, strings.NewReader(stdin), &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestInitConfigAndModePrecedence(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg", "config.toml")
	t.Setenv("CORTEX_CONFIG", cfgPath)

	// 1. cortex init creates config.toml (with default ~/.local/share/cortex unless overridden);
	// use isolated HOME so we never touch real user home!
	fakeHome := filepath.Join(tmp, "home")
	t.Setenv("HOME", fakeHome)

	code, out, errOut := runCLI(t, "", "init")
	if code != 0 {
		t.Fatalf("init failed (code=%d): stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "status=ok") {
		t.Fatalf("unexpected init output: %s", out)
	}

	// 2. config validate passes
	code, _, errOut = runCLI(t, "", "config", "validate")
	if code != 0 {
		t.Fatalf("config validate failed: %s", errOut)
	}

	// 3. --compact && --json mutually exclusive -> exit 2
	code, _, errOut = runCLI(t, "", "--compact", "--json", "config", "show")
	if code != 2 || !strings.Contains(errOut, "mutually exclusive") {
		t.Fatalf("expected exit 2 mutually exclusive, got code=%d stderr=%s", code, errOut)
	}

	// 4. Mode precedence: output_default="json" overridden by --compact
	cfgJSON := writeTestConfig(t, filepath.Join(tmp, "jsonmode"), "json")
	code, out, errOut = runCLI(t, "", "--config", cfgJSON, "config", "show")
	if code != 0 {
		t.Fatalf("config show json failed: %s", errOut)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("expected JSON from output_default=json, got %q: %v", out, err)
	}

	code, out, errOut = runCLI(t, "", "--config", cfgJSON, "--compact", "config", "show")
	if code != 0 {
		t.Fatalf("config show --compact override failed: %s", errOut)
	}
	if !strings.Contains(out, "core.output_default=json") {
		t.Fatalf("expected compact output overriding output_default=json, got: %s", out)
	}

	// 5. Invalid config -> exit 2 and JSON stderr when --json passed
	badCfg := filepath.Join(tmp, "bad.toml")
	if err := os.WriteFile(badCfg, []byte("[core]\noutput_default = \"xml\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, "", "--config", badCfg, "--json", "config", "validate")
	if code != 2 {
		t.Fatalf("expected exit 2 for invalid config, got %d (%s)", code, errOut)
	}
	var errJSON map[string]any
	if err := json.Unmarshal([]byte(errOut), &errJSON); err != nil {
		t.Fatalf("expected JSON stderr error, got %q: %v", errOut, err)
	}
}

func TestPhase1EntityRuleRememberRecallAndIndex(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeTestConfig(t, tmp, "compact")
	t.Setenv("CORTEX_CONFIG", cfgPath)

	// Entity set jena with alias 10.45.0.21
	code, _, errOut := runCLI(t, "", "entity", "set", "jena",
		"--type", "host",
		"--summary", "Homelab GPU workstation",
		"--attr", "os=arch",
		"--attr", "gpu=rtx4090",
		"--alias", "10.45.0.21",
	)
	if code != 0 {
		t.Fatalf("entity set failed: %s", errOut)
	}

	// Resolve via alias
	code, out, errOut := runCLI(t, "", "--json", "entity", "get", "10.45.0.21")
	if code != 0 {
		t.Fatalf("entity get alias failed: %s", errOut)
	}
	var detail store.EntityDetail
	if err := json.Unmarshal([]byte(out), &detail); err != nil {
		t.Fatalf("unmarshal entity detail: %v", err)
	}
	if detail.Entity.CanonicalName != "jena" || detail.Entity.Attributes["os"] != "arch" {
		t.Fatalf("unexpected entity detail: %+v", detail)
	}

	// Malformed --attr rejected with exit 2
	code, _, _ = runCLI(t, "", "remember", "bad attr test", "--attr", "no_equals")
	if code != 2 {
		t.Fatalf("expected exit 2 for malformed --attr, got %d", code)
	}

	// Remember rules & entity
	for i := 0; i < 4; i++ {
		code, _, errOut = runCLI(t, "", "remember",
			fmt.Sprintf("Always verify production deployment health check step %d with verbose diagnostic output", i+1),
			"--type", "constraint",
			"--scope", "global",
			"--name", fmt.Sprintf("Long constraint title number %d for token budget verification", i+1),
		)
		if code != 0 {
			t.Fatalf("remember rule %d failed: %s", i, errOut)
		}
	}

	// Rule add & list
	code, out, errOut = runCLI(t, "", "--json", "rule", "list", "--status", "active")
	if code != 0 {
		t.Fatalf("rule list failed: %s", errOut)
	}
	var ruleResp struct {
		Rules []store.Rule `json:"rules"`
	}
	if err := json.Unmarshal([]byte(out), &ruleResp); err != nil || len(ruleResp.Rules) != 4 {
		t.Fatalf("rule list = (%s, err=%v)", out, err)
	}

	// Recall exact alias match & punctuation safety
	code, out, errOut = runCLI(t, "", "--json", "recall", "10.45.0.21")
	if code != 0 {
		t.Fatalf("recall failed: %s", errOut)
	}
	var recallResp struct {
		Results []store.RecallResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &recallResp); err != nil || len(recallResp.Results) == 0 {
		t.Fatalf("recall empty/invalid: %s (%v)", out, err)
	}
	if recallResp.Results[0].Title != "jena" || recallResp.Results[0].Score != 1000.0 {
		t.Fatalf("unexpected top recall result: %+v", recallResp.Results[0])
	}

	code, out, errOut = runCLI(t, "", "recall", "***")
	if code != 0 || strings.TrimSpace(out) != "none" {
		t.Fatalf("punctuation recall = (code=%d, out=%q, err=%s)", code, out, errOut)
	}
	code, out, errOut = runCLI(t, "", "recall", "--", "--- ***")
	if code != 0 || strings.TrimSpace(out) != "none" {
		t.Fatalf("dash punctuation recall = (code=%d, out=%q, err=%s)", code, out, errOut)
	}

	// Index strictly < 200 tokens
	code, out, errOut = runCLI(t, "", "index")
	if code != 0 {
		t.Fatalf("index failed: %s", errOut)
	}
	tokens := EstimateTokens(out)
	if tokens >= 200 {
		t.Fatalf("cortex index exceeded 200 tokens (%d):\n%s", tokens, out)
	}

	// Entity list & delete
	code, _, errOut = runCLI(t, "", "entity", "delete", "jena")
	if code != 0 {
		t.Fatalf("entity delete failed: %s", errOut)
	}
	code, _, _ = runCLI(t, "", "entity", "get", "10.45.0.21")
	if code != 1 {
		t.Fatalf("expected exit 1 for deleted entity, got %d", code)
	}
}

func TestPhase1IngestAndProgressiveLogRetrieval(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeTestConfig(t, tmp, "compact")
	t.Setenv("CORTEX_CONFIG", cfgPath)

	// --stdin XOR --file enforcement
	code, _, _ := runCLI(t, "hello", "ingest", "--harness", "claude-code", "--session", "s1")
	if code != 2 {
		t.Fatalf("expected exit 2 when neither --stdin nor --file, got %d", code)
	}
	code, _, _ = runCLI(t, "hello", "ingest", "--harness", "claude-code", "--session", "s1", "--stdin", "--file", "/tmp/x")
	if code != 2 {
		t.Fatalf("expected exit 2 when both --stdin and --file, got %d", code)
	}

	// Write 20-turn JSONL file
	jsonlPath := filepath.Join(tmp, "turns.jsonl")
	var lines []string
	for i := 1; i <= 20; i++ {
		if i == 11 {
			ec := 255
			b, _ := json.Marshal(map[string]any{
				"role":      "tool",
				"tool_name": "ssh",
				"exit_code": ec,
				"content":   "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon phi_failure_token chi psi omega one two three four five six",
			})
			lines = append(lines, string(b))
		} else {
			b, _ := json.Marshal(map[string]any{
				"role":    "assistant",
				"content": fmt.Sprintf("routine turn number %d without special error marker", i),
			})
			lines = append(lines, string(b))
		}
	}
	if err := os.WriteFile(jsonlPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI(t, "", "--json", "ingest", "--harness", "claude-code", "--session", "sess-20", "--workspace", "/repo", "--file", jsonlPath)
	if code != 0 {
		t.Fatalf("ingest failed: %s", errOut)
	}
	var ingestResp struct {
		Ingested int      `json:"ingested"`
		ChunkIDs []string `json:"chunk_ids"`
	}
	if err := json.Unmarshal([]byte(out), &ingestResp); err != nil || ingestResp.Ingested != 20 {
		t.Fatalf("unexpected ingest resp: %s (%v)", out, err)
	}

	// Log search returns snippet <= 20 words and NO full content field
	code, out, errOut = runCLI(t, "", "--json", "log", "search", "phi_failure_token", "--limit", "5")
	if code != 0 {
		t.Fatalf("log search failed: %s", errOut)
	}
	var searchResp struct {
		Results []store.LogSearchResult `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &searchResp); err != nil || len(searchResp.Results) != 1 {
		t.Fatalf("unexpected log search resp: %s (%v)", out, err)
	}
	res := searchResp.Results[0]
	if wordCount := len(strings.Fields(res.Snippet)); wordCount > 20 {
		t.Fatalf("snippet exceeded 20 words (%d): %q", wordCount, res.Snippet)
	}
	if res.ExitCode == nil || *res.ExitCode != 255 {
		t.Fatalf("expected exit_code 255, got %v", res.ExitCode)
	}

	// Log slice --window 2 returns turns 9..13 (5 chunks)
	code, out, errOut = runCLI(t, "", "--json", "log", "slice", res.ChunkID, "--window", "2")
	if code != 0 {
		t.Fatalf("log slice failed: %s", errOut)
	}
	var sliceResp struct {
		Chunks []store.Chunk `json:"chunks"`
	}
	if err := json.Unmarshal([]byte(out), &sliceResp); err != nil || len(sliceResp.Chunks) != 5 {
		t.Fatalf("unexpected log slice resp: %s (%v)", out, err)
	}
	if sliceResp.Chunks[0].TurnIndex != 9 || sliceResp.Chunks[4].TurnIndex != 13 {
		t.Fatalf("slice turns = %d..%d, want 9..13", sliceResp.Chunks[0].TurnIndex, sliceResp.Chunks[4].TurnIndex)
	}

	// Plain-text --stdin ingestion with omitted --exit-code stores NULL
	code, out, errOut = runCLI(t, "plain text turn via stdin", "--json", "ingest", "--harness", "codex", "--session", "sess-plain", "--role", "user", "--stdin")
	if code != 0 {
		t.Fatalf("stdin plain ingest failed: %s", errOut)
	}
	var plainResp struct {
		ChunkIDs []string `json:"chunk_ids"`
	}
	_ = json.Unmarshal([]byte(out), &plainResp)
	code, out, errOut = runCLI(t, "", "--json", "log", "slice", plainResp.ChunkIDs[0], "--window", "0")
	if code != 0 {
		t.Fatalf("slice plain failed: %s", errOut)
	}
	var plainSlice struct {
		Chunks []store.Chunk `json:"chunks"`
	}
	_ = json.Unmarshal([]byte(out), &plainSlice)
	if len(plainSlice.Chunks) != 1 || plainSlice.Chunks[0].ExitCode != nil {
		t.Fatalf("expected nil exit_code for omitted --exit-code, got %+v", plainSlice.Chunks)
	}

	// Raw JSON tool payload without "content" field on --stdin must be stored verbatim as content
	rawToolJSON := `{"error":"unauthorized","code":401}`
	code, out, errOut = runCLI(t, rawToolJSON, "--json", "ingest", "--harness", "codex", "--session", "sess-json-raw", "--role", "tool", "--tool", "curl", "--exit-code", "22", "--stdin")
	if code != 0 {
		t.Fatalf("stdin raw JSON tool ingest failed: %s", errOut)
	}
	var rawResp struct {
		ChunkIDs []string `json:"chunk_ids"`
	}
	_ = json.Unmarshal([]byte(out), &rawResp)
	code, out, errOut = runCLI(t, "", "--json", "log", "slice", rawResp.ChunkIDs[0], "--window", "0")
	if code != 0 {
		t.Fatalf("slice raw JSON failed: %s", errOut)
	}
	var rawSlice struct {
		Chunks []store.Chunk `json:"chunks"`
	}
	_ = json.Unmarshal([]byte(out), &rawSlice)
	if len(rawSlice.Chunks) != 1 || rawSlice.Chunks[0].Content != rawToolJSON || rawSlice.Chunks[0].ExitCode == nil || *rawSlice.Chunks[0].ExitCode != 22 {
		t.Fatalf("raw JSON tool payload dropped or corrupted: %+v", rawSlice.Chunks)
	}
}
