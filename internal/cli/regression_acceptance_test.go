package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGate2BlackBoxRegressions(t *testing.T) {
	cortexBin := buildCortexBinary(t)

	t.Run("IngestRawJSONWithoutContentKey", func(t *testing.T) {
		h := newAcceptanceHarness(t, cortexBin)
		if r := h.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}

		rawJSON := `{"error":"unauthorized","code":401}`
		res := h.run(rawJSON, "--json", "ingest",
			"--harness", "generic",
			"--session", "sess-raw-json",
			"--role", "tool",
			"--tool", "curl",
			"--exit-code", "22",
			"--stdin",
		)
		if res.Code != 0 {
			t.Fatalf("ingest raw JSON failed (code=%d): %s", res.Code, res.Stderr)
		}
		var ingResp struct {
			Ingested int      `json:"ingested"`
			ChunkIDs []string `json:"chunk_ids"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &ingResp); err != nil || ingResp.Ingested != 1 || len(ingResp.ChunkIDs) != 1 {
			t.Fatalf("unexpected ingest output: %s (%v)", res.Stdout, err)
		}

		// Verify verbatim payload preserved in staging.db via log slice and searchable via log search.
		res = h.run("", "--json", "log", "slice", ingResp.ChunkIDs[0], "--window", "0")
		if res.Code != 0 {
			t.Fatalf("log slice failed: %s", res.Stderr)
		}
		var sliceResp struct {
			Chunks []struct {
				Content  string `json:"content"`
				ToolName string `json:"tool_name"`
				ExitCode *int   `json:"exit_code"`
			} `json:"chunks"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &sliceResp); err != nil || len(sliceResp.Chunks) != 1 {
			t.Fatalf("unexpected slice output: %s (%v)", res.Stdout, err)
		}
		if sliceResp.Chunks[0].Content != rawJSON {
			t.Fatalf("stored content = %q, want verbatim %q", sliceResp.Chunks[0].Content, rawJSON)
		}
		if sliceResp.Chunks[0].ToolName != "curl" || sliceResp.Chunks[0].ExitCode == nil || *sliceResp.Chunks[0].ExitCode != 22 {
			t.Fatalf("unexpected chunk metadata: %+v", sliceResp.Chunks[0])
		}

		if r := h.run("", "--json", "log", "search", "unauthorized"); r.Code != 0 || !strings.Contains(r.Stdout, ingResp.ChunkIDs[0]) {
			t.Fatalf("log search unauthorized failed: code=%d out=%q err=%s", r.Code, r.Stdout, r.Stderr)
		}
	})

	t.Run("SecretImportInlineCommentsAndEmptyValueRejection", func(t *testing.T) {
		const pw = "reg-dotenv-pass"
		h := initPassphraseHarness(t, cortexBin, pw)
		env := []string{"CORTEX_PASSPHRASE=" + pw}

		if r := h.runWith("", env, "seed-val", "secret", "set", "SEED_KEY", "--stdin"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		vaultPath := filepath.Join(h.dataDir, "vault.enc")
		beforeBytes, err := os.ReadFile(vaultPath)
		if err != nil {
			t.Fatal(err)
		}

		// Empty value (EMPTY="") must be rejected with exit 2 and leave vault untouched.
		tmpDir := t.TempDir()
		emptyEnv := filepath.Join(tmpDir, "empty.env")
		if err := os.WriteFile(emptyEnv, []byte("VALID=ok\nEMPTY=\"\" # empty quoted\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := h.runWith("", env, "", "secret", "import", emptyEnv)
		if res.Code != 2 {
			t.Fatalf("expected exit 2 for empty .env value, got %d (stderr=%q)", res.Code, res.Stderr)
		}
		afterEmptyBytes, err := os.ReadFile(vaultPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(beforeBytes, afterEmptyBytes) {
			t.Fatalf("vault.enc mutated when empty .env value was rejected")
		}

		// Valid .env with inline comments after quoted and unquoted values, plus # inside quotes/unspaced.
		goodEnv := filepath.Join(tmpDir, "comments.env")
		goodBody := strings.Join([]string{
			`KEY="val#keep" # trailing comment`,
			`KEY2=val2 # comment`,
			`KEY3=foo#bar`,
		}, "\n") + "\n"
		if err := os.WriteFile(goodEnv, []byte(goodBody), 0o600); err != nil {
			t.Fatal(err)
		}
		res = h.runWith("", env, "", "secret", "import", goodEnv, "--allow-bin", "sh")
		if res.Code != 0 {
			t.Fatalf("secret import with inline comments failed (code=%d): %s", res.Code, res.Stderr)
		}

		// Verify exact decoded values inside cortex exec without printing plaintext.
		res = h.runWith("", env, "", "exec",
			"--env", "V1={{secret:KEY}}",
			"--env", "V2={{secret:KEY2}}",
			"--env", "V3={{secret:KEY3}}",
			"--", "sh", "-c", `test "$V1" = 'val#keep' && test "$V2" = 'val2' && test "$V3" = 'foo#bar' && echo PASS`,
		)
		if res.Code != 0 || strings.TrimSpace(res.Stdout) != "PASS" {
			t.Fatalf("imported inline-comment values mismatch: code=%d out=%q err=%q", res.Code, res.Stdout, res.Stderr)
		}
	})

	t.Run("DigestAliasMatchedUserDirectEntityAndDuplicateRuleSkip", func(t *testing.T) {
		h := newAcceptanceHarness(t, cortexBin)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			resp := map[string]any{
				"entities_upsert": []map[string]any{
					{
						"canonical_name": "pg-main",
						"type":           "server",
						"summary":        "Overwritten by digest",
						"confidence":     0.99,
					},
				},
				"rules_upsert": []map[string]any{
					{
						"category":   "constraint",
						"title":      "no-force-push",
						"content":    "Never force push to main",
						"scope":      "global",
						"confidence": 0.99,
					},
				},
				"lessons_learned": []any{},
				"refinements":     []any{},
			}
			raw, _ := json.Marshal(resp)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": map[string]any{"content": string(raw)},
			})
		}))
		defer srv.Close()

		writePhase3Config(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
worker_provider = "ollama"
worker_model = "llama3.2"
worker_base_url = %q
auto_merge_confidence = 0.85

[sync]
backend = "none"
auto_sync_on_digest = false
`, h.dataDir, srv.URL))

		if r := h.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := h.run("", "entity", "set", "prod-db", "--type", "database", "--summary", "Primary Postgres", "--alias", "pg-main", "--attr", "engine=pg16"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := h.run("", "remember", "Never force push to main", "--type", "constraint", "--scope", "global", "--name", "no-force-push"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := h.run("pg-main had connection check", "ingest", "--harness", "generic", "--session", "s-reg", "--stdin"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}

		res := h.run("", "--json", "digest", "--now")
		if r := res; r.Code != 0 {
			t.Fatalf("digest failed (code=%d): %s", r.Code, r.Stderr)
		}
		var dOut struct {
			EntitiesMerged int `json:"entities_merged"`
			RulesMerged    int `json:"rules_merged"`
			PendingQueued  int `json:"pending_queued"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &dOut); err != nil {
			t.Fatal(err)
		}
		if dOut.EntitiesMerged != 0 || dOut.RulesMerged != 0 || dOut.PendingQueued != 1 {
			t.Fatalf("expected 0 entities merged, 0 rules merged, 1 pending entity_review, got %+v", dOut)
		}

		// Entity list has ONLY prod-db (no duplicate pg-main entity), with original user_direct metadata intact.
		res = h.run("", "--json", "entity", "list")
		if r := res; r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		var entList struct {
			Entities []struct {
				CanonicalName string `json:"canonical_name"`
				Type          string `json:"type"`
				Summary       string `json:"summary"`
				Source        string `json:"source"`
			} `json:"entities"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &entList); err != nil || len(entList.Entities) != 1 {
			t.Fatalf("expected exactly 1 entity, got %s (%v)", res.Stdout, err)
		}
		e := entList.Entities[0]
		if e.CanonicalName != "prod-db" || e.Type != "database" || e.Summary != "Primary Postgres" || e.Source != "user_direct" {
			t.Fatalf("user_direct entity mutated unexpectedly: %+v", e)
		}

		// Review queue has 1 entity_review titled "prod-db".
		res = h.run("", "--json", "review", "--list")
		if r := res; r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		var revList struct {
			Pending []struct {
				Category string `json:"category"`
				Title    string `json:"title"`
			} `json:"pending"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &revList); err != nil || len(revList.Pending) != 1 {
			t.Fatalf("expected 1 pending review item, got %s (%v)", res.Stdout, err)
		}
		if revList.Pending[0].Category != "entity_review" || revList.Pending[0].Title != "prod-db" {
			t.Fatalf("unexpected pending item: %+v", revList.Pending[0])
		}

		// Rule list still has exactly 1 active user_direct rule (no duplicate!).
		res = h.run("", "--json", "rule", "list", "--status", "all")
		if r := res; r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		var ruleList struct {
			Rules []struct {
				Title  string `json:"title"`
				Source string `json:"source"`
			} `json:"rules"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &ruleList); err != nil || len(ruleList.Rules) != 1 {
			t.Fatalf("expected 1 rule (no duplicate), got %s (%v)", res.Stdout, err)
		}
		if ruleList.Rules[0].Title != "no-force-push" || ruleList.Rules[0].Source != "user_direct" {
			t.Fatalf("unexpected rule after digest: %+v", ruleList.Rules[0])
		}
	})
}
