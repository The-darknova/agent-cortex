package cli_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	_ "modernc.org/sqlite"
)

func writePhase3Config(t *testing.T, h *acceptanceHarness, tomlBody string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(h.configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.configPath, []byte(tomlBody), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPhase3BlackBoxAcceptance(t *testing.T) {
	cortexBin := buildCortexBinary(t)

	t.Run("ProvidersDedupRecoveryHintsANSIAndGating", func(t *testing.T) {
		// 1. Gemini provider: test dedup, ANSI stripping, error-to-recovery pairing,
		// user_direct conflict -> entity_review/refinement_review, low-conf -> pending_review,
		// high-conf lesson/entity -> active, and internal review row isolation.
		t.Run("gemini", func(t *testing.T) {
			h := newAcceptanceHarness(t, cortexBin)
			var sawAuthHeader string
			var capturedReq struct {
				Chunks []struct {
					Content  string `json:"content"`
					ExitCode *int   `json:"exit_code"`
				} `json:"chunks"`
				RecoveryHints []struct {
					ErrorExitCode     int `json:"error_exit_code"`
					ErrorTurnIndex    int `json:"error_turn_index"`
					RecoveryTurnIndex int `json:"recovery_turn_index"`
				} `json:"recovery_hints"`
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1beta/models/gemini-2.5-flash:generateContent" {
					http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
					return
				}
				sawAuthHeader = r.Header.Get("x-goog-api-key")
				body, _ := io.ReadAll(r.Body)
				var env struct {
					Contents []struct {
						Parts []struct {
							Text string `json:"text"`
						} `json:"parts"`
					} `json:"contents"`
				}
				if err := json.Unmarshal(body, &env); err == nil && len(env.Contents) > 0 && len(env.Contents[0].Parts) > 0 {
					prompt := env.Contents[0].Parts[0].Text
					if idx := strings.Index(prompt, "\n\nINPUT:\n"); idx >= 0 {
						_ = json.Unmarshal([]byte(prompt[idx+len("\n\nINPUT:\n"):]), &capturedReq)
					} else {
						_ = json.Unmarshal([]byte(prompt), &capturedReq)
					}
				}

				respPayload := map[string]any{
					"entities_upsert": []map[string]any{
						{
							"canonical_name": "worker-node",
							"type":           "host",
							"summary":        "Dedicated CI runner",
							"attributes":     map[string]string{"arch": "x86_64"},
							"aliases":        []string{"ci-01"},
							"confidence":     0.95,
						},
						{
							"canonical_name": "jena",
							"type":           "host",
							"summary":        "Conflicting summary",
							"attributes":     map[string]string{"os": "ubuntu"},
							"confidence":     0.95,
						},
					},
					"rules_upsert": []map[string]any{
						{
							"category":   "constraint",
							"title":      "Low confidence MTU rule",
							"content":    "Consider setting MTU 1400 on wireguard",
							"scope":      "net",
							"confidence": 0.55,
						},
					},
					"lessons_learned": []map[string]any{
						{
							"title":      "Set SSH ConnectTimeout=10",
							"content":    "Pass -o ConnectTimeout=10 when reaching remote hosts.",
							"scope":      "ssh",
							"confidence": 0.92,
						},
					},
					"refinements": []map[string]any{
						{
							"target_type":       "rule",
							"target_name_or_id": "deploy-safety",
							"updated_summary":   "Refined user rule content",
							"confidence":        0.95,
						},
					},
				}
				rawJSON, _ := json.Marshal(respPayload)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"candidates": []any{
						map[string]any{
							"content": map[string]any{
								"parts": []any{
									map[string]any{"text": string(rawJSON)},
								},
							},
						},
					},
				})
			}))
			defer srv.Close()

			writePhase3Config(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
worker_provider = "gemini"
worker_model = "gemini-2.5-flash"
worker_api_key_env = "CORTEX_LLM_KEY"
worker_base_url = %q
auto_merge_confidence = 0.85
self_improve = true

[sync]
backend = "none"
auto_sync_on_digest = false
`, h.dataDir, srv.URL))
			if res := h.run("", "init"); res.Code != 0 {
				t.Fatalf("init failed: %s", res.Stderr)
			}

			// Seed user_direct entity and rule to test conflict -> pending_review gating.
			if res := h.run("", "entity", "set", "jena", "--type", "host", "--summary", "Arch workstation", "--attr", "os=arch"); res.Code != 0 {
				t.Fatalf("entity set jena failed: %s", res.Stderr)
			}
			if res := h.run("", "remember", "Always take snapshot before deploy", "--type", "constraint", "--name", "deploy-safety"); res.Code != 0 {
				t.Fatalf("remember rule failed: %s", res.Stderr)
			}

			// Ingest 4 chunks: 2 identical duplicates + 1 ANSI-noisy exit_code=255 error + 1 exit_code=0 recovery.
			jsonlPath := filepath.Join(t.TempDir(), "gemini-turns.jsonl")
			turns := []map[string]any{
				{"role": "user", "content": "duplicate staging line"},
				{"role": "user", "content": "duplicate staging line"},
				{"role": "tool", "tool_name": "ssh", "exit_code": 255, "content": "\x1b[31mERROR:\x1b[0m   ssh   timed out"},
				{"role": "tool", "tool_name": "ssh", "exit_code": 0, "content": "ssh -o ConnectTimeout=10 succeeded"},
			}
			var lines []string
			for _, turn := range turns {
				b, _ := json.Marshal(turn)
				lines = append(lines, string(b))
			}
			if err := os.WriteFile(jsonlPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			if res := h.run("", "ingest", "--harness", "claude-code", "--session", "s-gem", "--allow-duplicates", "--file", jsonlPath); res.Code != 0 {
				t.Fatalf("ingest failed: %s", res.Stderr)
			}

			env := []string{"CORTEX_LLM_KEY=gem-secret-token"}
			res := h.runWith("", env, "", "--json", "digest", "--now")
			if res.Code != 0 {
				t.Fatalf("digest failed (code=%d): stdout=%s stderr=%s", res.Code, res.Stdout, res.Stderr)
			}
			if sawAuthHeader != "gem-secret-token" {
				t.Fatalf("gemini x-goog-api-key = %q, want gem-secret-token", sawAuthHeader)
			}

			var digestOut struct {
				BatchSize     int `json:"batch_size"`
				UniqueChunks  int `json:"unique_chunks"`
				Deduplicated  int `json:"deduplicated"`
				RecoveryHints int `json:"recovery_hints"`
				EntitiesMerged int `json:"entities_merged"`
				LessonsMerged int `json:"lessons_merged"`
				PendingQueued int `json:"pending_queued"`
			}
			if err := json.Unmarshal([]byte(res.Stdout), &digestOut); err != nil {
				t.Fatal(err)
			}
			if digestOut.BatchSize != 4 || digestOut.UniqueChunks != 3 || digestOut.Deduplicated != 1 || digestOut.RecoveryHints != 1 {
				t.Fatalf("unexpected Stage 1 stats: %+v", digestOut)
			}
			if digestOut.EntitiesMerged != 1 || digestOut.LessonsMerged != 1 || digestOut.PendingQueued != 3 {
				t.Fatalf("unexpected Stage 3 merge/queue counts: %+v", digestOut)
			}

			// Verify WorkerClient received deduplicated chunks with ANSI stripped and RecoveryHint attached.
			if len(capturedReq.Chunks) != 3 {
				t.Fatalf("worker received %d chunks, want 3 deduplicated", len(capturedReq.Chunks))
			}
			if strings.Contains(capturedReq.Chunks[1].Content, "\x1b[") || capturedReq.Chunks[1].Content != "ERROR: ssh timed out" {
				t.Fatalf("expected ANSI stripped & whitespace collapsed, got %q", capturedReq.Chunks[1].Content)
			}
			if len(capturedReq.RecoveryHints) != 1 || capturedReq.RecoveryHints[0].ErrorExitCode != 255 || capturedReq.RecoveryHints[0].RecoveryTurnIndex != 4 {
				t.Fatalf("unexpected recovery hints: %+v", capturedReq.RecoveryHints)
			}

			// Verify active promoted items work via CLI, user_direct was NOT overwritten,
			// and internal entity_review / refinement_review rows are hidden from rule list & recall.
			if r := h.run("", "entity", "get", "ci-01"); r.Code != 0 || !strings.Contains(r.Stdout, "name=worker-node") {
				t.Fatalf("promoted entity alias lookup failed: code=%d out=%q err=%q", r.Code, r.Stdout, r.Stderr)
			}
			if r := h.run("", "--json", "entity", "get", "jena"); r.Code != 0 || !strings.Contains(r.Stdout, `"os":"arch"`) {
				t.Fatalf("user_direct entity jena should remain os=arch: %s", r.Stdout)
			}
			if r := h.run("", "rule", "list", "--status", "all"); r.Code != 0 {
				t.Fatalf("rule list failed: %s", r.Stderr)
			} else {
				if !strings.Contains(r.Stdout, "Set SSH ConnectTimeout=10") {
					t.Fatalf("missing promoted lesson in rule list:\n%s", r.Stdout)
				}
				if strings.Contains(r.Stdout, "entity_review") || strings.Contains(r.Stdout, "refinement_review") {
					t.Fatalf("internal review category leaked into rule list:\n%s", r.Stdout)
				}
			}
			if r := h.run("", "recall", "Conflicting summary"); r.Code != 0 || strings.Contains(r.Stdout, "entity_review") {
				t.Fatalf("entity_review leaked into recall: code=%d out=%q", r.Code, r.Stdout)
			}
			if r := h.run("", "recall", "Refined user rule content"); r.Code != 0 || strings.Contains(r.Stdout, "Refined user rule content") {
				t.Fatalf("refinement_review leaked into recall: code=%d out=%q", r.Code, r.Stdout)
			}
		})

		// 2. OpenAI and Ollama providers with markdown-fenced JSON response support.
		for _, provider := range []struct {
			name     string
			path     string
			model    string
			wantAuth string
		}{
			{name: "openai", path: "/v1/chat/completions", model: "gpt-4o-mini", wantAuth: "Bearer openai-tok"},
			{name: "ollama", path: "/api/chat", model: "llama3.2", wantAuth: ""},
		} {
			t.Run(provider.name, func(t *testing.T) {
				h := newAcceptanceHarness(t, cortexBin)
				var gotAuth, gotPath string

				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotPath = r.URL.Path
					gotAuth = r.Header.Get("Authorization")
					resp := map[string]any{
						"entities_upsert": []any{},
						"rules_upsert": []map[string]any{
							{
								"category":   "playbook",
								"title":      provider.name + "-playbook",
								"content":    "Consolidated via " + provider.name,
								"scope":      "global",
								"confidence": 0.90,
							},
						},
						"lessons_learned": []any{},
						"refinements":     []any{},
					}
					raw, _ := json.Marshal(resp)
					fenced := "```json\n" + string(raw) + "\n```"
					if provider.name == "openai" {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"choices": []any{map[string]any{"message": map[string]any{"content": fenced}}},
						})
					} else {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"message": map[string]any{"content": string(raw)},
						})
					}
				}))
				defer srv.Close()

				writePhase3Config(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
worker_provider = %q
worker_model = %q
worker_api_key_env = "CORTEX_LLM_KEY"
worker_base_url = %q
auto_merge_confidence = 0.85

[sync]
backend = "none"
auto_sync_on_digest = false
`, h.dataDir, provider.name, provider.model, srv.URL))
				if res := h.run("", "init"); res.Code != 0 {
					t.Fatalf("init failed: %s", res.Stderr)
				}
				if res := h.run("turn for "+provider.name, "ingest", "--harness", "codex", "--session", "s-"+provider.name, "--stdin"); res.Code != 0 {
					t.Fatalf("ingest failed: %s", res.Stderr)
				}

				res := h.runWith("", []string{"CORTEX_LLM_KEY=openai-tok"}, "", "digest", "--now")
				if res.Code != 0 {
					t.Fatalf("%s digest failed (code=%d): %s", provider.name, res.Code, res.Stderr)
				}
				if gotPath != provider.path {
					t.Fatalf("%s path = %q, want %q", provider.name, gotPath, provider.path)
				}
				if provider.wantAuth != "" && gotAuth != provider.wantAuth {
					t.Fatalf("%s Authorization = %q, want %q", provider.name, gotAuth, provider.wantAuth)
				}
				if r := h.run("", "rule", "list"); r.Code != 0 || !strings.Contains(r.Stdout, provider.name+"-playbook") {
					t.Fatalf("%s promoted rule missing: code=%d out=%q err=%q", provider.name, r.Code, r.Stdout, r.Stderr)
				}
			})
		}
	})

	t.Run("DryRunErrorAtomicityEmptyBatchTTLPurgeAndAutoSyncWarning", func(t *testing.T) {
		h := newAcceptanceHarness(t, cortexBin)
		var return500 atomic.Bool
		var hitCount atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hitCount.Add(1)
			if return500.Load() {
				http.Error(w, "upstream failure", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{
					map[string]any{"message": map[string]any{"content": `{"entities_upsert":[],"rules_upsert":[{"category":"general","title":"Healthy rule","content":"Merged after retry","scope":"global","confidence":0.9}],"lessons_learned":[],"refinements":[]}`}},
				},
			})
		}))
		defer srv.Close()

		// Configure auto_sync_on_digest=true with unconfigured ssh_host to verify non-fatal warning + exit 0.
		writePhase3Config(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
staging_ttl_hours = 1
worker_provider = "openai"
worker_model = "gpt-4o-mini"
worker_api_key_env = "CORTEX_LLM_KEY"
worker_base_url = %q
auto_merge_confidence = 0.85

[sync]
backend = "ssh"
ssh_host = ""
auto_sync_on_digest = true
`, h.dataDir, srv.URL))
		if res := h.run("", "init"); res.Code != 0 {
			t.Fatalf("init failed: %s", res.Stderr)
		}

		// Ingest 1 fresh chunk and 1 expired chunk (backdated > 1 hour ago in staging.db).
		if res := h.run("fresh unprocessed chunk", "ingest", "--harness", "claude-code", "--session", "s-atom", "--stdin"); res.Code != 0 {
			t.Fatalf("ingest fresh failed: %s", res.Stderr)
		}
		if res := h.run("expired_sentinel_token old chunk", "ingest", "--harness", "claude-code", "--session", "s-old", "--stdin"); res.Code != 0 {
			t.Fatalf("ingest old failed: %s", res.Stderr)
		}

		stagingDB, err := sql.Open("sqlite", "file:"+filepath.Join(h.dataDir, "staging.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = stagingDB.Close() }()
		if _, err := stagingDB.Exec(`UPDATE chunks SET created_at = '2020-01-01T00:00:00.000000Z' WHERE session_id = 's-old'`); err != nil {
			t.Fatal(err)
		}

		env := []string{"CORTEX_LLM_KEY=test-key"}

		// 1. --dry-run leaves staging processed=0 and cortex.db empty.
		res := h.runWith("", env, "", "--json", "digest", "--dry-run")
		if res.Code != 0 {
			t.Fatalf("dry-run failed: %s", res.Stderr)
		}
		var unprocessed int
		if err := stagingDB.QueryRow(`SELECT COUNT(*) FROM chunks WHERE processed = 0`).Scan(&unprocessed); err != nil || unprocessed != 2 {
			t.Fatalf("dry-run should keep 2 unprocessed chunks, got %d (err=%v)", unprocessed, err)
		}
		if r := h.run("", "rule", "list"); r.Code != 0 || strings.TrimSpace(r.Stdout) != "none" {
			t.Fatalf("dry-run mutated cortex.db rules: %q", r.Stdout)
		}

		// 2. Stage 2 HTTP 500 aborts BEFORE Stage 4: processed stays 0 and expired chunk is NOT purged.
		return500.Store(true)
		res = h.runWith("", env, "", "digest", "--now")
		if res.Code != 1 {
			t.Fatalf("expected exit 1 on Stage 2 HTTP 500, got %d (stdout=%q stderr=%q)", res.Code, res.Stdout, res.Stderr)
		}
		if err := stagingDB.QueryRow(`SELECT COUNT(*) FROM chunks WHERE processed = 0`).Scan(&unprocessed); err != nil || unprocessed != 2 {
			t.Fatalf("HTTP 500 error should keep 2 unprocessed chunks, got %d (err=%v)", unprocessed, err)
		}

		// 3. Recovery run succeeds, purges expired chunk from chunks & chunks_fts,
		// and emits non-fatal auto-sync warning on stderr with exit 0.
		return500.Store(false)
		res = h.runWith("", env, "", "--json", "digest", "--now")
		if res.Code != 0 {
			t.Fatalf("digest recovery failed (code=%d): %s", res.Code, res.Stderr)
		}
		if !strings.Contains(res.Stderr, "warning:") || !strings.Contains(res.Stderr, "auto-sync") {
			t.Fatalf("expected non-fatal auto-sync warning on stderr, got %q", res.Stderr)
		}
		var digestRes struct {
			PurgedExpired int  `json:"purged_expired"`
			AutoSynced    bool `json:"auto_synced"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &digestRes); err != nil || digestRes.PurgedExpired != 1 || digestRes.AutoSynced {
			t.Fatalf("unexpected digest recovery JSON: %s (%v)", res.Stdout, err)
		}
		if r := h.run("", "log", "search", "expired_sentinel_token"); r.Code != 0 || strings.TrimSpace(r.Stdout) != "none" {
			t.Fatalf("expired chunk still searchable in chunks_fts: code=%d out=%q", r.Code, r.Stdout)
		}

		// 4. Empty batch (0 unprocessed chunks) skips WorkerClient HTTP calls while still purging expired chunks.
		if _, err := stagingDB.Exec(`UPDATE chunks SET created_at = '2020-01-01T00:00:00.000000Z' WHERE session_id = 's-atom'`); err != nil {
			t.Fatal(err)
		}
		hitsBefore := hitCount.Load()
		res = h.runWith("", env, "", "--json", "digest", "--now")
		if res.Code != 0 {
			t.Fatalf("empty batch digest failed: %s", res.Stderr)
		}
		if hitCount.Load() != hitsBefore {
			t.Fatalf("empty batch should skip WorkerClient HTTP calls (hits before=%d after=%d)", hitsBefore, hitCount.Load())
		}
		if err := json.Unmarshal([]byte(res.Stdout), &digestRes); err != nil || digestRes.PurgedExpired != 1 {
			t.Fatalf("empty batch should purge expired chunk, got %s (%v)", res.Stdout, err)
		}
	})

	t.Run("ReviewNonInteractiveAndInteractiveAllKinds", func(t *testing.T) {
		h := newAcceptanceHarness(t, cortexBin)

		// Serve 6 pending_review items across entity_review, refinement_review, and rule categories.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			resp := map[string]any{
				"entities_upsert": []map[string]any{
					{
						"canonical_name": "edge-gw",
						"type":           "router",
						"summary":        "Approved edge gateway",
						"aliases":        []string{"gw01"},
						"confidence":     0.40,
					},
				},
				"rules_upsert": []map[string]any{
					{
						"category":   "constraint",
						"title":      "Reject rule",
						"content":    "Should be rejected",
						"scope":      "global",
						"confidence": 0.40,
					},
					{
						"category":   "preference",
						"title":      "Interactive approve rule",
						"content":    "Approved interactively",
						"scope":      "global",
						"confidence": 0.40,
					},
					{
						"category":   "playbook",
						"title":      "Interactive edit rule",
						"content":    "Original interactive playbook",
						"scope":      "global",
						"confidence": 0.40,
					},
					{
						"category":   "general",
						"title":      "Interactive reject rule",
						"content":    "Rejected interactively",
						"scope":      "global",
						"confidence": 0.40,
					},
					{
						"category":   "general",
						"title":      "Leftover skipped rule",
						"content":    "Left pending after quit",
						"scope":      "global",
						"confidence": 0.40,
					},
				},
				"lessons_learned": []any{},
				"refinements": []map[string]any{
					{
						"target_type":       "entity",
						"target_name_or_id": "core-nas",
						"updated_summary":   "Unedited refinement summary",
						"confidence":        0.40,
					},
				},
			}
			raw, _ := json.Marshal(resp)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{"content": string(raw)}}},
			})
		}))
		defer srv.Close()

		writePhase3Config(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
worker_provider = "openai"
worker_model = "gpt-4o-mini"
worker_api_key_env = "CORTEX_LLM_KEY"
worker_base_url = %q
auto_merge_confidence = 0.85

[sync]
backend = "none"
auto_sync_on_digest = false
`, h.dataDir, srv.URL))
		if res := h.run("", "init"); res.Code != 0 {
			t.Fatalf("init failed: %s", res.Stderr)
		}
		if res := h.run("", "entity", "set", "core-nas", "--type", "storage", "--summary", "Initial NAS"); res.Code != 0 {
			t.Fatalf("entity set core-nas failed: %s", res.Stderr)
		}
		if res := h.run("seed turn for review test", "ingest", "--harness", "claude-code", "--session", "s-rev", "--stdin"); res.Code != 0 {
			t.Fatalf("ingest failed: %s", res.Stderr)
		}
		if res := h.runWith("", []string{"CORTEX_LLM_KEY=k"}, "", "digest", "--now"); res.Code != 0 {
			t.Fatalf("digest failed: %s", res.Stderr)
		}

		// List all 7 pending items.
		res := h.run("", "--json", "review", "--list")
		if res.Code != 0 {
			t.Fatalf("review --list failed: %s", res.Stderr)
		}
		var listResp struct {
			Pending []struct {
				ID       string `json:"id"`
				Category string `json:"category"`
				Title    string `json:"title"`
			} `json:"pending"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &listResp); err != nil || len(listResp.Pending) != 7 {
			t.Fatalf("expected 7 pending items, got %s (err=%v)", res.Stdout, err)
		}

		byTitle := make(map[string]string)
		for _, it := range listResp.Pending {
			byTitle[it.Title] = it.ID
		}

		// Non-interactive --approve entity_review, --edit refinement_review, --reject rule.
		if r := h.run("", "review", "--approve", byTitle["edge-gw"]); r.Code != 0 {
			t.Fatalf("review --approve entity_review failed: %s", r.Stderr)
		}
		if r := h.run("", "entity", "get", "gw01"); r.Code != 0 || !strings.Contains(r.Stdout, "name=edge-gw") {
			t.Fatalf("approved entity_review missing via alias gw01: code=%d out=%q", r.Code, r.Stdout)
		}

		if r := h.run("", "review", "--edit", byTitle["entity:core-nas"], "--content", "Edited NAS cluster summary"); r.Code != 0 {
			t.Fatalf("review --edit refinement_review failed: %s", r.Stderr)
		}
		if r := h.run("", "recall", "Edited NAS cluster summary"); r.Code != 0 || !strings.Contains(r.Stdout, "core-nas") {
			t.Fatalf("edited refinement_review missing from recall: code=%d out=%q", r.Code, r.Stdout)
		}

		if r := h.run("", "review", "--reject", byTitle["Reject rule"]); r.Code != 0 {
			t.Fatalf("review --reject failed: %s", r.Stderr)
		}
		if r := h.run("", "recall", "Should be rejected"); r.Code != 0 || strings.Contains(r.Stdout, "Reject rule") {
			t.Fatalf("rejected rule should stay hidden from recall: %q", r.Stdout)
		}

		// Interactive review for remaining 4 items: approve 1, edit 1, reject 1, quit on 4th.
		stdinScript := "a\ne\nEdited interactive playbook content\nr\nq\n"
		res = h.run(stdinScript, "review")
		if res.Code != 0 {
			t.Fatalf("interactive review failed (code=%d): %s", res.Code, res.Stderr)
		}
		if !strings.Contains(res.Stdout, "pending=4 approved=1 edited=1 rejected=1 skipped=0") {
			t.Fatalf("unexpected interactive review output:\n%s", res.Stdout)
		}

		// Verify outcomes in rule list & recall.
		if r := h.run("", "rule", "list", "--status", "active"); r.Code != 0 {
			t.Fatal(r.Stderr)
		} else {
			if !strings.Contains(r.Stdout, "Approved interactively") || !strings.Contains(r.Stdout, "Edited interactive playbook content") {
				t.Fatalf("approved/edited interactive rules missing:\n%s", r.Stdout)
			}
			if strings.Contains(r.Stdout, "Rejected interactively") || strings.Contains(r.Stdout, "Left pending after quit") {
				t.Fatalf("rejected or quit-skipped rule unexpectedly active:\n%s", r.Stdout)
			}
		}

		// Exactly 1 pending item should remain.
		if r := h.run("", "--json", "review", "--list"); r.Code != 0 {
			t.Fatal(r.Stderr)
		} else {
			_ = json.Unmarshal([]byte(r.Stdout), &listResp)
			if len(listResp.Pending) != 1 || listResp.Pending[0].Title != "Leftover skipped rule" {
				t.Fatalf("expected 1 leftover pending item, got %s", r.Stdout)
			}
		}
	})

	t.Run("ScheduleInstallStatusUninstallSystemdAndCron", func(t *testing.T) {
		for _, mode := range []string{"systemd", "cron"} {
			t.Run(mode, func(t *testing.T) {
				h := newAcceptanceHarness(t, cortexBin)
				mockBinDir := t.TempDir()
				stateDir := t.TempDir()
				cronFile := filepath.Join(stateDir, "crontab.txt")
				unitEnabledFile := filepath.Join(stateDir, "systemd_enabled")

				// Pre-seed an unrelated cron line to ensure uninstall preserves user crontab entries.
				if err := os.WriteFile(cronFile, []byte("0 2 * * * /usr/local/bin/backup.sh\n"), 0o600); err != nil {
					t.Fatal(err)
				}

				// Mock systemctl: succeeds with "running" in systemd mode, fails in cron mode.
				systemctlScript := fmt.Sprintf(`#!/bin/sh
STATE_FILE=%q
case "$*" in
  *"is-system-running"*)
    if [ %q = "systemd" ]; then
      echo "running"
      exit 0
    fi
    echo "offline"
    exit 1
    ;;
  *"daemon-reload"*)
    exit 0
    ;;
  *"enable --now cortex-digest.timer"*)
    touch "$STATE_FILE"
    exit 0
    ;;
  *"disable --now cortex-digest.timer"*)
    rm -f "$STATE_FILE"
    exit 0
    ;;
  *"is-active cortex-digest.timer"*)
    if [ -f "$STATE_FILE" ]; then
      echo "active"
      exit 0
    fi
    echo "inactive"
    exit 3
    ;;
esac
exit 0
`, unitEnabledFile, mode)

				crontabScript := fmt.Sprintf(`#!/bin/sh
CRON_FILE=%q
if [ "$1" = "-l" ]; then
  if [ ! -f "$CRON_FILE" ]; then
    echo "no crontab for test" >&2
    exit 1
  fi
  cat "$CRON_FILE"
  exit 0
fi
if [ "$1" = "-" ]; then
  cat > "$CRON_FILE"
  exit 0
fi
exit 1
`, cronFile)

				if err := os.WriteFile(filepath.Join(mockBinDir, "systemctl"), []byte(systemctlScript), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(mockBinDir, "crontab"), []byte(crontabScript), 0o755); err != nil {
					t.Fatal(err)
				}

				writePhase3Config(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
schedule = "0 */6 * * *"
scheduler_backend = "auto"

[sync]
backend = "none"
`, h.dataDir))
				if res := h.run("", "init"); res.Code != 0 {
					t.Fatalf("init failed: %s", res.Stderr)
				}

				env := []string{"PATH=" + mockBinDir + ":" + os.Getenv("PATH")}

				// Install
				res := h.runWith("", env, "", "--json", "schedule", "install")
				if res.Code != 0 {
					t.Fatalf("schedule install (%s) failed (code=%d): %s", mode, res.Code, res.Stderr)
				}
				var instOut struct {
					Status   string `json:"status"`
					Backend  string `json:"backend"`
					Schedule string `json:"schedule"`
				}
				if err := json.Unmarshal([]byte(res.Stdout), &instOut); err != nil || instOut.Status != "installed" || instOut.Backend != mode {
					t.Fatalf("unexpected install output (%s): %s (%v)", mode, res.Stdout, err)
				}

				// Status installed=true, active=true
				res = h.runWith("", env, "", "--json", "schedule", "status")
				if res.Code != 0 {
					t.Fatalf("schedule status (%s) failed: %s", mode, res.Stderr)
				}
				var stOut struct {
					Backend   string `json:"backend"`
					Installed bool   `json:"installed"`
					Active    bool   `json:"active"`
				}
				if err := json.Unmarshal([]byte(res.Stdout), &stOut); err != nil || stOut.Backend != mode || !stOut.Installed || !stOut.Active {
					t.Fatalf("unexpected status after install (%s): %s (%v)", mode, res.Stdout, err)
				}

				if mode == "systemd" {
					timerPath := filepath.Join(h.homeDir, ".config", "systemd", "user", "cortex-digest.timer")
					if _, err := os.Stat(timerPath); err != nil {
						t.Fatalf("expected systemd timer unit at %s: %v", timerPath, err)
					}
				} else {
					rawCron, err := os.ReadFile(cronFile)
					if err != nil || !strings.Contains(string(rawCron), "# agent-cortex-digest") || !strings.Contains(string(rawCron), "backup.sh") {
						t.Fatalf("unexpected mock crontab after install: %q (%v)", string(rawCron), err)
					}
				}

				// Uninstall
				res = h.runWith("", env, "", "--json", "schedule", "uninstall")
				if res.Code != 0 {
					t.Fatalf("schedule uninstall (%s) failed: %s", mode, res.Stderr)
				}
				res = h.runWith("", env, "", "--json", "schedule", "status")
				if res.Code != 0 {
					t.Fatalf("schedule status after uninstall (%s) failed: %s", mode, res.Stderr)
				}
				if err := json.Unmarshal([]byte(res.Stdout), &stOut); err != nil || stOut.Installed || stOut.Active {
					t.Fatalf("expected installed=false active=false after uninstall (%s): %s (%v)", mode, res.Stdout, err)
				}

				if mode == "cron" {
					rawCron, err := os.ReadFile(cronFile)
					if err != nil || strings.Contains(string(rawCron), "# agent-cortex-digest") || !strings.Contains(string(rawCron), "backup.sh") {
						t.Fatalf("crontab uninstall should remove cortex entry and preserve backup.sh: %q (%v)", string(rawCron), err)
					}
				}
			})
		}
	})
}
