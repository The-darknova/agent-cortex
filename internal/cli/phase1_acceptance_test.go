package cli_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

type cliResult struct {
	Code   int
	Stdout string
	Stderr string
}

type acceptanceHarness struct {
	t          *testing.T
	binPath    string
	homeDir    string
	xdgConfig  string
	configPath string
	dataDir    string
}

func buildCortexBinary(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "cortex")
	cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/cortex")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("failed to build ./cmd/cortex binary: %v\n%s", err, string(out))
	}
	return binPath
}

func newAcceptanceHarness(t *testing.T, binPath string) *acceptanceHarness {
	t.Helper()
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	xdgConfig := filepath.Join(root, "xdg-config")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(xdgConfig, 0o700); err != nil {
		t.Fatal(err)
	}
	return &acceptanceHarness{
		t:          t,
		binPath:    binPath,
		homeDir:    homeDir,
		xdgConfig:  xdgConfig,
		configPath: filepath.Join(xdgConfig, "cortex", "config.toml"),
		dataDir:    filepath.Join(homeDir, ".local", "share", "cortex"),
	}
}

func (h *acceptanceHarness) run(stdin string, args ...string) cliResult {
	h.t.Helper()
	cmd := exec.Command(h.binPath, args...)
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HOME=") ||
			strings.HasPrefix(kv, "XDG_CONFIG_HOME=") ||
			strings.HasPrefix(kv, "CORTEX_CONFIG=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+h.homeDir,
		"XDG_CONFIG_HOME="+h.xdgConfig,
	)
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			h.t.Fatalf("exec %v failed unexpectedly: %v", args, err)
		}
	}
	return cliResult{
		Code:   code,
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
}

func assertPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	got := info.Mode().Perm()
	if got != want {
		t.Fatalf("permissions for %s = %04o, want %04o", path, got, want)
	}
}

func TestPhase1BlackBoxAcceptance(t *testing.T) {
	binPath := buildCortexBinary(t)

	t.Run("InitConfigPermissionsAndPragmas", func(t *testing.T) {
		h := newAcceptanceHarness(t, binPath)

		res := h.run("", "init")
		if res.Code != 0 {
			t.Fatalf("cortex init failed (code=%d): stderr=%s", res.Code, res.Stderr)
		}
		if !strings.Contains(res.Stdout, "status=ok") {
			t.Fatalf("unexpected cortex init compact output: %q", res.Stdout)
		}

		// Verify strict 0700 directory and 0600 file permissions.
		assertPerm(t, filepath.Dir(h.configPath), 0o700)
		assertPerm(t, h.configPath, 0o600)
		assertPerm(t, h.dataDir, 0o700)
		assertPerm(t, filepath.Join(h.dataDir, "device_id"), 0o600)
		assertPerm(t, filepath.Join(h.dataDir, "cortex.db"), 0o600)
		assertPerm(t, filepath.Join(h.dataDir, "staging.db"), 0o600)

		// Verify WAL journal mode persisted in both SQLite databases without passing journal_mode in reader DSN,
		// and verify foreign_keys pragma works when opened with cortex DSN parameters.
		for _, dbName := range []string{"cortex.db", "staging.db"} {
			dbPath := filepath.Join(h.dataDir, dbName)
			db, err := sql.Open("sqlite", "file:"+dbPath)
			if err != nil {
				t.Fatalf("open %s: %v", dbName, err)
			}
			var journalMode string
			if err := db.QueryRow("PRAGMA journal_mode;").Scan(&journalMode); err != nil {
				_ = db.Close()
				t.Fatalf("pragma journal_mode on %s: %v", dbName, err)
			}
			_ = db.Close()
			if strings.ToLower(journalMode) != "wal" {
				t.Fatalf("%s journal_mode = %q, want wal", dbName, journalMode)
			}

			// Verify connection with cortex's mandatory DSN pragmas enables foreign_keys=ON.
			dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)", dbPath)
			dbPragma, err := sql.Open("sqlite", dsn)
			if err != nil {
				t.Fatalf("open %s with pragmas: %v", dbName, err)
			}
			var fk int
			if err := dbPragma.QueryRow("PRAGMA foreign_keys;").Scan(&fk); err != nil {
				_ = dbPragma.Close()
				t.Fatalf("pragma foreign_keys on %s: %v", dbName, err)
			}
			_ = dbPragma.Close()
			if fk != 1 {
				t.Fatalf("%s PRAGMA foreign_keys = %d, want 1", dbName, fk)
			}
		}

		// Verify FK enforcement in cortex.db (inserting entity_alias for nonexistent entity fails).
		cortexDB, err := sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=foreign_keys(ON)", filepath.Join(h.dataDir, "cortex.db")))
		if err != nil {
			t.Fatal(err)
		}
		_, fkErr := cortexDB.Exec(`INSERT INTO entity_aliases(alias, entity_id, updated_at, device_id) VALUES('orphan', 'missing-id', '2026-01-01T00:00:00.000000Z', 'dev1')`)
		_ = cortexDB.Close()
		if fkErr == nil {
			t.Fatalf("expected foreign key constraint error for orphan entity_alias insert")
		}

		// Verify cortex config show (compact & json) and cortex config validate.
		res = h.run("", "config", "show")
		if res.Code != 0 || !strings.Contains(res.Stdout, "core.output_default=compact") {
			t.Fatalf("config show compact failed (code=%d): out=%q err=%q", res.Code, res.Stdout, res.Stderr)
		}
		res = h.run("", "--json", "config", "show")
		if res.Code != 0 {
			t.Fatalf("config show --json failed (code=%d): err=%q", res.Code, res.Stderr)
		}
		var cfgShow map[string]any
		if err := json.Unmarshal([]byte(res.Stdout), &cfgShow); err != nil {
			t.Fatalf("config show --json invalid JSON: %v\n%s", err, res.Stdout)
		}
		if cfgShow["config_path"] != h.configPath {
			t.Fatalf("config_path = %v, want %s", cfgShow["config_path"], h.configPath)
		}

		res = h.run("", "config", "validate")
		if res.Code != 0 || !strings.Contains(res.Stdout, "status=ok") {
			t.Fatalf("config validate failed (code=%d): out=%q err=%q", res.Code, res.Stdout, res.Stderr)
		}

		// Verify --config flag override with separate temp config & data_dir.
		altDir := t.TempDir()
		altCfg := filepath.Join(altDir, "custom.toml")
		altData := filepath.Join(altDir, "custom-data")
		if err := os.WriteFile(altCfg, []byte(fmt.Sprintf("[core]\ndata_dir = %q\noutput_default = \"compact\"\n", altData)), 0o600); err != nil {
			t.Fatal(err)
		}
		res = h.run("", "--config", altCfg, "init")
		if res.Code != 0 {
			t.Fatalf("init with --config failed (code=%d): %s", res.Code, res.Stderr)
		}
		assertPerm(t, altData, 0o700)
		assertPerm(t, filepath.Join(altData, "cortex.db"), 0o600)
		res = h.run("", "--config", altCfg, "config", "validate")
		if res.Code != 0 {
			t.Fatalf("config validate with --config failed: %s", res.Stderr)
		}

		// Invalid config fails validation with exit 2.
		badCfg := filepath.Join(altDir, "bad.toml")
		if err := os.WriteFile(badCfg, []byte("[core]\noutput_default = \"yaml\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res = h.run("", "--config", badCfg, "config", "validate")
		if res.Code != 2 {
			t.Fatalf("expected exit 2 for invalid config, got %d (stderr=%s)", res.Code, res.Stderr)
		}
	})

	t.Run("EntitiesAliasesRecallRememberAndRules", func(t *testing.T) {
		h := newAcceptanceHarness(t, binPath)
		if res := h.run("", "init"); res.Code != 0 {
			t.Fatalf("init failed: %s", res.Stderr)
		}

		// Store entity jena with alias 10.45.0.21.
		res := h.run("", "entity", "set", "jena",
			"--type", "host",
			"--summary", "Homelab GPU workstation",
			"--attr", "os=arch",
			"--attr", "gpu=rtx4090",
			"--alias", "10.45.0.21",
		)
		if res.Code != 0 {
			t.Fatalf("entity set failed (code=%d): %s", res.Code, res.Stderr)
		}

		// Resolve via alias in --compact mode.
		res = h.run("", "--compact", "entity", "get", "10.45.0.21")
		if res.Code != 0 {
			t.Fatalf("entity get --compact failed (code=%d): %s", res.Code, res.Stderr)
		}
		for _, want := range []string{"name=jena", "type=host", "aliases=10.45.0.21", "os=arch", "gpu=rtx4090"} {
			if !strings.Contains(res.Stdout, want) {
				t.Fatalf("entity get --compact output missing %q:\n%s", want, res.Stdout)
			}
		}

		// Resolve via alias in --json mode.
		res = h.run("", "--json", "entity", "get", "10.45.0.21")
		if res.Code != 0 {
			t.Fatalf("entity get --json failed (code=%d): %s", res.Code, res.Stderr)
		}
		var detail struct {
			Entity struct {
				CanonicalName string            `json:"canonical_name"`
				Type          string            `json:"type"`
				Summary       string            `json:"summary"`
				Attributes    map[string]string `json:"attributes"`
			} `json:"entity"`
			Aliases []string `json:"aliases"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &detail); err != nil {
			t.Fatalf("invalid entity get JSON: %v\n%s", err, res.Stdout)
		}
		if detail.Entity.CanonicalName != "jena" || detail.Entity.Attributes["gpu"] != "rtx4090" || len(detail.Aliases) != 1 || detail.Aliases[0] != "10.45.0.21" {
			t.Fatalf("unexpected entity detail: %+v", detail)
		}

		// Recall via alias "10.45.0.21".
		res = h.run("", "--json", "recall", "10.45.0.21")
		if res.Code != 0 {
			t.Fatalf("recall 10.45.0.21 failed (code=%d): %s", res.Code, res.Stderr)
		}
		var recallResp struct {
			Results []struct {
				RecordType string  `json:"record_type"`
				Title      string  `json:"title"`
				Score      float64 `json:"score"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &recallResp); err != nil {
			t.Fatalf("invalid recall JSON: %v\n%s", err, res.Stdout)
		}
		if len(recallResp.Results) == 0 || recallResp.Results[0].Title != "jena" || recallResp.Results[0].Score != 1000.0 {
			t.Fatalf("expected boosted exact alias match for jena, got %+v", recallResp.Results)
		}

		// Remember entity and rules.
		res = h.run("", "remember", "Primary homelab NAS server", "--type", "entity", "--name", "synology", "--attr", "role=storage")
		if res.Code != 0 {
			t.Fatalf("remember --type entity failed (code=%d): %s", res.Code, res.Stderr)
		}
		res = h.run("", "remember", "Always verify disk health before upgrades", "--type", "constraint", "--scope", "infra", "--name", "disk-health-check")
		if res.Code != 0 {
			t.Fatalf("remember --type constraint failed (code=%d): %s", res.Code, res.Stderr)
		}

		// Entity list includes both jena and synology; entity delete removes jena.
		res = h.run("", "--json", "entity", "list")
		if res.Code != 0 {
			t.Fatalf("entity list failed: %s", res.Stderr)
		}
		var entList struct {
			Entities []struct {
				CanonicalName string `json:"canonical_name"`
			} `json:"entities"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &entList); err != nil || len(entList.Entities) != 2 {
			t.Fatalf("expected 2 entities in list, got %s (err=%v)", res.Stdout, err)
		}

		res = h.run("", "entity", "delete", "jena")
		if res.Code != 0 {
			t.Fatalf("entity delete jena failed: %s", res.Stderr)
		}
		res = h.run("", "entity", "get", "10.45.0.21")
		if res.Code != 1 {
			t.Fatalf("expected exit 1 after deleting jena, got %d", res.Code)
		}

		// Rule add, list, and delete.
		res = h.run("", "--json", "rule", "add", "Use pkexec instead of sudo in non-interactive scripts", "--category", "constraint", "--title", "use-pkexec", "--scope", "global")
		if res.Code != 0 {
			t.Fatalf("rule add failed (code=%d): %s", res.Code, res.Stderr)
		}
		var addedRule struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &addedRule); err != nil || addedRule.ID == "" {
			t.Fatalf("unexpected rule add JSON: %s (%v)", res.Stdout, err)
		}

		res = h.run("", "--json", "rule", "list", "--scope", "global", "--status", "active")
		if res.Code != 0 {
			t.Fatalf("rule list failed: %s", res.Stderr)
		}
		var ruleList struct {
			Rules []struct {
				ID    string `json:"id"`
				Title string `json:"title"`
			} `json:"rules"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &ruleList); err != nil || len(ruleList.Rules) != 1 || ruleList.Rules[0].ID != addedRule.ID {
			t.Fatalf("unexpected rule list --scope global: %s (err=%v)", res.Stdout, err)
		}

		res = h.run("", "rule", "delete", addedRule.ID)
		if res.Code != 0 {
			t.Fatalf("rule delete failed: %s", res.Stderr)
		}
		res = h.run("", "--json", "rule", "list", "--scope", "global", "--status", "active")
		if res.Code != 0 {
			t.Fatalf("rule list after delete failed: %s", res.Stderr)
		}
		if err := json.Unmarshal([]byte(res.Stdout), &ruleList); err != nil || len(ruleList.Rules) != 0 {
			t.Fatalf("expected 0 global rules after delete, got %s", res.Stdout)
		}
	})

	t.Run("Ingest20TurnsSnippetSearchAndExactWindowSlices", func(t *testing.T) {
		h := newAcceptanceHarness(t, binPath)
		if res := h.run("", "init"); res.Code != 0 {
			t.Fatalf("init failed: %s", res.Stderr)
		}

		// Build 19-turn JSONL file (turns 1..19), plus 1 plain-text stdin turn (turn 20)
		// to exercise both --file JSONL and --stdin plain text across 20 turns in the same session.
		jsonlPath := filepath.Join(t.TempDir(), "session-20.jsonl")
		longTurnContent := "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty needle_sentinel twentyone twentytwo twentythree twentyfour twentyfive twentysix twentyseven twentyeight twentynine thirty thirtyone thirtytwo"
		var lines []string
		for i := 1; i <= 19; i++ {
			entry := map[string]any{
				"role":    "assistant",
				"content": fmt.Sprintf("standard conversation turn %d without target marker", i),
			}
			if i == 10 {
				entry["role"] = "tool"
				entry["tool_name"] = "ssh"
				entry["exit_code"] = 255
				entry["content"] = longTurnContent
			} else if i == 11 {
				entry["role"] = "tool"
				entry["tool_name"] = "ssh"
				entry["exit_code"] = 0
				entry["content"] = "recovery step succeeded after updating key"
			}
			b, err := json.Marshal(entry)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, string(b))
		}
		if err := os.WriteFile(jsonlPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		res := h.run("", "--json", "ingest",
			"--harness", "claude-code",
			"--session", "sess-20-turns",
			"--workspace", "/work/agent-cortex",
			"--file", jsonlPath,
		)
		if res.Code != 0 {
			t.Fatalf("jsonl ingest failed (code=%d): %s", res.Code, res.Stderr)
		}
		var ingestFileResp struct {
			Ingested int      `json:"ingested"`
			ChunkIDs []string `json:"chunk_ids"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &ingestFileResp); err != nil || ingestFileResp.Ingested != 19 || len(ingestFileResp.ChunkIDs) != 19 {
			t.Fatalf("unexpected file ingest output: %s (%v)", res.Stdout, err)
		}

		// Turn 20 via --stdin plain text with omitted --exit-code (must store SQL NULL, not 0).
		res = h.run("final plain text turn twenty via stdin", "--json", "ingest",
			"--harness", "claude-code",
			"--session", "sess-20-turns",
			"--role", "user",
			"--stdin",
		)
		if res.Code != 0 {
			t.Fatalf("stdin ingest failed (code=%d): %s", res.Code, res.Stderr)
		}
		var ingestStdinResp struct {
			Ingested int      `json:"ingested"`
			ChunkIDs []string `json:"chunk_ids"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &ingestStdinResp); err != nil || ingestStdinResp.Ingested != 1 || len(ingestStdinResp.ChunkIDs) != 1 {
			t.Fatalf("unexpected stdin ingest output: %s (%v)", res.Stdout, err)
		}

		allChunkIDs := append(ingestFileResp.ChunkIDs, ingestStdinResp.ChunkIDs...)

		// Verify SQL NULL for omitted --exit-code directly in staging.db and non-NULL 0/255 where specified.
		stagingDB, err := sql.Open("sqlite", "file:"+filepath.Join(h.dataDir, "staging.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = stagingDB.Close() }()

		var totalCount int
		if err := stagingDB.QueryRow(`SELECT COUNT(*) FROM chunks WHERE session_id = 'sess-20-turns'`).Scan(&totalCount); err != nil {
			t.Fatal(err)
		}
		if totalCount != 20 {
			t.Fatalf("staging.db chunk count = %d, want 20", totalCount)
		}

		var turn20Exit sql.NullInt64
		if err := stagingDB.QueryRow(`SELECT exit_code FROM chunks WHERE id = ?`, allChunkIDs[19]).Scan(&turn20Exit); err != nil {
			t.Fatal(err)
		}
		if turn20Exit.Valid {
			t.Fatalf("expected SQL NULL exit_code for omitted --exit-code, got %d", turn20Exit.Int64)
		}

		// Search returns snippet-only pointers (<=20 words, not full content).
		res = h.run("", "--json", "log", "search", "needle_sentinel", "--limit", "5")
		if res.Code != 0 {
			t.Fatalf("log search failed (code=%d): %s", res.Code, res.Stderr)
		}
		var searchResp struct {
			Results []struct {
				ChunkID   string `json:"chunk_id"`
				SessionID string `json:"session_id"`
				TurnIndex int    `json:"turn_index"`
				ExitCode  *int   `json:"exit_code"`
				Snippet   string `json:"snippet"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &searchResp); err != nil || len(searchResp.Results) != 1 {
			t.Fatalf("unexpected log search JSON: %s (%v)", res.Stdout, err)
		}
		hit := searchResp.Results[0]
		if hit.ChunkID != allChunkIDs[9] || hit.TurnIndex != 10 {
			t.Fatalf("unexpected log search hit: %+v", hit)
		}
		if hit.ExitCode == nil || *hit.ExitCode != 255 {
			t.Fatalf("expected exit_code 255, got %v", hit.ExitCode)
		}
		if wc := len(strings.Fields(hit.Snippet)); wc > 20 {
			t.Fatalf("log search snippet exceeded 20 words (%d): %q", wc, hit.Snippet)
		}
		if strings.Contains(res.Stdout, longTurnContent) {
			t.Fatalf("log search leaked full chunk content instead of snippet-only pointer: %s", res.Stdout)
		}

		// Verify exact window sizes for log slice --window 2:
		// Middle turn (turn 10) -> 5 chunks (turns 8..12)
		res = h.run("", "--json", "log", "slice", allChunkIDs[9], "--window", "2")
		if res.Code != 0 {
			t.Fatalf("log slice middle failed: %s", res.Stderr)
		}
		var sliceResp struct {
			Chunks []struct {
				ID        string `json:"id"`
				TurnIndex int    `json:"turn_index"`
				ExitCode  *int   `json:"exit_code"`
				Content   string `json:"content"`
			} `json:"chunks"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &sliceResp); err != nil || len(sliceResp.Chunks) != 5 {
			t.Fatalf("middle slice expected 5 chunks, got %s (err=%v)", res.Stdout, err)
		}
		if sliceResp.Chunks[0].TurnIndex != 8 || sliceResp.Chunks[4].TurnIndex != 12 {
			t.Fatalf("middle slice turns = %d..%d, want 8..12", sliceResp.Chunks[0].TurnIndex, sliceResp.Chunks[4].TurnIndex)
		}

		// Start boundary (turn 1) -> 3 chunks (turns 1..3)
		res = h.run("", "--json", "log", "slice", allChunkIDs[0], "--window", "2")
		if res.Code != 0 {
			t.Fatalf("log slice start failed: %s", res.Stderr)
		}
		if err := json.Unmarshal([]byte(res.Stdout), &sliceResp); err != nil || len(sliceResp.Chunks) != 3 {
			t.Fatalf("start boundary slice expected 3 chunks, got %s (err=%v)", res.Stdout, err)
		}
		if sliceResp.Chunks[0].TurnIndex != 1 || sliceResp.Chunks[2].TurnIndex != 3 {
			t.Fatalf("start slice turns = %d..%d, want 1..3", sliceResp.Chunks[0].TurnIndex, sliceResp.Chunks[2].TurnIndex)
		}

		// End boundary (turn 20) -> 3 chunks (turns 18..20), and turn 20 has nil exit_code.
		res = h.run("", "--json", "log", "slice", allChunkIDs[19], "--window", "2")
		if res.Code != 0 {
			t.Fatalf("log slice end failed: %s", res.Stderr)
		}
		if err := json.Unmarshal([]byte(res.Stdout), &sliceResp); err != nil || len(sliceResp.Chunks) != 3 {
			t.Fatalf("end boundary slice expected 3 chunks, got %s (err=%v)", res.Stdout, err)
		}
		if sliceResp.Chunks[0].TurnIndex != 18 || sliceResp.Chunks[2].TurnIndex != 20 {
			t.Fatalf("end slice turns = %d..%d, want 18..20", sliceResp.Chunks[0].TurnIndex, sliceResp.Chunks[2].TurnIndex)
		}
		if sliceResp.Chunks[2].ExitCode != nil {
			t.Fatalf("expected turn 20 exit_code nil in JSON output, got %v", *sliceResp.Chunks[2].ExitCode)
		}
	})

	t.Run("IndexTokenCapFlagMutualExclusionAndPunctuationQueries", func(t *testing.T) {
		h := newAcceptanceHarness(t, binPath)
		if res := h.run("", "init"); res.Code != 0 {
			t.Fatalf("init failed: %s", res.Stderr)
		}

		// Populate entities, rules, and staging chunks to test cortex index token budget under realistic load.
		for i := 1; i <= 6; i++ {
			res := h.run("", "entity", "set", fmt.Sprintf("node-%d", i), "--type", fmt.Sprintf("role-%d", i), "--summary", "Production worker node")
			if res.Code != 0 {
				t.Fatalf("entity set node-%d failed: %s", i, res.Stderr)
			}
			res = h.run("", "remember", fmt.Sprintf("Operational rule number %d with detailed guidance on deployment safety checks and rollback procedures", i),
				"--type", "constraint",
				"--name", fmt.Sprintf("Operational safety constraint rule number %d", i),
			)
			if res.Code != 0 {
				t.Fatalf("remember rule %d failed: %s", i, res.Stderr)
			}
		}
		res := h.run("sample staging turn content", "ingest", "--harness", "codex", "--session", "s-idx", "--stdin")
		if res.Code != 0 {
			t.Fatalf("ingest failed: %s", res.Stderr)
		}

		// Verify cortex index compact output is strictly < 200 tokens by both estimators.
		res = h.run("", "index")
		if res.Code != 0 {
			t.Fatalf("cortex index failed (code=%d): %s", res.Code, res.Stderr)
		}
		wordEst := int(math.Ceil(float64(len(strings.Fields(res.Stdout))) * 1.35))
		charEst := int(math.Ceil(float64(len(res.Stdout)) / 4.0))
		if wordEst >= 200 || charEst >= 200 {
			t.Fatalf("cortex index exceeded 200 tokens (wordEst=%d, charEst=%d):\n%s", wordEst, charEst, res.Stdout)
		}

		// Verify --compact vs --json mutual exclusion exits 2 across commands.
		for _, args := range [][]string{
			{"--compact", "--json", "index"},
			{"--compact", "--json", "config", "show"},
			{"--compact", "--json", "recall", "node-1"},
		} {
			r := h.run("", args...)
			if r.Code != 2 {
				t.Fatalf("expected exit 2 for %v, got %d (stdout=%q stderr=%q)", args, r.Code, r.Stdout, r.Stderr)
			}
		}

		// Verify punctuation-only FTS5 queries return cleanly with exit 0 in both compact and json modes.
		for _, q := range []string{"***", "---", "!@#$%^&*()", `"""`, "..."} {
			r := h.run("", "recall", "--", q)
			if r.Code != 0 || strings.TrimSpace(r.Stdout) != "none" {
				t.Fatalf("recall %q compact = (code=%d out=%q err=%q), want code=0 out=none", q, r.Code, r.Stdout, r.Stderr)
			}
			r = h.run("", "--json", "recall", "--", q)
			if r.Code != 0 {
				t.Fatalf("recall %q --json = code %d (%s)", q, r.Code, r.Stderr)
			}

			r = h.run("", "log", "search", "--", q)
			if r.Code != 0 || strings.TrimSpace(r.Stdout) != "none" {
				t.Fatalf("log search %q compact = (code=%d out=%q err=%q), want code=0 out=none", q, r.Code, r.Stdout, r.Stderr)
			}
			r = h.run("", "--json", "log", "search", "--", q)
			if r.Code != 0 {
				t.Fatalf("log search %q --json = code %d (%s)", q, r.Code, r.Stderr)
			}
		}
	})
}
