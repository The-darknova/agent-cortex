package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreInitializationPragmasAndPerms(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "cortex-data")
	cs, err := OpenCortex(dataDir)
	if err != nil {
		t.Fatalf("OpenCortex: %v", err)
	}
	defer func() { _ = cs.Close() }()

	ss, err := OpenStaging(dataDir)
	if err != nil {
		t.Fatalf("OpenStaging: %v", err)
	}
	defer func() { _ = ss.Close() }()

	// Verify 0700/0600 permissions
	info, err := os.Stat(dataDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("data_dir perm = %o, err=%v, want 0700", info.Mode().Perm(), err)
	}
	for _, f := range []string{"device_id", "cortex.db", "staging.db"} {
		fi, err := os.Stat(filepath.Join(dataDir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %o, err=%v, want 0600", f, fi.Mode().Perm(), err)
		}
	}

	// Verify device_id persists across re-open
	devID := cs.DeviceID()
	if devID == "" {
		t.Fatal("empty device_id")
	}
	_ = cs.Close()
	cs, err = OpenCortex(dataDir)
	if err != nil {
		t.Fatalf("re-open cortex: %v", err)
	}
	if cs.DeviceID() != devID {
		t.Fatalf("device_id changed: %q != %q", cs.DeviceID(), devID)
	}

	// Verify SQLite PRAGMAs on both DBs
	for name, db := range map[string]*sql.DB{"cortex": cs.DB(), "staging": ss.DB()} {
		var jm string
		if err := db.QueryRow(`PRAGMA journal_mode;`).Scan(&jm); err != nil || strings.ToLower(jm) != "wal" {
			t.Fatalf("%s journal_mode = %q (err=%v), want wal", name, jm, err)
		}
		var fk int
		if err := db.QueryRow(`PRAGMA foreign_keys;`).Scan(&fk); err != nil || fk != 1 {
			t.Fatalf("%s foreign_keys = %d (err=%v), want 1", name, fk, err)
		}
		var bt int
		if err := db.QueryRow(`PRAGMA busy_timeout;`).Scan(&bt); err != nil || bt != 5000 {
			t.Fatalf("%s busy_timeout = %d (err=%v), want 5000", name, bt, err)
		}
	}
}

func TestEntityAliasResurrectionAndRecall(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cs, err := OpenCortex(dataDir)
	if err != nil {
		t.Fatalf("OpenCortex: %v", err)
	}
	defer func() { _ = cs.Close() }()

	sum := "Primary homelab GPU node"
	detail, err := cs.SetEntity(ctx, SetEntityInput{
		CanonicalName: "jena",
		Type:          "host",
		Summary:       &sum,
		Attributes:    map[string]string{"os": "arch", "gpu": "rtx4090"},
		Aliases:       []string{"10.45.0.21", "jena.lan"},
	})
	if err != nil {
		t.Fatalf("SetEntity: %v", err)
	}
	if detail.Entity.CanonicalName != "jena" || len(detail.Aliases) != 2 {
		t.Fatalf("unexpected detail: %+v", detail)
	}

	// Case-insensitive lookup by canonical name and alias
	got, err := cs.GetEntity(ctx, "10.45.0.21")
	if err != nil {
		t.Fatalf("GetEntity(alias): %v", err)
	}
	if got.Entity.ID != detail.Entity.ID {
		t.Fatalf("resolved wrong entity %s", got.Entity.ID)
	}
	got2, err := cs.GetEntity(ctx, "JENA.LAN")
	if err != nil || got2.Entity.ID != detail.Entity.ID {
		t.Fatalf("GetEntity(JENA.LAN) = (%+v, %v)", got2, err)
	}

	// Recall exact boost (1000.0) and FTS5 recall
	res, err := cs.Recall(ctx, "10.45.0.21", "all", 5)
	if err != nil {
		t.Fatalf("Recall exact: %v", err)
	}
	if len(res) != 1 || res[0].Score != 1000.0 || res[0].Title != "jena" {
		t.Fatalf("unexpected exact recall: %+v", res)
	}

	// Empty / punctuation-only recall must not error
	for _, bad := range []string{"", "   ", "---", "***", `"""`, "AND OR NOT"} {
		r, err := cs.Recall(ctx, bad, "all", 5)
		if err != nil {
			t.Fatalf("Recall(%q) failed: %v", bad, err)
		}
		if len(r) != 0 {
			t.Fatalf("Recall(%q) expected 0 results, got %d", bad, len(r))
		}
	}

	// Soft-delete tombstone
	if err := cs.DeleteEntity(ctx, "jena"); err != nil {
		t.Fatalf("DeleteEntity: %v", err)
	}
	if _, err := cs.GetEntity(ctx, "10.45.0.21"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	res, err = cs.Recall(ctx, "homelab", "all", 5)
	if err != nil || len(res) != 0 {
		t.Fatalf("expected empty recall after delete, got (%+v, %v)", res, err)
	}

	// Resurrect entity and alias
	sum2 := "Resurrected host"
	resurrected, err := cs.SetEntity(ctx, SetEntityInput{
		CanonicalName: "jena",
		Type:          "host",
		Summary:       &sum2,
		Attributes:    map[string]string{"role": "compute"},
		Aliases:       []string{"10.45.0.21"},
	})
	if err != nil {
		t.Fatalf("resurrect SetEntity: %v", err)
	}
	if resurrected.Entity.ID != detail.Entity.ID {
		t.Fatalf("resurrection created new ID %s instead of reusing %s", resurrected.Entity.ID, detail.Entity.ID)
	}
	if resurrected.Entity.Attributes["gpu"] != "rtx4090" || resurrected.Entity.Attributes["role"] != "compute" {
		t.Fatalf("attributes not merged on resurrection: %+v", resurrected.Entity.Attributes)
	}
	got3, err := cs.GetEntity(ctx, "10.45.0.21")
	if err != nil || got3.Entity.ID != detail.Entity.ID {
		t.Fatalf("alias not resurrected: (%+v, %v)", got3, err)
	}
}

func TestInternalReviewRowIsolation(t *testing.T) {
	ctx := context.Background()
	cs, err := OpenCortex(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	if _, err := cs.AddRule(ctx, AddRuleInput{
		Category: "preference",
		Title:    "No em-dashes",
		Content:  "Never use em-dashes in prose or commits.",
		Scope:    "global",
		Status:   "active",
	}); err != nil {
		t.Fatal(err)
	}

	// Internal review rows should be excluded from ListRules, Recall, cortex_fts, and RulesActive,
	// but included in PendingReview.
	for _, cat := range []string{"entity_review", "refinement_review"} {
		if _, err := cs.AddRule(ctx, AddRuleInput{
			Category: cat,
			Title:    "proposed-" + cat,
			Content:  `{"canonical_name":"shadow_target"}`,
			Scope:    "global",
			Status:   "pending_review",
			Source:   "digest_auto",
		}); err != nil {
			t.Fatal(err)
		}
	}

	rules, err := cs.ListRules(ctx, "", "all")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Title != "No em-dashes" {
		t.Fatalf("ListRules leaked internal review rows: %+v", rules)
	}

	res, err := cs.Recall(ctx, "shadow_target", "all", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 0 {
		t.Fatalf("Recall leaked internal review rows: %+v", res)
	}

	stats, err := cs.IndexStats(ctx, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if stats.RulesActive != 1 {
		t.Fatalf("RulesActive = %d, want 1", stats.RulesActive)
	}
	if stats.PendingReview != 2 {
		t.Fatalf("PendingReview = %d, want 2", stats.PendingReview)
	}
}

func TestStagingIngestSearchAndSlice(t *testing.T) {
	ctx := context.Background()
	ss, err := OpenStaging(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// Build 20 turns; turn 10 has long content (> 40 words) and explicit exit code, others have nil exit_code
	inputs := make([]ChunkInput, 0, 20)
	for i := 1; i <= 20; i++ {
		var ec *int
		content := fmt.Sprintf("turn %d ordinary log message without target keyword", i)
		if i == 10 {
			v := 255
			ec = &v
			content = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty twentyone twentytwo needle_crash twentyfour twentyfive twentysix twentyseven twentyeight twentynine thirty thirtyone thirtytwo"
		}
		inputs = append(inputs, ChunkInput{
			Role:     "tool",
			ToolName: "bash",
			Content:  content,
			ExitCode: ec,
		})
	}

	chunks, err := ss.IngestChunks(ctx, "sess-1", "claude-code", "/repo", inputs)
	if err != nil {
		t.Fatalf("IngestChunks: %v", err)
	}
	if len(chunks) != 20 {
		t.Fatalf("len(chunks) = %d, want 20", len(chunks))
	}
	if chunks[0].TurnIndex != 1 || chunks[19].TurnIndex != 20 {
		t.Fatalf("turn indices = %d..%d, want 1..20", chunks[0].TurnIndex, chunks[19].TurnIndex)
	}

	// Verify omitted ExitCode stored as SQL NULL (not 0)
	var isNull int
	if err := ss.DB().QueryRow(`SELECT exit_code IS NULL FROM chunks WHERE id = ?`, chunks[0].ID).Scan(&isNull); err != nil || isNull != 1 {
		t.Fatalf("expected SQL NULL for omitted exit_code, got isNull=%d err=%v", isNull, err)
	}

	// SearchLog returns snippet <= 20 words
	hits, err := ss.SearchLog(ctx, "needle_crash", "claude-code", 5)
	if err != nil {
		t.Fatalf("SearchLog: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("len(hits) = %d, want 1", len(hits))
	}
	words := strings.Fields(hits[0].Snippet)
	if len(words) > 20 {
		t.Fatalf("snippet exceeded 20 words (%d): %q", len(words), hits[0].Snippet)
	}
	if !strings.Contains(hits[0].Snippet, "needle_crash") {
		t.Fatalf("snippet missing target term: %q", hits[0].Snippet)
	}
	if hits[0].ExitCode == nil || *hits[0].ExitCode != 255 {
		t.Fatalf("hit ExitCode = %v, want 255", hits[0].ExitCode)
	}

	// Punctuation-only query skips FTS5 MATCH cleanly
	emptyHits, err := ss.SearchLog(ctx, "--- ***", "", 5)
	if err != nil || len(emptyHits) != 0 {
		t.Fatalf("SearchLog punctuation = (%+v, %v), want ([], nil)", emptyHits, err)
	}

	// SliceLog --window 2 around turn 10 -> turns 8..12 (5 chunks)
	sliced, err := ss.SliceLog(ctx, hits[0].ChunkID, 2)
	if err != nil {
		t.Fatalf("SliceLog: %v", err)
	}
	if len(sliced) != 5 {
		t.Fatalf("len(sliced) = %d, want 5", len(sliced))
	}
	if sliced[0].TurnIndex != 8 || sliced[4].TurnIndex != 12 {
		t.Fatalf("sliced turns = %d..%d, want 8..12", sliced[0].TurnIndex, sliced[4].TurnIndex)
	}
}

func TestApplyMergedSnapshotMutualSwapAndRename(t *testing.T) {
	ctx := context.Background()
	cs, err := OpenCortex(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	ts1 := "2026-01-01T10:00:00.000000Z"
	ts2 := "2026-01-01T11:00:00.000000Z"

	initial := &MergedSnapshotData{
		Entities: []Entity{
			{ID: "E1", CanonicalName: "alpha", Type: "host", Summary: "one", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "D1", CreatedAt: ts1, UpdatedAt: ts1},
			{ID: "E2", CanonicalName: "beta", Type: "host", Summary: "two", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "D1", CreatedAt: ts1, UpdatedAt: ts1},
		},
	}
	if err := cs.ApplyMergedSnapshot(ctx, initial, ""); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	// Mutual swap: E1 -> "beta", E2 -> "alpha" (neither is a loser!)
	swapped := &MergedSnapshotData{
		Entities: []Entity{
			{ID: "E1", CanonicalName: "beta", Type: "host", Summary: "swapped one", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "D1", CreatedAt: ts1, UpdatedAt: ts2},
			{ID: "E2", CanonicalName: "alpha", Type: "host", Summary: "swapped two", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "D1", CreatedAt: ts1, UpdatedAt: ts2},
		},
	}
	if err := cs.ApplyMergedSnapshot(ctx, swapped, "last_pull_at"); err != nil {
		t.Fatalf("mutual swap ApplyMergedSnapshot failed: %v", err)
	}

	gotBeta, err := cs.GetEntity(ctx, "beta")
	if err != nil || gotBeta.Entity.ID != "E1" {
		t.Fatalf("expected beta -> E1, got (%+v, %v)", gotBeta, err)
	}
	gotAlpha, err := cs.GetEntity(ctx, "alpha")
	if err != nil || gotAlpha.Entity.ID != "E2" {
		t.Fatalf("expected alpha -> E2, got (%+v, %v)", gotAlpha, err)
	}
}

func TestAliasGuardRuleAndIngestDedupeAndANSIStrip(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cs, err := OpenCortex(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	ss, err := OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// 1. Alias steal rejected (exact, ASCII case-variant, Unicode case-variant) unless ForceAliases is true.
	if _, err := cs.SetEntity(ctx, SetEntityInput{CanonicalName: "jena", Type: "host", Aliases: []string{"10.45.0.21", "Prod-Box", "Ärger-Box"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.SetEntity(ctx, SetEntityInput{CanonicalName: "k3s-edge", Type: "cluster", Aliases: []string{"10.45.0.21"}}); err == nil || !strings.Contains(err.Error(), "already assigned") {
		t.Fatalf("expected alias steal rejection, got %v", err)
	}
	if _, err := cs.SetEntity(ctx, SetEntityInput{CanonicalName: "k3s-edge", Type: "cluster", Aliases: []string{"prod-box"}}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected ASCII case-insensitive alias steal rejection, got %v", err)
	}
	if _, err := cs.SetEntity(ctx, SetEntityInput{CanonicalName: "k3s-edge", Type: "cluster", Aliases: []string{"ärger-box"}}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected Unicode case-insensitive alias steal rejection, got %v", err)
	}
	if _, err := cs.SetEntity(ctx, SetEntityInput{CanonicalName: "k3s-edge", Type: "cluster", Aliases: []string{"10.45.0.21", "prod-box"}, ForceAliases: true}); err != nil {
		t.Fatalf("expected ForceAliases=true to succeed, got %v", err)
	}
	if owner, err := cs.GetEntity(ctx, "Prod-Box"); err != nil || owner.Entity.CanonicalName != "k3s-edge" {
		t.Fatalf("expected Prod-Box to resolve to k3s-edge after forced case-variant reassignment, got (%+v, %v)", owner, err)
	}
	if jena, err := cs.GetEntity(ctx, "jena"); err != nil {
		t.Fatal(err)
	} else {
		for _, a := range jena.Aliases {
			if strings.EqualFold(a, "Prod-Box") {
				t.Fatalf("expected old case-variant alias Prod-Box removed from jena, got %+v", jena.Aliases)
			}
		}
	}

	// 2. Duplicate AddRule returns existing active rule unless AllowDuplicate is true.
	r1, err := cs.AddRule(ctx, AddRuleInput{Category: "constraint", Title: "No em-dash", Content: "Use hyphen", Scope: "global", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := cs.AddRule(ctx, AddRuleInput{Category: "constraint", Title: "No em-dash", Content: "Use hyphen", Scope: "global", Status: "active"})
	if err != nil || r2.ID != r1.ID {
		t.Fatalf("expected idempotent rule ID %s, got (%+v, %v)", r1.ID, r2, err)
	}
	r3, err := cs.AddRule(ctx, AddRuleInput{Category: "constraint", Title: "No em-dash", Content: "Use hyphen", Scope: "global", Status: "active", AllowDuplicate: true})
	if err != nil || r3.ID == r1.ID {
		t.Fatalf("expected AllowDuplicate=true to insert new row, got (%+v, %v)", r3, err)
	}

	// 3. IngestChunks strips ANSI escapes (including CSI private-mode and ST-terminated OSC),
	//    stays append-only by default (for Stage 1 digest dedup), supports deduplicate=true,
	//    and deduplicates hits inside SearchLog.
	if got := StripANSI("\x1b[?25lhello\x1b]0;title\x1b\\ world\x1b[?25h"); got != "hello world" {
		t.Fatalf("StripANSI private/ST OSC failed: got %q", got)
	}
	first, err := ss.IngestChunks(ctx, "sess-hygiene", "claude-code", "/repo", []ChunkInput{
		{Role: "tool", Content: "\x1b[31mERROR\x1b[0m: connect refused 10.45.0.21:5432"},
	})
	if err != nil || len(first) != 1 {
		t.Fatalf("first IngestChunks = (%+v, %v)", first, err)
	}
	if strings.Contains(first[0].Content, "\x1b") {
		t.Fatalf("ANSI escape leaked into stored chunk: %q", first[0].Content)
	}
	skipped, err := ss.IngestChunksWithOptions(ctx, "sess-hygiene", "claude-code", "/repo", []ChunkInput{
		{Role: "tool", Content: "\x1b[31mERROR\x1b[0m: connect refused 10.45.0.21:5432"},
	}, true)
	if err != nil || len(skipped) != 0 {
		t.Fatalf("expected deduplicate=true to skip duplicate chunk, got (%+v, %v)", skipped, err)
	}
	appended, err := ss.IngestChunks(ctx, "sess-hygiene", "claude-code", "/repo", []ChunkInput{
		{Role: "tool", Content: "ERROR: connect refused 10.45.0.21:5432"},
	})
	if err != nil || len(appended) != 1 {
		t.Fatalf("expected default append-only ingest to insert, got (%+v, %v)", appended, err)
	}

	// Verify SearchLog deduplicates identical (session_id, content_hash) hits and emits clean text without ANSI escapes.
	hits, err := ss.SearchLog(ctx, "refused", "claude-code", 5)
	if err != nil || len(hits) != 1 || strings.Contains(hits[0].Snippet, "\x1b") {
		t.Fatalf("SearchLog dedupe/ANSI check failed: (%+v, %v)", hits, err)
	}
	sliced, err := ss.SliceLog(ctx, first[0].ID, 0)
	if err != nil || len(sliced) != 1 || strings.Contains(sliced[0].Content, "\x1b") {
		t.Fatalf("SliceLog ANSI check failed: (%+v, %v)", sliced, err)
	}
}

func TestRelationsCRUDAndTombstone(t *testing.T) {
	ctx := context.Background()
	cs, err := OpenCortex(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	_, _ = cs.SetEntity(ctx, SetEntityInput{CanonicalName: "app-api", Type: "service", Aliases: []string{"api"}})
	_, _ = cs.SetEntity(ctx, SetEntityInput{CanonicalName: "pg-main", Type: "database", Aliases: []string{"db"}})

	// Self-loop rejected.
	if _, err := cs.AddRelation(ctx, AddRelationInput{From: "api", RelationType: "depends_on", To: "app-api"}); err == nil {
		t.Fatal("expected self-loop rejection")
	}

	// Add via aliases and verify upsert idempotency on same edge.
	r1, err := cs.AddRelation(ctx, AddRelationInput{From: "api", RelationType: "depends_on", To: "db", Metadata: map[string]any{"port": "5432"}})
	if err != nil {
		t.Fatalf("AddRelation: %v", err)
	}
	r2, err := cs.AddRelation(ctx, AddRelationInput{From: "app-api", RelationType: "depends_on", To: "pg-main", Metadata: map[string]any{"port": "5433"}})
	if err != nil || r2.ID != r1.ID || r2.Metadata["port"] != "5433" {
		t.Fatalf("expected upsert on identical edge, got (%+v, %v)", r2, err)
	}

	list, err := cs.ListRelations(ctx, "db", "depends_on")
	if err != nil || len(list) != 1 || list[0].FromEntityName != "app-api" || list[0].ToEntityName != "pg-main" {
		t.Fatalf("ListRelations = (%+v, %v)", list, err)
	}

	if err := cs.DeleteRelation(ctx, r1.ID); err != nil {
		t.Fatalf("DeleteRelation: %v", err)
	}
	if err := cs.DeleteRelation(ctx, r1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second delete, got %v", err)
	}
	if after, err := cs.ListRelations(ctx, "", ""); err != nil || len(after) != 0 {
		t.Fatalf("expected 0 active relations after delete, got (%+v, %v)", after, err)
	}
}

func TestListUnprocessedChunksFIFOAndIntraSessionSort(t *testing.T) {
	ctx := context.Background()
	ss, err := OpenStaging(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// Insert older session "z-beta-old" (2 turns) and newer session "a-alpha-new" (2 turns).
	oldChunks, err := ss.IngestChunks(ctx, "z-beta-old", "claude-code", "/repo", []ChunkInput{
		{TurnIndex: 1, Role: "user", Content: "old turn 1"},
		{TurnIndex: 2, Role: "assistant", Content: "old turn 2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	newChunks, err := ss.IngestChunks(ctx, "a-alpha-new", "claude-code", "/repo", []ChunkInput{
		{TurnIndex: 1, Role: "user", Content: "new turn 1"},
		{TurnIndex: 2, Role: "assistant", Content: "new turn 2"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Set explicit timestamps so z-beta-old is strictly older than a-alpha-new.
	if _, err := ss.DB().Exec(`UPDATE chunks SET created_at = '2026-01-01T01:00:00.000000Z' WHERE id = ?`, oldChunks[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.DB().Exec(`UPDATE chunks SET created_at = '2026-01-01T01:00:01.000000Z' WHERE id = ?`, oldChunks[1].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.DB().Exec(`UPDATE chunks SET created_at = '2026-01-01T05:00:00.000000Z' WHERE id = ?`, newChunks[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.DB().Exec(`UPDATE chunks SET created_at = '2026-01-01T05:00:01.000000Z' WHERE id = ?`, newChunks[1].ID); err != nil {
		t.Fatal(err)
	}

	// With limit=2, oldest session z-beta-old must be selected instead of alphabetically earlier a-alpha-new.
	batch2, err := ss.ListUnprocessedChunks(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch2) != 2 || batch2[0].SessionID != "z-beta-old" || batch2[1].SessionID != "z-beta-old" {
		t.Fatalf("expected FIFO z-beta-old chunks, got %+v", batch2)
	}
	if batch2[0].TurnIndex != 1 || batch2[1].TurnIndex != 2 {
		t.Fatalf("expected intra-session turn order 1,2, got %d,%d", batch2[0].TurnIndex, batch2[1].TurnIndex)
	}

	// With limit=4, returned batch is sorted by (session_id, turn_index).
	batch4, err := ss.ListUnprocessedChunks(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch4) != 4 || batch4[0].SessionID != "a-alpha-new" || batch4[2].SessionID != "z-beta-old" {
		t.Fatalf("expected intra-session grouping sort on full batch, got %+v", batch4)
	}
}
