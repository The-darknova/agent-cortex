package store

import (
	"context"
	"testing"
)

func TestFTSMatchModesAndBooleanStopWords(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	cs, err := OpenCortex(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	s1 := "PostgreSQL primary cluster"
	if _, err := cs.SetEntity(ctx, SetEntityInput{
		CanonicalName: "prod-pg",
		Type:          "database",
		Summary:       &s1,
	}); err != nil {
		t.Fatal(err)
	}
	s2 := "PostgreSQL homelab replica"
	if _, err := cs.SetEntity(ctx, SetEntityInput{
		CanonicalName: "lab-pg",
		Type:          "database",
		Summary:       &s2,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.AddRule(ctx, AddRuleInput{
		Category: "style",
		Title:    "No em-dashes",
		Content:  "Never use em-dashes in prose or commits",
		Scope:    "global",
	}); err != nil {
		t.Fatal(err)
	}

	// Pure boolean filler query must not match incidental "or" in rules.
	hits, err := cs.Recall(ctx, "NOT AND OR", "all", 5)
	if err != nil {
		t.Fatalf("Recall boolean filler: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("expected 0 hits for NOT AND OR, got %+v", hits)
	}

	// auto mode uses AND first (returns only lab-pg when both terms match).
	hits, err = cs.RecallWithMatch(ctx, "PostgreSQL homelab", "entity", 5, "auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Title != "lab-pg" {
		t.Fatalf("auto AND-first = %+v, want [lab-pg]", hits)
	}

	// all mode returns 0 when no single record has both terms.
	hits, err = cs.RecallWithMatch(ctx, "PostgreSQL unicorn", "entity", 5, "all")
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("strict all = %+v, want 0", hits)
	}

	// auto mode falls back to OR when 0 records match all terms.
	hits, err = cs.RecallWithMatch(ctx, "PostgreSQL unicorn", "entity", 5, "auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("auto OR fallback = %d hits (%+v), want 2", len(hits), hits)
	}

	// any mode returns both records immediately.
	hits, err = cs.RecallWithMatch(ctx, "PostgreSQL homelab", "entity", 5, "any")
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("any mode = %d hits (%+v), want 2", len(hits), hits)
	}

	// Same semantics in StagingStore.SearchLogWithMatch.
	ss, err := OpenStaging(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	if _, err := ss.IngestChunks(ctx, "s1", "generic", "", []ChunkInput{
		{Role: "user", Content: "PostgreSQL homelab backup ok"},
		{Role: "user", Content: "PostgreSQL cloud primary ok"},
		{Role: "user", Content: "use hyphens or colons"},
	}); err != nil {
		t.Fatal(err)
	}

	lh, err := ss.SearchLog(ctx, "NOT AND OR", "", 5)
	if err != nil || len(lh) != 0 {
		t.Fatalf("SearchLog NOT AND OR = (%+v, %v), want 0", lh, err)
	}
	lh, err = ss.SearchLogWithMatch(ctx, "PostgreSQL homelab", "", 5, "auto")
	if err != nil || len(lh) != 1 {
		t.Fatalf("SearchLog auto AND-first = (%+v, %v), want 1", lh, err)
	}
	lh, err = ss.SearchLogWithMatch(ctx, "PostgreSQL unicorn", "", 5, "all")
	if err != nil || len(lh) != 0 {
		t.Fatalf("SearchLog all = (%+v, %v), want 0", lh, err)
	}
	lh, err = ss.SearchLogWithMatch(ctx, "PostgreSQL unicorn", "", 5, "auto")
	if err != nil || len(lh) != 2 {
		t.Fatalf("SearchLog auto OR fallback = (%+v, %v), want 2", lh, err)
	}
}
