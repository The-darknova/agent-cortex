package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/store"
)

func TestIndexCapsEntityTypesToTop8(t *testing.T) {
	types := make(map[string]int, 90)
	for i := 0; i < 90; i++ {
		types[fmt.Sprintf("infrastructure-service-type-%02d", i)] = 1
	}
	types["alpha-top"] = 10
	types["beta-top"] = 9

	out := formatCompactIndex(&store.IndexStats{
		EntitiesActive: 109,
		EntityTypes:    types,
	})
	if !strings.Contains(out, "alpha-top:10,beta-top:9") {
		t.Fatalf("expected top types sorted desc, got:\n%s", out)
	}
	if !strings.Contains(out, "+84 more") {
		t.Fatalf("expected +84 more summary (92 total - 8 shown), got:\n%s", out)
	}
	if tok := EstimateTokens(out); tok >= 200 {
		t.Fatalf("index exceeded 200 estimated tokens (%d):\n%s", tok, out)
	}
}

func TestIngestDefaultDedupeAndRecallMatchFlag(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	cfg := "[core]\ndata_dir = \"" + dataDir + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	// First ingest succeeds with ingested=1.
	if code := ExecuteArgs([]string{"--config", cfgPath, "ingest", "--harness", "generic", "--session", "s-dup", "--stdin"}, strings.NewReader("same payload"), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ingested=1") {
		t.Fatalf("first ingest = code %d out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Second identical ingest skips duplicate by default (ingested=0).
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "ingest", "--harness", "generic", "--session", "s-dup", "--stdin"}, strings.NewReader("same payload"), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ingested=0") {
		t.Fatalf("default dedupe ingest = code %d out=%q err=%q, want ingested=0", code, out.String(), errBuf.String())
	}
	// --allow-duplicates overrides default dedupe.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "ingest", "--harness", "generic", "--session", "s-dup", "--allow-duplicates", "--stdin"}, strings.NewReader("same payload"), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ingested=1") {
		t.Fatalf("--allow-duplicates ingest = code %d out=%q err=%q, want ingested=1", code, out.String(), errBuf.String())
	}
	// Conflicting --dedupe + --allow-duplicates exits 2.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "ingest", "--harness", "generic", "--session", "s-dup", "--dedupe", "--allow-duplicates", "--stdin"}, strings.NewReader("x"), &out, &errBuf); code != 2 {
		t.Fatalf("conflicting dedupe flags = code %d, want 2", code)
	}
	// Invalid --match exits 2 on both recall and log search.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "recall", "foo", "--match", "bogus"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("invalid recall --match = code %d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "log", "search", "foo", "--match", "bogus"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("invalid log search --match = code %d, want 2", code)
	}
}
