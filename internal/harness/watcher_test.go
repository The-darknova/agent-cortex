package harness

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/The-darknova/agent-cortex/internal/store"
)

func TestParseWatchTarget(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	tgt, err := ParseWatchTarget("claude-code:~/.claude/logs", "generic")
	if err != nil {
		t.Fatalf("ParseWatchTarget: %v", err)
	}
	if tgt.Harness != "claude-code" {
		t.Fatalf("harness = %q, want claude-code", tgt.Harness)
	}
	wantPath := filepath.Join(home, ".claude/logs")
	if tgt.Path != wantPath {
		t.Fatalf("path = %q, want %q", tgt.Path, wantPath)
	}

	tgt2, err := ParseWatchTarget("/tmp/mylogs", "codex")
	if err != nil {
		t.Fatalf("ParseWatchTarget plain: %v", err)
	}
	if tgt2.Harness != "codex" || tgt2.Path != "/tmp/mylogs" {
		t.Fatalf("got %+v", tgt2)
	}
}

func TestWatchOnceJSONLAndPlainTextAndIgnoredFiles(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	watchDir := t.TempDir()

	ss, err := store.OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// Ignored files should never be ingested.
	if err := os.WriteFile(filepath.Join(watchDir, ".hidden.jsonl"), []byte(`{"role":"user","content":"hidden"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(watchDir, "ignore.db"), []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(watchDir, "vault.enc"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(watchDir, "scratch.tmp"), []byte("temp"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Depth 1 subdir should be discovered.
	sub := filepath.Join(watchDir, "session-a")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	jsonlPath := filepath.Join(sub, "turns.jsonl")
	jsonlData := `{"turn_index":1,"role":"user","content":"check disk usage on jena"}` + "\n" +
		`{"turn_index":2,"role":"tool","tool_name":"bash","exit_code":0,"content":"df -h shows 40% free"}` + "\n"
	if err := os.WriteFile(jsonlPath, []byte(jsonlData), 0o600); err != nil {
		t.Fatal(err)
	}

	// Depth 3 subdir should now be discovered (walk max depth 6).
	deep := filepath.Join(watchDir, "a", "b", "c")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "nested.log"), []byte("nested depth 3 line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(watchDir, "agent.log")
	if err := os.WriteFile(logPath, []byte("plain text output without trailing newline"), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := WatchOptions{
		Targets: []WatchTarget{{Harness: "claude-code", Path: watchDir}},
		Once:    true,
	}
	sum, err := Watch(ctx, ss, opts)
	if err != nil {
		t.Fatalf("Watch once failed: %v", err)
	}
	// Partial line in agent.log must NOT be consumed in --once mode without FlushEOF.
	if sum.FilesScanned != 3 || sum.ChunksIngested != 3 {
		t.Fatalf("got summary %+v, want files=3 ingested=3", sum)
	}

	// Completing the partial line with a newline ingests it intact.
	lf, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lf.WriteString(" finished\n"); err != nil {
		_ = lf.Close()
		t.Fatal(err)
	}
	_ = lf.Close()

	sumDone, err := Watch(ctx, ss, opts)
	if err != nil {
		t.Fatalf("Watch once after newline failed: %v", err)
	}
	if sumDone.ChunksIngested != 1 {
		t.Fatalf("expected 1 completed line ingested, got %+v", sumDone)
	}

	// Verify cursor persistence: next run ingests 0 duplicates.
	sum2, err := Watch(ctx, ss, opts)
	if err != nil {
		t.Fatalf("second Watch once failed: %v", err)
	}
	if sum2.ChunksIngested != 0 {
		t.Fatalf("expected 0 new chunks on second run, got %+v", sum2)
	}

	// Append a new line; only that new line should be ingested.
	f, err := os.OpenFile(jsonlPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"turn_index":3,"role":"assistant","content":"jena disk healthy"}` + "\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	sum3, err := Watch(ctx, ss, opts)
	if err != nil {
		t.Fatalf("third Watch once failed: %v", err)
	}
	if sum3.ChunksIngested != 1 {
		t.Fatalf("expected 1 new chunk after append, got %+v", sum3)
	}

	total, _, err := ss.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if total != 5 {
		t.Fatalf("total staging chunks = %d, want 5", total)
	}

	// State file must be mode 0600.
	stInfo, err := os.Stat(filepath.Join(dataDir, "watcher_state.json"))
	if err != nil {
		t.Fatalf("stat watcher_state.json: %v", err)
	}
	if stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("watcher_state.json perm = %o, want 0600", stInfo.Mode().Perm())
	}
}

func TestWatchTruncationResetsCursor(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	watchDir := t.TempDir()

	ss, err := store.OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	filePath := filepath.Join(watchDir, "rotated.log")
	if err := os.WriteFile(filePath, []byte("initial very long line before log rotation happens\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := WatchOptions{
		Targets: []WatchTarget{{Harness: "generic", Path: filePath}},
		Once:    true,
	}
	sum1, err := Watch(ctx, ss, opts)
	if err != nil || sum1.ChunksIngested != 1 {
		t.Fatalf("initial watch: sum=%+v err=%v", sum1, err)
	}

	// Truncate and write shorter line.
	if err := os.WriteFile(filePath, []byte("after rotate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum2, err := Watch(ctx, ss, opts)
	if err != nil || sum2.ChunksIngested != 1 {
		t.Fatalf("post-rotate watch: sum=%+v err=%v", sum2, err)
	}

	hits, err := ss.SearchLog(ctx, "rotate", "generic", 5)
	if err != nil || len(hits) != 1 {
		t.Fatalf("SearchLog(rotate) = (%v, %v), want 1 hit", hits, err)
	}
}

func TestWatchContinuousPartialLinesAndLiveAppend(t *testing.T) {
	dataDir := t.TempDir()
	watchDir := t.TempDir()
	filePath := filepath.Join(watchDir, "live.jsonl")

	ss, err := store.OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// Start with an incomplete JSON line (no newline).
	if err := os.WriteFile(filePath, []byte(`{"role":"user","content":"half-writ`), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cycleCh := make(chan WatchCycleReport, 16)
	doneCh := make(chan *WatchSummary, 1)
	errCh := make(chan error, 1)

	go func() {
		sum, err := Watch(ctx, ss, WatchOptions{
			Targets:      []WatchTarget{{Harness: "codex", Path: filePath}},
			PollInterval: 30 * time.Millisecond,
			OnCycle: func(r WatchCycleReport) {
				select {
				case cycleCh <- r:
				default:
				}
			},
		})
		if err != nil {
			errCh <- err
			return
		}
		doneCh <- sum
	}()

	// Wait for first cycle: partial line must NOT be ingested.
	select {
	case r := <-cycleCh:
		if r.ChunksIngested != 0 {
			t.Fatalf("partial line should not be ingested, got %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial watch cycle")
	}

	// Finish the JSON line with newline.
	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`ten message"}` + "\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	// Wait until the completed line is ingested.
	deadline := time.After(2 * time.Second)
	for {
		select {
		case r := <-cycleCh:
			if r.ChunksIngested == 1 {
				cancel()
				goto finished
			}
		case err := <-errCh:
			t.Fatalf("Watch error: %v", err)
		case <-deadline:
			t.Fatal("timed out waiting for completed line ingestion")
		}
	}

finished:
	select {
	case <-doneCh:
	case err := <-errCh:
		t.Fatalf("Watch exited with error: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Watch shutdown")
	}

	hits, err := ss.SearchLog(context.Background(), "half-written", "codex", 5)
	if err != nil || len(hits) != 1 {
		t.Fatalf("SearchLog(half-written) = (%v, %v), want 1 hit", hits, err)
	}
}

func TestParseNativeHarnessJSONPayloads(t *testing.T) {
	// Claude Code transcript JSONL
	cc := `{"type":"assistant","sessionId":"cc-sess-1","cwd":"/work/repo","message":{"role":"assistant","content":[{"type":"text","text":"Checked service status"}]}}`
	in, meta, ok := ParseHarnessJSONLine(cc, "user", "", nil)
	if !ok || len(in) != 1 || meta.SessionID != "cc-sess-1" || meta.Workspace != "/work/repo" || in[0].Content != "Checked service status" || in[0].Role != "assistant" {
		t.Fatalf("Claude transcript parse = (%+v, %+v, %v)", in, meta, ok)
	}

	// Gemini CLI hook payload
	gem := `{"session_id":"gem-42","prompt":"check logs","prompt_response":"all clear"}`
	in, meta, ok = ParseHarnessJSONLine(gem, "user", "", nil)
	if !ok || len(in) != 2 || meta.SessionID != "gem-42" || in[0].Role != "user" || in[1].Content != "all clear" {
		t.Fatalf("Gemini hook parse = (%+v, %+v, %v)", in, meta, ok)
	}

	// Codex hook payload
	cdx := `{"type":"agent-turn-complete","thread-id":"cdx-7","cwd":"/repo","last-assistant-message":"tests green"}`
	in, meta, ok = ParseHarnessJSONLine(cdx, "user", "", nil)
	if !ok || len(in) != 1 || meta.SessionID != "cdx-7" || in[0].Content != "tests green" {
		t.Fatalf("Codex hook parse = (%+v, %+v, %v)", in, meta, ok)
	}
}
