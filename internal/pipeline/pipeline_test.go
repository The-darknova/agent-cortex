package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

func TestWorkerClientsGeminiOpenAIOllamaAndFenceStripping(t *testing.T) {
	ctx := context.Background()
	sampleResp := DigestResponse{
		EntitiesUpsert: []EntityCandidate{{
			CanonicalName: "k8s-prod",
			Type:          "cluster",
			Summary:       "Production Kubernetes cluster",
			Confidence:    0.92,
		}},
		LessonsLearned: []LessonCandidate{{
			Title:      "Check kubeconfig context",
			Content:    "Always verify kubectl config current-context before apply.",
			Scope:      "k8s",
			Confidence: 0.90,
		}},
	}
	sampleJSON, _ := json.Marshal(sampleResp)

	// 1. Gemini (wrapped in markdown code fence + header check)
	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1beta/models/gemini-2.5-flash:generateContent" {
			t.Fatalf("unexpected gemini path: %s", r.URL.Path)
		}
		if r.Header.Get("x-goog-api-key") != "gem-key" {
			t.Fatalf("missing gemini key header")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []any{
				map[string]any{
					"content": map[string]any{
						"parts": []any{
							map[string]any{"text": "```json\n" + string(sampleJSON) + "\n```"},
						},
					},
				},
			},
		})
	}))
	defer geminiSrv.Close()

	// 2. OpenAI
	openaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Fatalf("unexpected openai path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer oa-key" {
			t.Fatalf("missing openai auth header")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{
				map[string]any{
					"message": map[string]any{"content": string(sampleJSON)},
				},
			},
		})
	}))
	defer openaiSrv.Close()

	// 3. Ollama
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			t.Fatalf("unexpected ollama path: %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]any{"content": string(sampleJSON)},
		})
	}))
	defer ollamaSrv.Close()

	for _, tc := range []struct {
		provider string
		model    string
		baseURL  string
		apiKey   string
	}{
		{"gemini", "gemini-2.5-flash", geminiSrv.URL, "gem-key"},
		{"openai", "gpt-4o-mini", openaiSrv.URL, "oa-key"},
		{"ollama", "qwen2.5:7b", ollamaSrv.URL, ""},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			t.Setenv("CORTEX_LLM_KEY", tc.apiKey)
			cfg := config.DefaultConfig().Pipeline
			cfg.WorkerProvider = tc.provider
			cfg.WorkerModel = tc.model
			cfg.WorkerBaseURL = tc.baseURL

			wc, err := NewWorkerClient(cfg)
			if err != nil {
				t.Fatalf("NewWorkerClient: %v", err)
			}
			got, err := wc.Consolidate(ctx, DigestRequest{Chunks: []DigestChunk{{ChunkID: "1", Content: "hi"}}})
			if err != nil {
				t.Fatalf("Consolidate: %v", err)
			}
			if len(got.EntitiesUpsert) != 1 || got.EntitiesUpsert[0].CanonicalName != "k8s-prod" {
				t.Fatalf("unexpected response: %+v", got)
			}
		})
	}
}

type mockWorker struct {
	called int
	last   DigestRequest
	resp   *DigestResponse
	err    error
}

func (m *mockWorker) Consolidate(ctx context.Context, req DigestRequest) (*DigestResponse, error) {
	m.called++
	m.last = req
	if m.err != nil {
		return nil, m.err
	}
	return m.resp, nil
}

func TestDigestDedupRecoveryHintsConflictsAtomicityAndTTLPurge(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Core.DataDir = dataDir
	cfg.Pipeline.AutoMergeConfidence = 0.85
	cfg.Pipeline.StagingTTLHours = 24
	cfg.Sync.Backend = "none"

	cs, err := store.OpenCortex(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	ss, err := store.OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// Seed user_direct entity with attribute os=arch (will conflict with os=ubuntu)
	sum := "User curated server"
	if _, err := cs.SetEntity(ctx, store.SetEntityInput{
		CanonicalName: "jena",
		Type:          "host",
		Summary:       &sum,
		Attributes:    map[string]string{"os": "arch"},
		Source:        "user_direct",
	}); err != nil {
		t.Fatal(err)
	}
	// Seed digest_auto entity for non-conflicting refinement
	autoSum := "Old summary"
	if _, err := cs.SetEntity(ctx, store.SetEntityInput{
		CanonicalName: "nas",
		Type:          "host",
		Summary:       &autoSum,
		Source:        "digest_auto",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Empty batch short-circuit skips WorkerClient
	mw := &mockWorker{}
	resEmpty, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: mw})
	if err != nil {
		t.Fatalf("empty RunDigest: %v", err)
	}
	if mw.called != 0 || resEmpty.BatchSize != 0 {
		t.Fatalf("expected WorkerClient skipped on empty batch, called=%d", mw.called)
	}

	// 2. Ingest duplicate chunks + error-to-recovery pair (exit_code=255 -> 0) + ANSI noise
	ecErr := 255
	ecOK := 0
	chunks, err := ss.IngestChunks(ctx, "sess-rec", "claude-code", "/repo", []store.ChunkInput{
		{Role: "tool", ToolName: "ssh", Content: "\x1b[31mssh: connect to jena port 22: Connection refused\x1b[0m", ExitCode: &ecErr},
		{Role: "tool", ToolName: "ssh", Content: "\x1b[31mssh: connect to jena port 22: Connection refused\x1b[0m", ExitCode: &ecErr}, // identical content_hash
		{Role: "tool", ToolName: "ssh", Content: "ssh -p 2222 jena connected ok", ExitCode: &ecOK},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Age the first chunk > 48h to verify TTL purge in Stage 4
	oldTS := time.Now().UTC().Add(-48 * time.Hour).Format(store.TimestampFormat)
	if _, err := ss.DB().Exec(`UPDATE chunks SET created_at = ? WHERE id = ?`, oldTS, chunks[0].ID); err != nil {
		t.Fatal(err)
	}

	// 3. Stage 2 error atomicity: processed must remain 0 and old chunk must NOT be purged
	errWorker := &mockWorker{err: errors.New("upstream 503")}
	if _, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: errWorker}); err == nil {
		t.Fatal("expected error from failing worker")
	}
	tot, unproc, _ := ss.Stats(ctx)
	if tot != 3 || unproc != 3 {
		t.Fatalf("Stage 2 failure mutated staging.db: tot=%d unproc=%d", tot, unproc)
	}

	// 4. Dry-run does not mutate either DB
	goodWorker := &mockWorker{
		resp: &DigestResponse{
			EntitiesUpsert: []EntityCandidate{
				// Conflicting user_direct attr -> entity_review
				{CanonicalName: "jena", Type: "host", Summary: "Jena", Attributes: map[string]string{"os": "ubuntu"}, Confidence: 0.95},
				// Clean high-confidence entity -> auto-merged
				{CanonicalName: "router", Type: "network", Summary: "Core router", Confidence: 0.92},
			},
			LessonsLearned: []LessonCandidate{
				{Title: "Use SSH port 2222 on jena", Content: "Connect to jena via port 2222 instead of 22.", Scope: "homelab", Confidence: 0.91},
			},
			Refinements: []Refinement{
				// High confidence on digest_auto entity -> auto-applied
				{TargetType: "entity", TargetNameOrID: "nas", UpdatedSummary: "TrueNAS storage node", Confidence: 0.90},
				// Conflict with user_direct entity -> refinement_review
				{TargetType: "entity", TargetNameOrID: "jena", UpdatedSummary: "Overwritten summary", Confidence: 0.99},
			},
		},
	}
	dryRes, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{DryRun: true, Worker: goodWorker})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if dryRes.UniqueChunks != 2 || dryRes.Deduplicated != 1 || dryRes.RecoveryHints != 1 {
		t.Fatalf("unexpected Stage 1 dedup/hints: %+v", dryRes)
	}
	if _, unprocAfterDry, _ := ss.Stats(ctx); unprocAfterDry != 3 {
		t.Fatalf("dry-run mutated staging.db: unproc=%d", unprocAfterDry)
	}
	if _, err := cs.GetEntity(ctx, "router"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("dry-run mutated cortex.db")
	}

	// 5. Real digest run (explicitly enable unconfigured ssh auto-sync to verify non-fatal warning)
	cfg.Sync.Backend = "ssh"
	cfg.Sync.AutoSyncOnDigest = true
	var warnBuf bytes.Buffer
	res, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: goodWorker, Stderr: &warnBuf})
	if err != nil {
		t.Fatalf("RunDigest: %v", err)
	}
	if res.EntitiesMerged != 1 || res.LessonsMerged != 1 || res.RefinementsMerged != 1 || res.PendingQueued != 2 || res.PurgedExpired != 1 {
		t.Fatalf("unexpected digest result: %+v", res)
	}
	if !strings.Contains(warnBuf.String(), "auto-sync skipped") {
		t.Fatalf("expected non-fatal auto-sync warning, got %q", warnBuf.String())
	}

	// Verify ANSI stripped & recovery hint populated in worker request
	if len(goodWorker.last.RecoveryHints) != 1 || goodWorker.last.RecoveryHints[0].ErrorExitCode != 255 {
		t.Fatalf("missing recovery hint: %+v", goodWorker.last.RecoveryHints)
	}
	if strings.Contains(goodWorker.last.Chunks[0].Content, "\x1b[") {
		t.Fatalf("ANSI escape was not stripped: %q", goodWorker.last.Chunks[0].Content)
	}

	// Verify nas refined, router merged, lesson active, and 2 pending reviews (excluded from ListRules!)
	nas, err := cs.GetEntity(ctx, "nas")
	if err != nil || nas.Entity.Summary != "TrueNAS storage node" {
		t.Fatalf("nas refinement failed: (%+v, %v)", nas, err)
	}
	rules, err := cs.ListRules(ctx, "", "active")
	if err != nil || len(rules) != 1 || rules[0].Category != "lesson" {
		t.Fatalf("active rules = %+v (err=%v)", rules, err)
	}
	pending, err := cs.ListPendingReview(ctx)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending_review = %+v (err=%v)", pending, err)
	}

	// Verify TTL purge removed expired chunk (leaving 2 processed chunks)
	totAfter, unprocAfter, _ := ss.Stats(ctx)
	if totAfter != 2 || unprocAfter != 0 {
		t.Fatalf("post-Stage4 staging stats: tot=%d unproc=%d, want 2/0", totAfter, unprocAfter)
	}

	// 6. Test Review resolution for entity_review and refinement_review
	for _, p := range pending {
		if p.Category == "entity_review" {
			if err := ResolveReviewItem(ctx, cs, &p, "approve", ""); err != nil {
				t.Fatalf("approve entity_review: %v", err)
			}
		} else if p.Category == "refinement_review" {
			if err := ResolveReviewItem(ctx, cs, &p, "edit", "Approved edited jena summary"); err != nil {
				t.Fatalf("edit refinement_review: %v", err)
			}
		}
	}
	jena, err := cs.GetEntity(ctx, "jena")
	if err != nil || jena.Entity.Attributes["os"] != "ubuntu" || jena.Entity.Summary != "Approved edited jena summary" {
		t.Fatalf("reviewed jena mismatch: %+v (err=%v)", jena, err)
	}
	if rem, _ := cs.ListPendingReview(ctx); len(rem) != 0 {
		t.Fatalf("expected 0 pending reviews left, got %d", len(rem))
	}
}

func TestInteractiveReviewFlow(t *testing.T) {
	ctx := context.Background()
	cs, err := store.OpenCortex(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	c := 0.5
	for _, title := range []string{"rule-approve", "rule-edit", "rule-reject", "rule-skip"} {
		if _, err := cs.AddRule(ctx, store.AddRuleInput{
			Category:   "preference",
			Title:      title,
			Content:    "orig " + title,
			Scope:      "global",
			Confidence: &c,
			Source:     "digest_auto",
			Status:     "pending_review",
		}); err != nil {
			t.Fatal(err)
		}
	}

	input := "a\ne\nedited content\nr\ns\n"
	var out bytes.Buffer
	res, err := RunInteractiveReview(ctx, cs, strings.NewReader(input), &out)
	if err != nil {
		t.Fatalf("RunInteractiveReview: %v", err)
	}
	if res.Pending != 4 || res.Approved != 1 || res.Edited != 1 || res.Rejected != 1 || res.Skipped != 1 {
		t.Fatalf("unexpected interactive review result: %+v", res)
	}
	active, _ := cs.ListRules(ctx, "", "active")
	if len(active) != 2 {
		t.Fatalf("expected 2 active rules after interactive review, got %d", len(active))
	}
	rem, _ := cs.ListPendingReview(ctx)
	if len(rem) != 1 || rem[0].Title != "rule-skip" {
		t.Fatalf("expected rule-skip to remain pending, got %+v", rem)
	}
}

func TestUserDirectPreservationAliasMatchAndRuleNoDuplicate(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Core.DataDir = dataDir
	cfg.Pipeline.AutoMergeConfidence = 0.85
	cfg.Sync.Backend = "none"

	cs, err := store.OpenCortex(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	ss, err := store.OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// Seed user_direct entity jena with alias 10.45.0.21 and user_direct rule
	sum := "Authoritative homelab GPU host"
	if _, err := cs.SetEntity(ctx, store.SetEntityInput{
		CanonicalName: "jena",
		Type:          "host",
		Summary:       &sum,
		Attributes:    map[string]string{"os": "arch"},
		Aliases:       []string{"10.45.0.21"},
		Source:        "user_direct",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.AddRule(ctx, store.AddRuleInput{
		Category: "constraint",
		Title:    "No em-dashes",
		Content:  "Never use em-dashes.",
		Scope:    "global",
		Source:   "user_direct",
		Status:   "active",
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := ss.IngestChunks(ctx, "s1", "claude-code", "/repo", []store.ChunkInput{
		{Role: "user", Content: "check jena 10.45.0.21"},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Alias-matched candidate proposing differing summary/type must queue entity_review (no duplicate entity, no overwrite)
	//    AND identical user_direct rule must NOT duplicate.
	w1 := &mockWorker{
		resp: &DigestResponse{
			EntitiesUpsert: []EntityCandidate{
				{CanonicalName: "10.45.0.21", Type: "vm", Summary: "Overwritten VM summary", Confidence: 0.99},
			},
			RulesUpsert: []RuleCandidate{
				{Category: "constraint", Title: "No em-dashes", Content: "Never use em-dashes.", Scope: "global", Confidence: 0.99},
			},
		},
	}
	res1, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: w1})
	if err != nil {
		t.Fatalf("RunDigest 1: %v", err)
	}
	if res1.PendingQueued != 1 || res1.RulesMerged != 0 {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	ents, _ := cs.ListEntities(ctx, "")
	if len(ents) != 1 || ents[0].CanonicalName != "jena" || ents[0].Source != "user_direct" || ents[0].Summary != sum || ents[0].Type != "host" {
		t.Fatalf("user_direct entity mutated or duplicated: %+v", ents)
	}
	rules, _ := cs.ListRules(ctx, "", "all")
	if len(rules) != 1 {
		t.Fatalf("expected exactly 1 rule (no duplicate), got %d: %+v", len(rules), rules)
	}

	// 2. Alias-matched candidate with non-conflicting new attribute & alias (and matching/empty summary/type)
	//    merges into jena while preserving source="user_direct".
	if _, err := ss.IngestChunks(ctx, "s2", "claude-code", "/repo", []store.ChunkInput{
		{Role: "user", Content: "jena has 64GB RAM"},
	}); err != nil {
		t.Fatal(err)
	}
	w2 := &mockWorker{
		resp: &DigestResponse{
			EntitiesUpsert: []EntityCandidate{
				{CanonicalName: "10.45.0.21", Type: "host", Summary: sum, Attributes: map[string]string{"ram": "64GB"}, Aliases: []string{"jena.local"}, Confidence: 0.95},
			},
		},
	}
	res2, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: w2})
	if err != nil {
		t.Fatalf("RunDigest 2: %v", err)
	}
	if res2.EntitiesMerged != 1 {
		t.Fatalf("expected EntitiesMerged=1, got %+v", res2)
	}
	ents2, _ := cs.ListEntities(ctx, "")
	if len(ents2) != 1 || ents2[0].Source != "user_direct" || ents2[0].Attributes["ram"] != "64GB" || ents2[0].Attributes["os"] != "arch" {
		t.Fatalf("non-conflicting merge broke user_direct entity: %+v", ents2)
	}
	if gotAlias, err := cs.GetEntity(ctx, "jena.local"); err != nil || gotAlias.Entity.CanonicalName != "jena" {
		t.Fatalf("new alias jena.local not attached to jena: (%+v, %v)", gotAlias, err)
	}
}

type fakeCmdRunner struct {
	calls   []string
	crontab string
	systemd bool
}

func (f *fakeCmdRunner) Run(ctx context.Context, stdin string, name string, args ...string) (string, string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch name {
	case "systemctl":
		if !f.systemd {
			return "offline", "Failed to connect to bus", errors.New("exit 1")
		}
		if len(args) >= 2 && args[1] == "is-active" {
			return "active\n", "", nil
		}
		return "running\n", "", nil
	case "crontab":
		if len(args) == 1 && args[0] == "-l" {
			if f.crontab == "" {
				return "", "no crontab for user", errors.New("exit 1")
			}
			return f.crontab, "", nil
		}
		if len(args) == 1 && args[0] == "-" {
			f.crontab = stdin
			return "", "", nil
		}
	}
	return "", "", fmt.Errorf("unexpected cmd %s %v", name, args)
}

func TestScheduleSystemdAndCronBackends(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()

	// 1. Auto selects systemd when systemctl --user is running
	sysRunner := &fakeCmdRunner{systemd: true}
	be, err := ResolveSchedulerBackend(ctx, "auto", sysRunner, home)
	if err != nil || be.Name() != "systemd" {
		t.Fatalf("expected systemd backend, got (%v, %v)", be, err)
	}
	if err := be.Install(ctx, "0 */6 * * *", "/usr/local/bin/cortex", "/etc/cortex/config.toml"); err != nil {
		t.Fatalf("systemd install: %v", err)
	}
	timerFile := filepath.Join(home, ".config/systemd/user/cortex-digest.timer")
	if _, err := os.Stat(timerFile); err != nil {
		t.Fatalf("missing timer unit: %v", err)
	}
	st, err := be.Status(ctx)
	if err != nil || !st.Installed || !st.Active {
		t.Fatalf("systemd status: %+v (err=%v)", st, err)
	}
	if err := be.Uninstall(ctx); err != nil {
		t.Fatalf("systemd uninstall: %v", err)
	}
	if _, err := os.Stat(timerFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("timer file not removed on uninstall")
	}

	// 2. Auto falls back to cron when systemd is unavailable
	cronRunner := &fakeCmdRunner{systemd: false, crontab: "0 1 * * * /bin/backup\n"}
	be2, err := ResolveSchedulerBackend(ctx, "auto", cronRunner, home)
	if err != nil || be2.Name() != "cron" {
		t.Fatalf("expected cron fallback, got (%v, %v)", be2, err)
	}
	if err := be2.Install(ctx, "0 */6 * * *", "/usr/local/bin/cortex", "/etc/cortex/config.toml"); err != nil {
		t.Fatalf("cron install: %v", err)
	}
	st2, err := be2.Status(ctx)
	if err != nil || !st2.Installed || st2.Schedule != "0 */6 * * *" {
		t.Fatalf("cron status: %+v (err=%v)", st2, err)
	}
	if !strings.Contains(cronRunner.crontab, "/bin/backup") {
		t.Fatalf("cron install clobbered existing entry: %q", cronRunner.crontab)
	}
	if err := be2.Uninstall(ctx); err != nil {
		t.Fatalf("cron uninstall: %v", err)
	}
	if strings.Contains(cronRunner.crontab, cronTag) || !strings.Contains(cronRunner.crontab, "/bin/backup") {
		t.Fatalf("cron uninstall unexpected state: %q", cronRunner.crontab)
	}
}

func TestReviewDiffSafeEditConflictReconcileAndRejectionSuppression(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Core.DataDir = dataDir
	cfg.Pipeline.AutoMergeConfidence = 0.85
	cfg.Sync.Backend = "none"

	cs, err := store.OpenCortex(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	ss, err := store.OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	// Seed user_direct entity and rule.
	origSum := "Original user summary"
	if _, err := cs.SetEntity(ctx, store.SetEntityInput{
		CanonicalName: "jena",
		Type:          "host",
		Summary:       &origSum,
		Attributes:    map[string]string{"os": "arch"},
		Source:        "user_direct",
	}); err != nil {
		t.Fatal(err)
	}
	origRule, err := cs.AddRule(ctx, store.AddRuleInput{
		Category: "constraint",
		Title:    "Deploy rule",
		Content:  "Original constraint",
		Scope:    "global",
		Source:   "user_direct",
		Status:   "active",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Queue conflicting entity_review and conflicting rule proposal via digest.
	if _, err := ss.IngestChunks(ctx, "s-rev", "claude-code", "/repo", []store.ChunkInput{
		{Role: "user", Content: "conflicting updates"},
	}); err != nil {
		t.Fatal(err)
	}
	w := &mockWorker{
		resp: &DigestResponse{
			EntitiesUpsert: []EntityCandidate{
				{CanonicalName: "jena", Type: "vm", Summary: "Proposed VM", Attributes: map[string]string{"os": "ubuntu", "gpu": "4090"}, Confidence: 0.99},
			},
			RulesUpsert: []RuleCandidate{
				{Category: "constraint", Title: "Deploy rule", Content: "Updated constraint", Scope: "global", Confidence: 0.99},
			},
		},
	}
	res1, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: w})
	if err != nil || res1.PendingQueued != 2 {
		t.Fatalf("RunDigest 1 = (%+v, %v), want PendingQueued=2", res1, err)
	}

	// Interactive review renders diff lines and skips both.
	var outBuf bytes.Buffer
	if _, err := RunInteractiveReview(ctx, cs, strings.NewReader("s\ns\n"), &outBuf); err != nil {
		t.Fatalf("RunInteractiveReview skip: %v", err)
	}
	outText := outBuf.String()
	if !strings.Contains(outText, `diff attr[os]: "arch" -> "ubuntu"`) || !strings.Contains(outText, `diff rule`) {
		t.Fatalf("expected field-level diffs in review output:\n%s", outText)
	}

	pending, err := cs.ListPendingReview(ctx)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending = (%+v, %v), want 2", pending, err)
	}
	var entItem, ruleItem store.Rule
	for _, it := range pending {
		if it.Category == "entity_review" {
			entItem = it
		} else {
			ruleItem = it
		}
	}

	// Editing entity_review summary preserves user_direct source, type, and existing os="arch" while adding gpu="4090".
	if err := ResolveReviewItem(ctx, cs, &entItem, "edit", "Edited summary"); err != nil {
		t.Fatalf("ResolveReviewItem edit entity: %v", err)
	}
	jena, err := cs.GetEntity(ctx, "jena")
	if err != nil {
		t.Fatal(err)
	}
	if jena.Entity.Source != "user_direct" || jena.Entity.Type != "host" || jena.Entity.Summary != "Edited summary" || jena.Entity.Attributes["os"] != "arch" || jena.Entity.Attributes["gpu"] != "4090" {
		t.Fatalf("entity_review edit did not preserve user_direct fields cleanly: %+v", jena.Entity)
	}

	// Approving conflicting rule reconciles existing rule in place and preserves user_direct source.
	if err := ResolveReviewItem(ctx, cs, &ruleItem, "approve", ""); err != nil {
		t.Fatalf("ResolveReviewItem approve rule: %v", err)
	}
	activeRules, err := cs.ListRules(ctx, "", "active")
	if err != nil || len(activeRules) != 1 || activeRules[0].ID != origRule.ID || activeRules[0].Content != "Updated constraint" || activeRules[0].Source != "user_direct" {
		t.Fatalf("expected single reconciled active user_direct rule, got %+v (err=%v)", activeRules, err)
	}

	// Follow-up conflicting digest still queues both items instead of silently overwriting them.
	if _, err := ss.IngestChunks(ctx, "s-rev-conflict-again", "claude-code", "/repo", []store.ChunkInput{
		{Role: "user", Content: "second wave of conflicts"},
	}); err != nil {
		t.Fatal(err)
	}
	wConflictAgain := &mockWorker{
		resp: &DigestResponse{
			EntitiesUpsert: []EntityCandidate{
				{CanonicalName: "jena", Type: "container", Summary: "Should queue", Confidence: 0.99},
			},
			RulesUpsert: []RuleCandidate{
				{Category: "constraint", Title: "Deploy rule", Content: "Overwriting constraint", Scope: "global", Confidence: 0.99},
			},
		},
	}
	resConflict, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: wConflictAgain})
	if err != nil || resConflict.PendingQueued != 2 || resConflict.EntitiesMerged != 0 || resConflict.RulesMerged != 0 {
		t.Fatalf("expected follow-up conflicting digest to queue 2 items, got (%+v, %v)", resConflict, err)
	}

	// Reject a proposal and confirm both dry-run and live digest suppress re-queuing identical proposal, plus reopen works.
	rejRule, err := cs.AddRule(ctx, store.AddRuleInput{
		Category: "playbook", Title: "Rejected tip", Content: "Bad advice", Scope: "global", Source: "digest_auto", Status: "pending_review",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ResolveReviewItem(ctx, cs, rejRule, "reject", ""); err != nil {
		t.Fatal(err)
	}
	rejected, err := cs.ListRejectedReview(ctx)
	if err != nil || len(rejected) != 1 || rejected[0].ID != rejRule.ID {
		t.Fatalf("ListRejectedReview = (%+v, %v)", rejected, err)
	}

	if _, err := ss.IngestChunks(ctx, "s-rev-2", "claude-code", "/repo", []store.ChunkInput{
		{Role: "user", Content: "same rejected advice"},
	}); err != nil {
		t.Fatal(err)
	}
	w2 := &mockWorker{
		resp: &DigestResponse{
			RulesUpsert: []RuleCandidate{
				{Category: "playbook", Title: "Rejected tip", Content: "Bad advice", Scope: "global", Confidence: 0.50},
			},
		},
	}
	dryRes2, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: w2, DryRun: true})
	if err != nil || dryRes2.PendingQueued != 0 {
		t.Fatalf("expected dry-run rejected proposal suppressed (PendingQueued=0), got (%+v, %v)", dryRes2, err)
	}
	res2, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: w2})
	if err != nil || res2.PendingQueued != 0 {
		t.Fatalf("expected live rejected proposal suppressed (PendingQueued=0), got (%+v, %v)", res2, err)
	}

	reopened, err := cs.ReopenRejectedReview(ctx, rejRule.ID)
	if err != nil || reopened.Status != "pending_review" {
		t.Fatalf("ReopenRejectedReview = (%+v, %v)", reopened, err)
	}
}

type failingSystemdRunner struct {
	failOn string
	calls  []string
}

func (f *failingSystemdRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, string, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	if strings.Contains(cmd, f.failOn) {
		return "", "simulated failure", errors.New("exit 1")
	}
	return "running\n", "", nil
}

func TestCronToOnCalendarLinesAndSystemdRollback(t *testing.T) {
	cases := []struct {
		cron string
		want []string
	}{
		{"0 */6 * * *", []string{"*-*-* 00/6:00:00"}},
		{"30 2 * * 0", []string{"Sun *-*-* 02:30:00"}},
		{"15 9-17/2 1,15 * 1-5", []string{"*-*-01,15 09,11,13,15,17:15:00", "Mon..Fri *-*-* 09,11,13,15,17:15:00"}},
		{"0 0 1-7 * 1-5", []string{"*-*-01..07 00:00:00", "Mon..Fri *-*-* 00:00:00"}},
		{"0 0 * * 0-6", []string{"Mon..Sun *-*-* 00:00:00"}},
		{"0 0 * * 0-7", []string{"Mon..Sun *-*-* 00:00:00"}},
		{"0 0 * * 0-5", []string{"Sun,Mon..Fri *-*-* 00:00:00"}},
		{"0 0 * * 0-1", []string{"Sun,Mon *-*-* 00:00:00"}},
		{"0 0 * * 5-7", []string{"Fri..Sun *-*-* 00:00:00"}},
		{"5/15 * * * *", []string{"*-*-* *:05,20,35,50:00"}},
		{"0 0 * * 1/2", []string{"Mon,Wed,Fri,Sun *-*-* 00:00:00"}},
		{"0 0 * * 0/2", []string{"Sun,Tue,Thu,Sat *-*-* 00:00:00"}},
	}
	_, hasAnalyze := exec.LookPath("systemd-analyze")
	for _, tc := range cases {
		got, err := CronToOnCalendarLines(tc.cron)
		if err != nil {
			t.Fatalf("CronToOnCalendarLines(%q) err: %v", tc.cron, err)
		}
		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Fatalf("CronToOnCalendarLines(%q) = %v, want %v", tc.cron, got, tc.want)
		}
		if hasAnalyze == nil {
			for _, spec := range got {
				if out, err := exec.Command("systemd-analyze", "calendar", spec).CombinedOutput(); err != nil {
					t.Fatalf("systemd-analyze rejected %q (from %q): %v\n%s", spec, tc.cron, err, string(out))
				}
			}
		}
	}

	// Rollback removes newly created unit/timer files and reloads daemon if systemctl enable fails.
	home := t.TempDir()
	runner := &failingSystemdRunner{failOn: "enable"}
	be := &SystemdBackend{Runner: runner, HomeDir: home}
	if err := be.Install(context.Background(), "0 */6 * * *", "/usr/local/bin/cortex", "/etc/cortex/config.toml"); err == nil {
		t.Fatal("expected install error when systemctl enable fails")
	}
	for _, name := range []string{"cortex-digest.service", "cortex-digest.timer"} {
		p := filepath.Join(home, ".config/systemd/user", name)
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected orphan unit %s removed on failure, stat err=%v", p, err)
		}
	}
	reloads := 0
	for _, c := range runner.calls {
		if strings.Contains(c, "daemon-reload") {
			reloads++
		}
	}
	if reloads != 2 {
		t.Fatalf("expected daemon-reload to run twice (install + rollback), got %d calls: %v", reloads, runner.calls)
	}
}

func TestDigestDryRunMatchesLiveSameBatchRefinements(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Core.DataDir = dataDir
	cfg.Pipeline.AutoMergeConfidence = 0.85
	cfg.Pipeline.SelfImprove = true
	cfg.Sync.Backend = "none"

	cs, err := store.OpenCortex(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	ss, err := store.OpenStaging(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	if _, err := ss.IngestChunks(ctx, "s-parity", "claude-code", "/repo", []store.ChunkInput{
		{Role: "user", Content: "configured nas-01 and playbook rule"},
	}); err != nil {
		t.Fatal(err)
	}

	worker := &mockWorker{
		resp: &DigestResponse{
			EntitiesUpsert: []EntityCandidate{
				{CanonicalName: "nas-01", Type: "host", Summary: "Initial NAS summary", Confidence: 0.92},
			},
			RulesUpsert: []RuleCandidate{
				{Category: "playbook", Title: "Backup check", Content: "Run backup verify", Scope: "global", Confidence: 0.91},
			},
			Refinements: []Refinement{
				{TargetType: "entity", TargetNameOrID: "nas-01", UpdatedSummary: "Refined NAS summary", Confidence: 0.95},
				{TargetType: "rule", TargetNameOrID: "Backup check", UpdatedSummary: "Run backup verify with checksum", Confidence: 0.94},
			},
		},
	}

	dryRes, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: worker, DryRun: true})
	if err != nil {
		t.Fatalf("dry-run digest: %v", err)
	}
	liveRes, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Worker: worker, DryRun: false})
	if err != nil {
		t.Fatalf("live digest: %v", err)
	}

	if dryRes.EntitiesMerged != liveRes.EntitiesMerged ||
		dryRes.RulesMerged != liveRes.RulesMerged ||
		dryRes.LessonsMerged != liveRes.LessonsMerged ||
		dryRes.RefinementsMerged != liveRes.RefinementsMerged ||
		dryRes.PendingQueued != liveRes.PendingQueued {
		t.Fatalf("dry-run diverged from live:\n dry: %+v\nlive: %+v", dryRes, liveRes)
	}
	if dryRes.RefinementsMerged != 2 || dryRes.PendingQueued != 0 {
		t.Fatalf("expected 2 refinements merged and 0 pending, got dry=%+v", dryRes)
	}
}
