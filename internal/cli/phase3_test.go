package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/pipeline"
)

type cliFakeRunner struct {
	crontab string
}

func (f *cliFakeRunner) Run(ctx context.Context, stdin string, name string, args ...string) (string, string, error) {
	switch name {
	case "systemctl":
		return "offline", "no bus", errors.New("exit 1")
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
	return "", "", fmt.Errorf("unexpected %s %v", name, args)
}

func TestPhase3DigestReviewAndScheduleCLI(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	cfgPath := filepath.Join(tmp, "config.toml")

	// Mock OpenAI worker server returning one high-confidence lesson and one low-confidence rule
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := pipeline.DigestResponse{
			EntitiesUpsert: []pipeline.EntityCandidate{
				{CanonicalName: "docker-host", Type: "host", Summary: "Docker build machine", Confidence: 0.92},
			},
			RulesUpsert: []pipeline.RuleCandidate{
				{Category: "constraint", Title: "Low conf rule", Content: "Maybe avoid flag X", Scope: "global", Confidence: 0.40},
			},
			LessonsLearned: []pipeline.LessonCandidate{
				{Title: "Retry with --network=host", Content: "Use --network=host when build DNS fails.", Scope: "docker", Confidence: 0.95},
			},
		}
		b, _ := json.Marshal(resp)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{
				map[string]any{"message": map[string]any{"content": string(b)}},
			},
		})
	}))
	defer srv.Close()

	cfgBody := fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
worker_provider = "openai"
worker_model = "gpt-4o-mini"
worker_base_url = %q
auto_merge_confidence = 0.85
self_improve = true

[sync]
backend = "none"
auto_sync_on_digest = true
`, dataDir, srv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORTEX_CONFIG", cfgPath)
	t.Setenv("CORTEX_LLM_KEY", "test-key")

	// Ingest error-to-recovery turns
	jsonl := filepath.Join(tmp, "turns.jsonl")
	content := `{"role":"tool","tool_name":"docker","exit_code":255,"content":"docker build failed DNS lookup"}
{"role":"tool","tool_name":"docker","exit_code":0,"content":"docker build --network=host succeeded"}
`
	if err := os.WriteFile(jsonl, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(t, "", "ingest", "--harness", "claude-code", "--session", "s-p3", "--file", jsonl)
	if code != 0 {
		t.Fatalf("ingest failed: %s", errOut)
	}

	// Dry-run digest
	code, out, errOut := runCLI(t, "", "--json", "digest", "--dry-run")
	if code != 0 {
		t.Fatalf("digest --dry-run failed: %s", errOut)
	}
	var dry pipeline.DigestResult
	if err := json.Unmarshal([]byte(out), &dry); err != nil || !dry.DryRun || dry.RecoveryHints != 1 {
		t.Fatalf("unexpected dry-run result: %s (%v)", out, err)
	}

	// Real digest
	code, out, errOut = runCLI(t, "", "--json", "digest", "--now")
	if code != 0 {
		t.Fatalf("digest --now failed: %s", errOut)
	}
	var res pipeline.DigestResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.EntitiesMerged != 1 || res.LessonsMerged != 1 || res.PendingQueued != 1 {
		t.Fatalf("unexpected digest result: %s (%v)", out, err)
	}

	// Review --list
	code, out, errOut = runCLI(t, "", "--json", "review", "--list")
	if code != 0 {
		t.Fatalf("review --list failed: %s", errOut)
	}
	var listResp struct {
		Pending []struct {
			ID string `json:"id"`
		} `json:"pending"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Pending) != 1 {
		t.Fatalf("unexpected review list: %s (%v)", out, err)
	}
	pendingID := listResp.Pending[0].ID

	// Review --approve
	code, _, errOut = runCLI(t, "", "review", "--approve", pendingID)
	if code != 0 {
		t.Fatalf("review --approve failed: %s", errOut)
	}

	// Rule list now shows both active lesson and approved constraint
	code, out, errOut = runCLI(t, "", "rule", "list")
	if code != 0 || !strings.Contains(out, "Low conf rule") || !strings.Contains(out, "Retry with --network=host") {
		t.Fatalf("rule list after review = (code=%d, out=%q, err=%s)", code, out, errOut)
	}

	// Schedule install/status/uninstall via injectable runner
	runner := &cliFakeRunner{}
	app := &App{CmdRunner: runner, HomeDir: tmp}
	code, out, errOut = runCLIWithApp(t, app, "", "schedule", "install")
	if code != 0 || !strings.Contains(out, "backend=cron") {
		t.Fatalf("schedule install = (code=%d, out=%q, err=%s)", code, out, errOut)
	}
	code, out, errOut = runCLIWithApp(t, app, "", "schedule", "status")
	if code != 0 || !strings.Contains(out, "installed=true") {
		t.Fatalf("schedule status = (code=%d, out=%q, err=%s)", code, out, errOut)
	}
	code, out, errOut = runCLIWithApp(t, app, "", "schedule", "uninstall")
	if code != 0 || !strings.Contains(out, "status=uninstalled") {
		t.Fatalf("schedule uninstall = (code=%d, out=%q, err=%s)", code, out, errOut)
	}
}
