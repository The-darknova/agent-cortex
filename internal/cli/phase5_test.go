package cli

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase5SkillTokenCapAndDocsHygiene(t *testing.T) {
	// Resolve repo root from internal/cli
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	skillPath := filepath.Join(repoRoot, "skills", "SKILL.md")
	skillBytes, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatalf("read skills/SKILL.md: %v", err)
	}
	skillText := string(skillBytes)
	wordEst := int(math.Ceil(float64(len(strings.Fields(skillText))) * 1.35))
	charEst := int(math.Ceil(float64(len(skillText)) / 4.0))
	if wordEst >= 200 || charEst >= 200 {
		t.Fatalf("skills/SKILL.md exceeded 200 tokens (wordEst=%d, charEst=%d):\n%s", wordEst, charEst, skillText)
	}
	if wordEst > 160 || charEst > 160 {
		t.Logf("note: SKILL.md token estimate wordEst=%d charEst=%d", wordEst, charEst)
	}

	docFiles := []string{
		skillPath,
		filepath.Join(repoRoot, "README.md"),
		filepath.Join(repoRoot, "docs", "architecture.md"),
		filepath.Join(repoRoot, "docs", "security.md"),
		filepath.Join(repoRoot, "docs", "sync.md"),
	}
	for _, p := range docFiles {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if strings.Contains(string(b), "—") {
			t.Fatalf("%s contains forbidden em-dash", p)
		}
	}
}

func TestPhase5HarnessCLIAndInteractiveReviewJSONGuard(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeTestConfig(t, tmp, "compact")
	t.Setenv("CORTEX_CONFIG", cfgPath)

	// harness list --json
	code, out, errOut := runCLI(t, "", "--json", "harness", "list")
	if code != 0 {
		t.Fatalf("harness list failed: %s", errOut)
	}
	var listResp struct {
		Harnesses []struct {
			Name string `json:"name"`
		} `json:"harnesses"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Harnesses) != 4 {
		t.Fatalf("unexpected harness list: %s (%v)", out, err)
	}

	// harness print claude-code
	code, out, errOut = runCLI(t, "", "harness", "print", "claude-code")
	if code != 0 || !strings.Contains(out, "cortex ingest") {
		t.Fatalf("harness print failed: code=%d out=%q err=%s", code, out, errOut)
	}

	// harness install codex --dir <tmp>
	hookDir := filepath.Join(tmp, "hooks-out")
	code, out, errOut = runCLI(t, "", "--json", "harness", "install", "codex", "--dir", hookDir)
	if code != 0 {
		t.Fatalf("harness install failed: %s", errOut)
	}
	var instResp struct {
		ScriptPath  string `json:"script_path"`
		SnippetPath string `json:"snippet_path"`
	}
	if err := json.Unmarshal([]byte(out), &instResp); err != nil {
		t.Fatalf("unmarshal harness install: %v", err)
	}
	fi, err := os.Stat(instResp.ScriptPath)
	if err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("installed hook script missing or not executable: (%v, %v)", fi, err)
	}

	// Unknown harness -> exit 2
	code, _, _ = runCLI(t, "", "harness", "print", "nope")
	if code != 2 {
		t.Fatalf("expected exit 2 for unknown harness, got %d", code)
	}

	// Interactive `review --json` rejected cleanly with exit 2 and valid JSON on stderr
	code, out, errOut = runCLI(t, "", "--json", "review")
	if code != 2 || strings.TrimSpace(out) != "" {
		t.Fatalf("expected exit 2 and empty stdout for interactive review --json, got code=%d out=%q err=%q", code, out, errOut)
	}
	var errJSON map[string]any
	if err := json.Unmarshal([]byte(errOut), &errJSON); err != nil {
		t.Fatalf("expected valid JSON error on stderr, got %q: %v", errOut, err)
	}
}
