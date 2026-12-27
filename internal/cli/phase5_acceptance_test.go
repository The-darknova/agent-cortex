package cli_test

import (
	"encoding/json"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase5BlackBoxAcceptance(t *testing.T) {
	cortexBin := buildCortexBinary(t)

	t.Run("HarnessListPrintInstallAndLiveHookExecution", func(t *testing.T) {
		h := newAcceptanceHarness(t, cortexBin)
		if r := h.run("", "init"); r.Code != 0 {
			t.Fatalf("init failed: %s", r.Stderr)
		}

		// List harnesses (--compact & --json)
		res := h.run("", "harness", "list")
		if res.Code != 0 {
			t.Fatalf("harness list compact failed: %s", res.Stderr)
		}
		res = h.run("", "--json", "harness", "list")
		if res.Code != 0 {
			t.Fatalf("harness list json failed: %s", res.Stderr)
		}
		var listResp struct {
			Harnesses []struct {
				Name string `json:"name"`
			} `json:"harnesses"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &listResp); err != nil || len(listResp.Harnesses) != 4 {
			t.Fatalf("expected 4 harnesses, got %s (%v)", res.Stdout, err)
		}

		installedScripts := make(map[string]string)
		for _, name := range []string{"claude-code", "gemini-cli", "codex", "generic"} {
			pRes := h.run("", "harness", "print", name)
			if pRes.Code != 0 || !strings.Contains(pRes.Stdout, "cortex ingest") {
				t.Fatalf("harness print %s failed: code=%d out=%q err=%s", name, pRes.Code, pRes.Stdout, pRes.Stderr)
			}

			destDir := filepath.Join(t.TempDir(), name)
			iRes := h.run("", "--json", "harness", "install", name, "--dir", destDir)
			if iRes.Code != 0 {
				t.Fatalf("harness install %s failed: %s", name, iRes.Stderr)
			}
			var inst struct {
				ScriptPath  string `json:"script_path"`
				SnippetPath string `json:"snippet_path"`
			}
			if err := json.Unmarshal([]byte(iRes.Stdout), &inst); err != nil {
				t.Fatal(err)
			}
			assertPerm(t, inst.ScriptPath, 0o755)
			if _, err := os.Stat(inst.SnippetPath); err != nil {
				t.Fatalf("missing snippet %s: %v", inst.SnippetPath, err)
			}
			installedScripts[name] = inst.ScriptPath
		}

		// Unknown harness -> exit 2
		if r := h.run("", "harness", "print", "nonexistent"); r.Code != 2 {
			t.Fatalf("expected exit 2 for unknown harness, got %d", r.Code)
		}

		// Execute the installed generic and claude-code hook scripts with compiled `cortex` on PATH!
		hookEnv := []string{
			"HOME=" + h.homeDir,
			"XDG_CONFIG_HOME=" + h.xdgConfig,
			"PATH=" + filepath.Dir(cortexBin) + ":" + os.Getenv("PATH"),
		}

		genCmd := exec.Command(installedScripts["generic"], "sess-gen-hook", "sh", "-c", "echo generic_hook_sentinel_99")
		genCmd.Env = hookEnv
		if out, err := genCmd.CombinedOutput(); err != nil {
			t.Fatalf("generic hook failed: %v\n%s", err, string(out))
		}

		claudeCmd := exec.Command(installedScripts["claude-code"])
		claudeCmd.Env = append(append([]string(nil), hookEnv...), "CLAUDE_SESSION_ID=sess-claude-hook")
		claudeCmd.Stdin = strings.NewReader("claude_hook_sentinel_77 via hook")
		if out, err := claudeCmd.CombinedOutput(); err != nil {
			t.Fatalf("claude hook failed: %v\n%s", err, string(out))
		}

		// Verify both hook invocations actually ingested into staging.db!
		if r := h.run("", "--json", "log", "search", "generic_hook_sentinel_99", "--harness", "generic"); r.Code != 0 || !strings.Contains(r.Stdout, "sess-gen-hook") {
			t.Fatalf("generic hook did not ingest turn: code=%d out=%q err=%s", r.Code, r.Stdout, r.Stderr)
		}
		if r := h.run("", "--json", "log", "search", "claude_hook_sentinel_77", "--harness", "claude-code"); r.Code != 0 || !strings.Contains(r.Stdout, "sess-claude-hook") {
			t.Fatalf("claude hook did not ingest turn: code=%d out=%q err=%s", r.Code, r.Stdout, r.Stderr)
		}
	})

	t.Run("SkillAndIndexStrictlyUnder200Tokens", func(t *testing.T) {
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		skillBytes, err := os.ReadFile(filepath.Join(repoRoot, "skills", "SKILL.md"))
		if err != nil {
			t.Fatal(err)
		}
		agentSkillBytes, err := os.ReadFile(filepath.Join(repoRoot, ".agents", "skills", "agent-cortex", "SKILL.md"))
		if err != nil {
			t.Fatalf("missing .agents/skills/agent-cortex/SKILL.md: %v", err)
		}
		if string(skillBytes) != string(agentSkillBytes) {
			t.Fatalf("skills/SKILL.md and .agents/skills/agent-cortex/SKILL.md diverged")
		}
		for _, path := range []string{"skills/SKILL.md", ".agents/skills/agent-cortex/SKILL.md"} {
			text := string(skillBytes)
			if strings.Contains(text, "—") {
				t.Fatalf("%s contains forbidden em-dash", path)
			}
			wordEst := int(math.Ceil(float64(len(strings.Fields(text))) * 1.35))
			charEst := int(math.Ceil(float64(len(text)) / 4.0))
			if wordEst >= 200 || charEst >= 200 {
				t.Fatalf("%s exceeded 200 tokens (wordEst=%d, charEst=%d)", path, wordEst, charEst)
			}
		}

		h := newAcceptanceHarness(t, cortexBin)
		if r := h.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		for _, name := range []string{"host-a", "host-b", "svc-c"} {
			_ = h.run("", "entity", "set", name, "--type", "host", "--summary", "Test node")
			_ = h.run("", "remember", "Always validate changes for "+name, "--type", "constraint", "--name", "rule-"+name)
		}
		_ = h.run("sample staging chunk", "ingest", "--harness", "generic", "--session", "s-idx", "--stdin")

		res := h.run("", "index")
		if res.Code != 0 {
			t.Fatalf("cortex index failed: %s", res.Stderr)
		}
		idxWordEst := int(math.Ceil(float64(len(strings.Fields(res.Stdout))) * 1.35))
		idxCharEst := int(math.Ceil(float64(len(res.Stdout)) / 4.0))
		if idxWordEst >= 200 || idxCharEst >= 200 {
			t.Fatalf("cortex index exceeded 200 tokens (wordEst=%d, charEst=%d):\n%s", idxWordEst, idxCharEst, res.Stdout)
		}
	})

	t.Run("DocsPresenceAndNoEmDashes", func(t *testing.T) {
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		for _, rel := range []string{
			"README.md",
			"skills/SKILL.md",
			"docs/architecture.md",
			"docs/security.md",
			"docs/sync.md",
		} {
			raw, err := os.ReadFile(filepath.Join(repoRoot, rel))
			if err != nil {
				t.Fatalf("missing doc %s: %v", rel, err)
			}
			if len(strings.TrimSpace(string(raw))) == 0 {
				t.Fatalf("empty doc %s", rel)
			}
			if strings.Contains(string(raw), "—") {
				t.Fatalf("%s contains forbidden em-dash", rel)
			}
		}
	})

	t.Run("ReviewInteractiveJSONGuardVsListJSON", func(t *testing.T) {
		h := newAcceptanceHarness(t, cortexBin)
		if r := h.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}

		// Interactive `cortex review --json` must exit 2 with empty stdout and valid JSON error on stderr.
		res := h.run("", "--json", "review")
		if res.Code != 2 || strings.TrimSpace(res.Stdout) != "" {
			t.Fatalf("expected exit 2 and empty stdout for interactive review --json, got code=%d out=%q err=%q", res.Code, res.Stdout, res.Stderr)
		}
		var errJSON map[string]any
		if err := json.Unmarshal([]byte(res.Stderr), &errJSON); err != nil {
			t.Fatalf("expected valid JSON error on stderr, got %q: %v", res.Stderr, err)
		}

		// `cortex review --list --json` must exit 0 with single valid JSON on stdout.
		res = h.run("", "review", "--list", "--json")
		if res.Code != 0 {
			t.Fatalf("review --list --json failed: code=%d err=%s", res.Code, res.Stderr)
		}
		var listJSON struct {
			Pending []any `json:"pending"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &listJSON); err != nil {
			t.Fatalf("invalid JSON from review --list --json: %v\n%s", err, res.Stdout)
		}
	})

	t.Run("StaticBinaryBuildAndLddCheck", func(t *testing.T) {
		outBin := filepath.Join(t.TempDir(), "cortex-static")
		buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", outBin, "../../cmd/cortex")
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("static build failed: %v\n%s", err, string(out))
		}

		helpCmd := exec.Command(outBin, "--help")
		if out, err := helpCmd.CombinedOutput(); err != nil {
			t.Fatalf("static binary --help failed: %v\n%s", err, string(out))
		}

		if lddPath, err := exec.LookPath("ldd"); err == nil {
			lddOut, _ := exec.Command(lddPath, outBin).CombinedOutput()
			txt := strings.ToLower(string(lddOut))
			if !strings.Contains(txt, "not a dynamic executable") && !strings.Contains(txt, "statically linked") {
				t.Fatalf("expected static binary from ldd, got:\n%s", string(lddOut))
			}
		}
	})
}
