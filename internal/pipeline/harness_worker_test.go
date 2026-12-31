package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

func TestBuildHarnessCommandArgs(t *testing.T) {
	cases := []struct {
		harness string
		model   string
		extra   []string
		wantSub []string
	}{
		{"agy", "gemini-3-flash", []string{"--effort", "low"}, []string{"--output-format", "text", "--disable-slash-commands", "--sandbox", "--model", "gemini-3-flash", "--effort", "low"}},
		{"claude", "sonnet", nil, []string{"--print", "--no-session-persistence", "--tools", "", "--model", "sonnet"}},
		{"codex", "", nil, []string{"exec", "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "-o", "/tmp/out.txt", "-"}},
		{"gemini", "gemini-2.5-flash", nil, []string{"-p", "", "--output-format", "text", "--model", "gemini-2.5-flash"}},
	}
	for _, tc := range cases {
		args, err := BuildHarnessCommandArgs(tc.harness, tc.model, tc.extra, "/tmp/out.txt")
		if err != nil {
			t.Fatalf("%s: unexpected err: %v", tc.harness, err)
		}
		joined := strings.Join(args, "\x00")
		for _, want := range tc.wantSub {
			if !strings.Contains(joined, want) {
				t.Fatalf("%s: args %v missing %q", tc.harness, args, want)
			}
		}
	}

	if _, err := BuildHarnessCommandArgs("agy", "--evil", nil, ""); err == nil {
		t.Fatal("expected leading '-' model to be rejected")
	}
	if _, err := BuildHarnessCommandArgs("unknown", "", nil, ""); err == nil {
		t.Fatal("expected unknown harness to be rejected")
	}
}

func TestHarnessWorkerClientConsolidateAndSecurity(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "fake-harness.sh")
	recordFile := filepath.Join(dir, "recorded.txt")

	script := `#!/usr/bin/env bash
set -euo pipefail
{
  echo "PWD=$PWD"
  echo "ARGS=$*"
  echo "SUBPROC=${CORTEX_DIGEST_SUBPROCESS:-unset}"
  echo "PASS=${CORTEX_PASSPHRASE:-stripped}"
  echo "LLMKEY=${CORTEX_LLM_KEY:-stripped}"
  echo "TURSO=${CORTEX_TURSO_TOKEN:-stripped}"
  echo "STDIN_START"
  cat
  echo ""
  echo "STDIN_END"
} > "` + recordFile + `"

OUT_FILE=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then OUT_FILE="$a"; fi
  prev="$a"
done

JSON='{"entities_upsert":[{"canonical_name":"gpu-box","type":"host","summary":"Local GPU server","attributes":{"os":"arch"},"aliases":["gpu1"],"confidence":0.95}],"rules_upsert":[],"lessons_learned":[],"refinements":[]}'
if [ -n "$OUT_FILE" ]; then
  printf '%s' "$JSON" > "$OUT_FILE"
  echo "codex progress noise"
else
  echo "Sure! Here is the JSON:"
  printf '\x60\x60\x60json\n'
  echo "$JSON"
  printf '\x60\x60\x60\n'
fi
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CORTEX_PASSPHRASE", "top-secret-pw")
	t.Setenv("CORTEX_LLM_KEY", "secret-llm-key")
	t.Setenv("CORTEX_TURSO_TOKEN", "secret-turso")

	for _, h := range []string{"agy", "claude-code", "codex", "gemini-cli"} {
		t.Run(h, func(t *testing.T) {
			client := &HarnessWorkerClient{
				Harness: h,
				Binary:  scriptPath,
				Model:   "",
				Timeout: 10 * time.Second,
			}
			resp, err := client.Consolidate(context.Background(), DigestRequest{
				Chunks: []DigestChunk{{ChunkID: "c1", Content: "gpu-box runs arch linux"}},
			})
			if err != nil {
				t.Fatalf("Consolidate(%s) failed: %v", h, err)
			}
			if len(resp.EntitiesUpsert) != 1 || resp.EntitiesUpsert[0].CanonicalName != "gpu-box" {
				t.Fatalf("unexpected response for %s: %+v", h, resp)
			}

			recBytes, err := os.ReadFile(recordFile)
			if err != nil {
				t.Fatal(err)
			}
			rec := string(recBytes)
			for _, must := range []string{
				"SUBPROC=1",
				"PASS=stripped",
				"LLMKEY=stripped",
				"TURSO=stripped",
				"gpu-box runs arch linux",
			} {
				if !strings.Contains(rec, must) {
					t.Fatalf("%s: expected %q in recorded invocation:\n%s", h, must, rec)
				}
			}
			if h == "agy" {
				for _, agyMust := range []string{"--print=", "--sandbox"} {
					if !strings.Contains(rec, agyMust) {
						t.Fatalf("agy: expected %q in recorded invocation:\n%s", agyMust, rec)
					}
				}
			}
		})
	}
}

func TestHarnessWorkerAgyLargePromptFallback(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "fake-agy.sh")
	recordFile := filepath.Join(dir, "recorded.txt")

	script := `#!/usr/bin/env bash
set -euo pipefail
{
  echo "ARGS=$*"
  if [ -f "$PWD/prompt.txt" ]; then
    echo "PROMPT_FILE=present"
    cat "$PWD/prompt.txt"
  else
    echo "PROMPT_FILE=missing"
  fi
} > "` + recordFile + `"
printf '{"entities_upsert":[],"rules_upsert":[],"lessons_learned":[],"refinements":[]}\n'
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	marker := "LARGE_PROMPT_MARKER_" + strings.Repeat("x", maxAgyInlinePromptBytes+1024)
	client := &HarnessWorkerClient{
		Harness: "agy",
		Binary:  scriptPath,
		Timeout: 10 * time.Second,
	}
	if _, err := client.Consolidate(context.Background(), DigestRequest{
		Chunks: []DigestChunk{{ChunkID: "c-large", Content: marker}},
	}); err != nil {
		t.Fatalf("Consolidate(agy large) failed: %v", err)
	}

	recBytes, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatal(err)
	}
	rec := string(recBytes)
	for _, must := range []string{"PROMPT_FILE=present", "--print=Read prompt.txt", "LARGE_PROMPT_MARKER_"} {
		if !strings.Contains(rec, must) {
			t.Fatalf("expected %q in recorded invocation (len=%d)", must, len(rec))
		}
	}
}

func TestHarnessWorkerClientRunDigestIntegration(t *testing.T) {
	tmp := t.TempDir()
	scriptPath := filepath.Join(tmp, "fake-claude.sh")
	script := `#!/usr/bin/env bash
cat >/dev/null
printf '{"entities_upsert":[{"canonical_name":"alpha-node","type":"host","summary":"Primary build host","confidence":0.95}],"rules_upsert":[],"lessons_learned":[],"refinements":[]}\n'
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Core.DataDir = tmp
	cfg.Pipeline.WorkerProvider = "harness"
	cfg.Pipeline.WorkerHarness = "claude"
	cfg.Pipeline.WorkerHarnessBin = scriptPath
	cfg.Pipeline.WorkerModel = ""

	cs, err := store.OpenCortex(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	ss, err := store.OpenStaging(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()

	ctx := context.Background()
	if _, err := ss.IngestChunks(ctx, "s1", "claude-code", "/repo", []store.ChunkInput{
		{Role: "user", Content: "alpha-node is our primary build host"},
	}); err != nil {
		t.Fatal(err)
	}

	res, err := RunDigest(ctx, cfg, cs, ss, DigestOptions{Now: true})
	if err != nil {
		t.Fatalf("RunDigest failed: %v", err)
	}
	if res.EntitiesMerged != 1 {
		t.Fatalf("expected 1 entity merged, got %+v", res)
	}
	ent, err := cs.GetEntity(ctx, "alpha-node")
	if err != nil || ent.Entity.Summary != "Primary build host" {
		t.Fatalf("GetEntity(alpha-node) = (%+v, %v)", ent, err)
	}
}
