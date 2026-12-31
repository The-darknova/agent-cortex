package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

const (
	defaultHarnessWorkerTimeout = 180 * time.Second
	maxHarnessOutputBytes       = 8 * 1024 * 1024
	maxAgyInlinePromptBytes     = 100 * 1024
)

var harnessStrippedEnvVars = map[string]struct{}{
	"CORTEX_PASSPHRASE":        {},
	"CORTEX_LLM_KEY":           {},
	"CORTEX_S3_ACCESS_KEY":     {},
	"CORTEX_S3_SECRET_KEY":     {},
	"CORTEX_TURSO_TOKEN":       {},
	"CORTEX_SSH_KEY_PASSPHRASE": {},
}

// HarnessWorkerClient delegates Stage 2 consolidation to a local AI CLI harness
// (agy, claude-code, codex, or gemini-cli) using the user's existing subscription auth.
type HarnessWorkerClient struct {
	Harness   string
	Binary    string
	Model     string
	ExtraArgs []string
	Timeout   time.Duration
}

// ResolveHarnessBinary locates the executable for a supported worker harness.
func ResolveHarnessBinary(harness, overrideBin string) (string, error) {
	nh := config.NormalizeWorkerHarness(harness)
	var defaultBin string
	switch nh {
	case "agy":
		defaultBin = "agy"
	case "claude-code":
		defaultBin = "claude"
	case "codex":
		defaultBin = "codex"
	case "gemini-cli":
		defaultBin = "gemini"
	default:
		return "", fmt.Errorf("unsupported worker_harness %q (expected agy, claude-code, codex, or gemini-cli)", harness)
	}

	target := strings.TrimSpace(overrideBin)
	if target == "" {
		target = defaultBin
	}
	if strings.ContainsRune(target, filepath.Separator) {
		info, err := os.Stat(target)
		if err != nil {
			return "", fmt.Errorf("harness binary %q: %w", target, err)
		}
		if info.IsDir() {
			return "", fmt.Errorf("harness binary %q is a directory", target)
		}
		return target, nil
	}
	lp, err := exec.LookPath(target)
	if err != nil {
		return "", fmt.Errorf("harness binary %q not found in PATH: %w", target, err)
	}
	return lp, nil
}

// BuildHarnessCommandArgs constructs non-interactive, read-only/tool-restricted CLI args
// for the given canonical harness worker.
func BuildHarnessCommandArgs(harness, model string, extraArgs []string, outputFile string) ([]string, error) {
	nh := config.NormalizeWorkerHarness(harness)
	model = strings.TrimSpace(model)
	if strings.HasPrefix(model, "-") {
		return nil, fmt.Errorf("invalid worker_model %q: must not start with '-'", model)
	}

	var args []string
	switch nh {
	case "agy":
		args = []string{"--output-format", "text", "--disable-slash-commands", "--sandbox"}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, extraArgs...)
	case "claude-code":
		args = []string{"--print", "--output-format", "text", "--no-session-persistence", "--tools", ""}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, extraArgs...)
	case "codex":
		args = []string{"exec", "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "--color", "never", "-o", outputFile}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, extraArgs...)
		args = append(args, "-")
	case "gemini-cli":
		args = []string{"-p", "", "--output-format", "text"}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args, extraArgs...)
	default:
		return nil, fmt.Errorf("unsupported worker_harness %q", harness)
	}
	return args, nil
}

func (c *HarnessWorkerClient) Consolidate(ctx context.Context, req DigestRequest) (*DigestResponse, error) {
	nh := config.NormalizeWorkerHarness(c.Harness)
	binPath, err := ResolveHarnessBinary(nh, c.Binary)
	if err != nil {
		return nil, err
	}

	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	prompt := consolidationSystemPrompt +
		"\n\nRespond ONLY with a single valid JSON object matching the schema above. Do not invoke tools, edit files, or add prose outside the JSON.\n\nINPUT:\n" +
		string(reqBytes)

	tmpDir, err := os.MkdirTemp("", "cortex-worker-*")
	if err != nil {
		return nil, fmt.Errorf("create harness worker temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	_ = os.Chmod(tmpDir, 0o700)

	outputFile := filepath.Join(tmpDir, "last-message.txt")
	args, err := BuildHarnessCommandArgs(nh, c.Model, c.ExtraArgs, outputFile)
	if err != nil {
		return nil, err
	}
	if nh == "agy" {
		if len(prompt) <= maxAgyInlinePromptBytes {
			args = append(args, "--print="+prompt)
		} else {
			promptFile := filepath.Join(tmpDir, "prompt.txt")
			if werr := os.WriteFile(promptFile, []byte(prompt), 0o600); werr != nil {
				return nil, fmt.Errorf("write agy prompt file: %w", werr)
			}
			args = append(args, "--print=Read prompt.txt in the current working directory and follow all instructions in it. Respond ONLY with a single valid JSON object matching the schema.")
		}
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultHarnessWorkerTimeout
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, binPath, args...)
	cmd.Dir = tmpDir
	cmd.Stdin = strings.NewReader(prompt)
	cmd.Env = buildHarnessWorkerEnv()
	cmd.WaitDelay = 3 * time.Second
	setupWorkerProcessGroup(cmd)

	stdoutBuf := &limitedBuffer{limit: maxHarnessOutputBytes}
	stderrBuf := &limitedBuffer{limit: maxHarnessOutputBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(store.StripANSI(stderrBuf.String()))
		if detail == "" {
			detail = strings.TrimSpace(store.StripANSI(stdoutBuf.String()))
		}
		if len(detail) > 512 {
			detail = detail[:512] + "..."
		}
		if detail != "" {
			return nil, fmt.Errorf("harness worker %s failed: %w: %s", nh, err, detail)
		}
		return nil, fmt.Errorf("harness worker %s failed: %w", nh, err)
	}

	rawOut := stdoutBuf.String()
	if nh == "codex" {
		if b, rerr := os.ReadFile(outputFile); rerr == nil && len(bytes.TrimSpace(b)) > 0 {
			rawOut = string(b)
		}
	}
	if strings.TrimSpace(rawOut) == "" {
		return nil, fmt.Errorf("harness worker %s returned empty output", nh)
	}

	if resp, derr := decodeDigestResponse(rawOut); derr == nil {
		return resp, nil
	} else if extracted, ok := extractOutermostJSONObject(rawOut); ok {
		if resp2, derr2 := decodeDigestResponse(extracted); derr2 == nil {
			return resp2, nil
		} else {
			return nil, derr2
		}
	} else {
		return nil, derr
	}
}

func buildHarnessWorkerEnv() []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, drop := harnessStrippedEnvVars[k]; drop {
			continue
		}
		if k == "CORTEX_DIGEST_SUBPROCESS" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "CORTEX_DIGEST_SUBPROCESS=1")
	return env
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		b.truncated = true
		_, _ = b.buf.Write(p[:rem])
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

// extractOutermostJSONObject extracts the first balanced JSON object {...} from text
// while ignoring braces inside quoted JSON strings.
func extractOutermostJSONObject(s string) (string, bool) {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return "", false
	}
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1], true
			}
		}
	}
	return "", false
}

var _ WorkerClient = (*HarnessWorkerClient)(nil)
var _ = errors.New
