package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/execproxy"
)

func TestExecTargetScopeAndAuditLog(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	writeCfg := func(audit bool) {
		t.Helper()
		auditStr := "false"
		if audit {
			auditStr = "true"
		}
		cfg := "[core]\ndata_dir = \"" + dataDir + "\"\n[secrets]\nunlock_method = \"passphrase\"\naudit_log = " + auditStr + "\n"
		if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CORTEX_PASSPHRASE", "exec-policy-pw")
	writeCfg(false)

	var out, errBuf bytes.Buffer
	mustRun := func(stdin string, args ...string) {
		t.Helper()
		out.Reset()
		errBuf.Reset()
		full := append([]string{"--config", cfgPath}, args...)
		if code := ExecuteArgs(full, strings.NewReader(stdin), &out, &errBuf); code != 0 {
			t.Fatalf("%v failed: code=%d err=%s", args, code, errBuf.String())
		}
	}

	mustRun("", "entity", "set", "prod-api", "--type", "service", "--alias", "api01")
	mustRun("", "entity", "set", "dev-api", "--type", "service")
	mustRun("super-secret-prod-token", "secret", "set", "prod_tok", "--scope", "prod-api", "--allow-bin", "sh", "--stdin")

	// Mismatched target scope exits 3 before spawning child.
	out.Reset()
	errBuf.Reset()
	code := ExecuteArgs([]string{"--config", cfgPath, "exec", "--target", "dev-api", "--env", "TOK={{secret:prod_tok}}", "--", "sh", "-c", "echo SHOULD_NOT_RUN"}, strings.NewReader(""), &out, &errBuf)
	if code != 3 || strings.Contains(out.String(), "SHOULD_NOT_RUN") || !strings.Contains(errBuf.String(), "does not match target entity") {
		t.Fatalf("mismatched scope = code %d out=%q err=%q, want 3", code, out.String(), errBuf.String())
	}

	// Matching alias succeeds and does not create audit log when audit_log = false.
	mustRun("", "exec", "--target", "api01", "--env", "TOK={{secret:prod_tok}}", "--", "sh", "-c", "echo ok")
	auditPath := filepath.Join(dataDir, "exec_audit.jsonl")
	if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
		t.Fatalf("expected no audit log when audit_log=false, err=%v", err)
	}

	// Enable audit_log = true: run non-echoing (redacted=false) and echoing (redacted=true) executions.
	writeCfg(true)
	mustRun("", "exec", "--target", "api01", "--env", "TOK={{secret:prod_tok}}", "--", "sh", "-c", "echo clean_output")
	mustRun("", "exec", "--target", "prod-api", "--env", "TOK={{secret:prod_tok}}", "--", "sh", "-c", "printf '%s\\n' \"$TOK\"")

	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode = %04o, want 0600", info.Mode().Perm())
	}
	if strings.Contains(string(rawAudit), "super-secret-prod-token") {
		t.Fatalf("audit log leaked plaintext secret!")
	}
	lines := strings.Split(strings.TrimSpace(string(rawAudit)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 audit records, got %d:\n%s", len(lines), string(rawAudit))
	}
	var r1, r2 execproxy.ExecAuditRecord
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &r2); err != nil {
		t.Fatal(err)
	}
	if r1.Target != "prod-api" || r1.ExitCode != 0 || r1.Redacted || len(r1.Keys) != 1 || r1.Keys[0] != "prod_tok" {
		t.Fatalf("unexpected first audit record: %+v", r1)
	}
	if r2.Target != "prod-api" || r2.ExitCode != 0 || !r2.Redacted || len(r2.Keys) != 1 || r2.Keys[0] != "prod_tok" {
		t.Fatalf("unexpected second audit record: %+v", r2)
	}
}
