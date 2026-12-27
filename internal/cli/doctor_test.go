package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/vault"
)

func TestDoctorCommandCompactJSONAndFailureExit(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	cfg := "[core]\ndata_dir = \"" + dataDir + "\"\n[pipeline]\nworker_provider = \"gemini\"\nworker_api_key_env = \"TEST_DOCTOR_LLM_KEY\"\n[secrets]\nunlock_method = \"passphrase\"\n[sync]\nbackend = \"none\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_DOCTOR_LLM_KEY", "super-secret-llm-key-value")
	t.Setenv("CORTEX_PASSPHRASE", "super-secret-vault-pass")

	var out, errBuf bytes.Buffer
	if code := ExecuteArgs([]string{"--config", cfgPath, "init"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init failed: code=%d err=%s", code, errBuf.String())
	}

	// Clean workspace passes doctor (exit 0) in compact and JSON modes without leaking secrets.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "doctor"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("doctor compact failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "[ok] cortex_db:") || !strings.Contains(out.String(), "[ok] staging_db:") || !strings.Contains(out.String(), "[ok] sync: disabled") {
		t.Fatalf("unexpected doctor compact output:\n%s", out.String())
	}
	if strings.Contains(out.String(), "super-secret-llm-key-value") || strings.Contains(out.String(), "super-secret-vault-pass") {
		t.Fatalf("doctor leaked secret env value!")
	}

	// Permissive vault.enc warns but exits 0.
	vaultPath := filepath.Join(dataDir, "vault.enc")
	v, err := vault.Open(vaultPath, "DOC1", vault.PassphraseOptions{UnlockMethod: "passphrase", CreateIfMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if err := os.Chmod(vaultPath, 0o644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "--json", "doctor"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("doctor json warn failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var resp struct {
		Status string        `json:"status"`
		Checks []DoctorCheck `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid doctor json: %v (%s)", err, out.String())
	}
	if resp.Status != "warn" {
		t.Fatalf("expected warn status for 0644 vault.enc, got %+v", resp)
	}

	// Corrupted vault.enc magic header fails with exit 1.
	if err := os.WriteFile(vaultPath, []byte("BADHDR1234"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "--json", "doctor"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on corrupted vault header, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Status != "fail" {
		t.Fatalf("expected fail status json, got %s (%v)", out.String(), err)
	}
}
