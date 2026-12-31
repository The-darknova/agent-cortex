package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func findDoctorCheck(t *testing.T, checks []DoctorCheck, name string) DoctorCheck {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("missing doctor check %q in %+v", name, checks)
	return DoctorCheck{}
}

func TestDoctorInvalidAndMissingExplicitConfig(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "xdg-data"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg-config"))

	badCfg := filepath.Join(tmp, "bad-config.toml")
	if err := os.WriteFile(badCfg, []byte("unknown_key = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Invalid config reports [fail] config and exits 1 in compact mode.
	var out, errBuf bytes.Buffer
	if code := ExecuteArgs([]string{"--config", badCfg, "doctor"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("invalid config compact exit = %d, want 1 (out=%q err=%q)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "[fail] config:") || !strings.Contains(out.String(), "unknown_key") || !strings.Contains(out.String(), "status=fail") {
		t.Fatalf("unexpected invalid config compact output:\n%s", out.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected empty stderr on invalid config compact doctor, got %q", errBuf.String())
	}

	// Invalid config reports status=fail in JSON mode with exit 1.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", badCfg, "--json", "doctor"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("invalid config json exit = %d, want 1 (out=%q err=%q)", code, out.String(), errBuf.String())
	}
	var resp struct {
		Status string        `json:"status"`
		Checks []DoctorCheck `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid doctor json: %v (%s)", err, out.String())
	}
	cfgCheck := findDoctorCheck(t, resp.Checks, "config")
	if resp.Status != "fail" || cfgCheck.Status != "fail" || !strings.Contains(cfgCheck.Detail, "unknown_key") {
		t.Fatalf("unexpected invalid config json response: %+v", resp)
	}

	// Missing explicit --config reports fail with exit 1.
	missingCfg := filepath.Join(tmp, "does-not-exist.toml")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", missingCfg, "--json", "doctor"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("missing explicit config exit = %d, want 1 (out=%q err=%q)", code, out.String(), errBuf.String())
	}
	resp = struct {
		Status string        `json:"status"`
		Checks []DoctorCheck `json:"checks"`
	}{}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid doctor json: %v (%s)", err, out.String())
	}
	cfgCheck = findDoctorCheck(t, resp.Checks, "config")
	if resp.Status != "fail" || cfgCheck.Status != "fail" || !strings.Contains(cfgCheck.Detail, "not found") {
		t.Fatalf("unexpected missing explicit config json response: %+v", resp)
	}
}

func TestDoctorVaultValidationAndSilentDecrypt(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	cfg := "[core]\ndata_dir = \"" + dataDir + "\"\n[pipeline]\nworker_provider = \"ollama\"\n[secrets]\nunlock_method = \"passphrase\"\n[sync]\nbackend = \"none\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORTEX_PASSPHRASE", "correct-vault-pass")

	var out, errBuf bytes.Buffer
	if code := ExecuteArgs([]string{"--config", cfgPath, "init"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init failed: code=%d err=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "set", "api_tok", "--stdin"}, strings.NewReader("vault-secret-value-xyz"), &out, &errBuf); code != 0 {
		t.Fatalf("secret set failed: code=%d err=%s", code, errBuf.String())
	}

	vaultPath := filepath.Join(dataDir, "vault.enc")
	validBlob, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}

	// Valid vault + correct passphrase succeeds without leaking secrets.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "doctor"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("valid vault doctor failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "[ok] vault: CRTXV1 mode=0600 silent_unlock=ok") {
		t.Fatalf("expected ok vault line, got:\n%s", out.String())
	}
	if strings.Contains(out.String(), "correct-vault-pass") || strings.Contains(out.String(), "vault-secret-value-xyz") {
		t.Fatalf("doctor leaked vault passphrase or secret value!")
	}

	// Valid vault + wrong passphrase fails with exit 1 without leaking secrets.
	t.Setenv("CORTEX_PASSPHRASE", "wrong-vault-pass")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "--json", "doctor"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("wrong passphrase exit = %d, want 1 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var resp struct {
		Status string        `json:"status"`
		Checks []DoctorCheck `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid doctor json: %v (%s)", err, out.String())
	}
	vc := findDoctorCheck(t, resp.Checks, "vault")
	if resp.Status != "fail" || vc.Status != "fail" || !strings.Contains(vc.Detail, "silent unlock failed") {
		t.Fatalf("unexpected wrong passphrase response: %+v", resp)
	}
	if strings.Contains(out.String(), "wrong-vault-pass") || strings.Contains(out.String(), "vault-secret-value-xyz") {
		t.Fatalf("doctor leaked sensitive values on auth failure!")
	}

	// Valid-length tampered ciphertext + correct passphrase fails with exit 1.
	tampered := append([]byte(nil), validBlob...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(vaultPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORTEX_PASSPHRASE", "correct-vault-pass")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "--json", "doctor"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("tampered ciphertext exit = %d, want 1 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	resp.Status = ""
	resp.Checks = nil
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid doctor json: %v (%s)", err, out.String())
	}
	vc = findDoctorCheck(t, resp.Checks, "vault")
	if resp.Status != "fail" || vc.Status != "fail" || !strings.Contains(vc.Detail, "silent unlock failed") {
		t.Fatalf("unexpected tampered ciphertext response: %+v", resp)
	}

	// Truncated CRTXV1 envelope fails with exit 1 both with and without a passphrase.
	if err := os.WriteFile(vaultPath, []byte("CRTXV1corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pw   string
	}{
		{"with passphrase", "wrong-vault-pass"},
		{"without passphrase", ""},
	} {
		t.Setenv("CORTEX_PASSPHRASE", tc.pw)
		out.Reset()
		errBuf.Reset()
		if code := ExecuteArgs([]string{"--config", cfgPath, "--json", "doctor"}, strings.NewReader(""), &out, &errBuf); code != 1 {
			t.Fatalf("truncated vault (%s) exit = %d, want 1 (out=%s err=%s)", tc.name, code, out.String(), errBuf.String())
		}
		resp.Status = ""
		resp.Checks = nil
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("invalid doctor json (%s): %v (%s)", tc.name, err, out.String())
		}
		vc = findDoctorCheck(t, resp.Checks, "vault")
		if resp.Status != "fail" || vc.Status != "fail" || !strings.Contains(vc.Detail, "truncated CRTXV1 envelope") {
			t.Fatalf("unexpected truncated vault (%s) response: %+v", tc.name, resp)
		}
	}
}

func TestDoctorCheckRemoteLLMProbeStatus(t *testing.T) {
	statusCode := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tags" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(statusCode)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	cfg := "[core]\ndata_dir = \"" + dataDir + "\"\n" +
		"[pipeline]\nworker_provider = \"ollama\"\nworker_base_url = \"" + srv.URL + "\"\n" +
		"[sync]\nbackend = \"none\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := ExecuteArgs([]string{"--config", cfgPath, "init"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init failed: code=%d err=%s", code, errBuf.String())
	}

	for _, tc := range []struct {
		name       string
		code       int
		wantStatus string
		wantSubstr string
	}{
		{"http 200 ok", http.StatusOK, "ok", "remote HTTP 200"},
		{"http 404 warn", http.StatusNotFound, "warn", "remote HTTP 404"},
		{"http 500 warn", http.StatusInternalServerError, "warn", "remote HTTP 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statusCode = tc.code
			out.Reset()
			errBuf.Reset()
			if exitCode := ExecuteArgs([]string{"--config", cfgPath, "--json", "doctor", "--check-remote"}, strings.NewReader(""), &out, &errBuf); exitCode != 0 {
				t.Fatalf("doctor --check-remote exit = %d, want 0 (out=%s err=%s)", exitCode, out.String(), errBuf.String())
			}
			var resp struct {
				Status string        `json:"status"`
				Checks []DoctorCheck `json:"checks"`
			}
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("invalid doctor json: %v (%s)", err, out.String())
			}
			lc := findDoctorCheck(t, resp.Checks, "llm_worker")
			if lc.Status != tc.wantStatus || !strings.Contains(lc.Detail, tc.wantSubstr) {
				t.Fatalf("llm_worker = %+v, want status=%q detail containing %q", lc, tc.wantStatus, tc.wantSubstr)
			}
		})
	}
}

func TestDoctorHarnessWorkerCheck(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	cfgPath := filepath.Join(tmp, "config.toml")
	fakeBin := filepath.Join(tmp, "fake-agy")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[core]\ndata_dir = \"" + dataDir + "\"\n[pipeline]\nworker_provider = \"harness\"\nworker_harness = \"agy\"\nworker_harness_bin = \"" + fakeBin + "\"\n[secrets]\nunlock_method = \"passphrase\"\n[sync]\nbackend = \"none\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := ExecuteArgs([]string{"--config", cfgPath, "init"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init failed: code=%d err=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "--json", "doctor"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("doctor failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var resp struct {
		Checks []DoctorCheck `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid doctor json: %v (%s)", err, out.String())
	}
	lc := findDoctorCheck(t, resp.Checks, "llm_worker")
	if lc.Status != "ok" || !strings.Contains(lc.Detail, "provider=harness") || !strings.Contains(lc.Detail, "harness=agy") {
		t.Fatalf("llm_worker = %+v, want ok harness=agy", lc)
	}
}

func TestDoctorAndCLILocalSync(t *testing.T) {
	t.Setenv("CORTEX_PASSPHRASE", "local-cli-sync-pass")
	tmp := t.TempDir()
	hubDir := filepath.Join(tmp, "hub")
	dataA := filepath.Join(tmp, "data-a")
	dataB := filepath.Join(tmp, "data-b")
	cfgA := filepath.Join(tmp, "a.toml")
	cfgB := filepath.Join(tmp, "b.toml")

	makeCfg := func(dataDir, localDir string) string {
		return "[core]\ndata_dir = \"" + dataDir + "\"\n" +
			"[secrets]\nunlock_method = \"passphrase\"\n" +
			"[sync]\nbackend = \"local\"\nlocal_dir = \"" + localDir + "\"\nencrypt_remote_db = true\n"
	}
	if err := os.WriteFile(cfgA, []byte(makeCfg(dataA, hubDir)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgB, []byte(makeCfg(dataB, hubDir)), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := ExecuteArgs(args, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	if code, _, errOut := run("--config", cfgA, "init"); code != 0 {
		t.Fatalf("init A failed: %s", errOut)
	}
	if code, _, errOut := run("--config", cfgB, "init"); code != 0 {
		t.Fatalf("init B failed: %s", errOut)
	}
	if code, out, errOut := run("--config", cfgA, "--json", "doctor", "--check-remote"); code != 0 {
		t.Fatalf("doctor A failed: code=%d out=%s err=%s", code, out, errOut)
	} else {
		var resp struct {
			Checks []DoctorCheck `json:"checks"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatal(err)
		}
		sc := findDoctorCheck(t, resp.Checks, "sync")
		if sc.Status != "ok" || !strings.Contains(sc.Detail, "backend=local") {
			t.Fatalf("sync check = %+v, want ok backend=local", sc)
		}
	}

	// Push from A, pull from B, verify entity arrived.
	if code, _, errOut := run("--config", cfgA, "entity", "set", "hub-host", "--type", "host", "--summary", "Synced locally"); code != 0 {
		t.Fatalf("entity set failed: %s", errOut)
	}
	if code, _, errOut := run("--config", cfgA, "sync", "push"); code != 0 {
		t.Fatalf("sync push A failed: %s", errOut)
	}
	if code, _, errOut := run("--config", cfgB, "sync", "pull"); code != 0 {
		t.Fatalf("sync pull B failed: %s", errOut)
	}
	if code, out, errOut := run("--config", cfgB, "entity", "get", "hub-host"); code != 0 || !strings.Contains(out, "Synced locally") {
		t.Fatalf("entity get B failed: code=%d out=%q err=%s", code, out, errOut)
	}
}
