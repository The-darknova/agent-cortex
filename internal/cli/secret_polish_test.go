package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/vault"
)

func TestSecretCLIPolishFlagsAndTamperExit3(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	cfg := "[core]\ndata_dir = \"" + dataDir + "\"\n[secrets]\nunlock_method = \"passphrase\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORTEX_PASSPHRASE", "polish-pw")

	// Empty --allow-bin "" rejected with exit 2.
	var out, errBuf bytes.Buffer
	code := ExecuteArgs([]string{"--config", cfgPath, "secret", "set", "k1", "--allow-bin", "", "--stdin"}, strings.NewReader("secret123"), &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "--clear-allow-bins") {
		t.Fatalf("empty --allow-bin = code %d err=%q, want 2", code, errBuf.String())
	}

	// --description alias and --raw preserving trailing newline.
	out.Reset()
	errBuf.Reset()
	code = ExecuteArgs([]string{"--config", cfgPath, "secret", "set", "raw_key", "--description", "My desc", "--allow-bin", "sh", "--stdin", "--raw"}, strings.NewReader("line1\nline2\n"), &out, &errBuf)
	if code != 0 {
		t.Fatalf("secret set --description --raw failed: code=%d err=%q", code, errBuf.String())
	}

	vaultPath := filepath.Join(dataDir, "vault.enc")
	v, err := vault.Open(vaultPath, "CHK", vault.PassphraseOptions{UnlockMethod: "passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	e, ok := v.Get("raw_key")
	v.Close()
	if !ok || e.Value != "line1\nline2\n" || e.Description != "My desc" || len(e.AllowedBins) != 1 {
		t.Fatalf("unexpected raw_key entry: %+v (ok=%v)", e, ok)
	}

	// --clear-allow-bins explicitly clears allowlist.
	out.Reset()
	errBuf.Reset()
	code = ExecuteArgs([]string{"--config", cfgPath, "secret", "set", "raw_key", "--clear-allow-bins", "--stdin", "--raw"}, strings.NewReader("line1\nline2\n"), &out, &errBuf)
	if code != 0 {
		t.Fatalf("secret set --clear-allow-bins failed: code=%d err=%q", code, errBuf.String())
	}
	v, err = vault.Open(vaultPath, "CHK", vault.PassphraseOptions{UnlockMethod: "passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	e, _ = v.Get("raw_key")
	v.Close()
	if len(e.AllowedBins) != 0 {
		t.Fatalf("expected allowed_bins cleared, got %v", e.AllowedBins)
	}

	// Tampered magic header returns exit code 3 (matching tag/salt tamper).
	raw, _ := os.ReadFile(vaultPath)
	raw[0] = 'X'
	if err := os.WriteFile(vaultPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = ExecuteArgs([]string{"--config", cfgPath, "secret", "list"}, strings.NewReader(""), &out, &errBuf)
	if code != 3 {
		t.Fatalf("tampered magic header exit = %d, want 3 (err=%q)", code, errBuf.String())
	}
}
