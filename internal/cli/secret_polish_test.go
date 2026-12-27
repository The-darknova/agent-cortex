package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/vault"
)

type rotateTestKeyring struct {
	data   map[string]string
	setErr error
}

func (k *rotateTestKeyring) Get(service, account string) (string, error) {
	v, ok := k.data[service+"/"+account]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

func (k *rotateTestKeyring) Set(service, account, value string) error {
	if k.setErr != nil {
		return k.setErr
	}
	k.data[service+"/"+account] = value
	return nil
}

func (k *rotateTestKeyring) Delete(service, account string) error {
	delete(k.data, service+"/"+account)
	return nil
}

type rotateTestTTY struct {
	inputs [][]byte
	idx    int
}

func (t *rotateTestTTY) ReadPassphrase(prompt string) ([]byte, error) {
	if t.idx >= len(t.inputs) {
		return nil, errors.New("no tty input")
	}
	out := append([]byte(nil), t.inputs[t.idx]...)
	t.idx++
	return out, nil
}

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

func TestSecretRotatePassphraseCLI(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	writeCfg := func(unlock, syncSection string) {
		t.Helper()
		cfg := "[core]\ndata_dir = \"" + dataDir + "\"\n[secrets]\nunlock_method = \"" + unlock + "\"\n" + syncSection
		if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg("os_keyring", "[sync]\nbackend = \"none\"\n")

	// Missing vault -> exit 1.
	var out, errBuf bytes.Buffer
	t.Setenv("CORTEX_PASSPHRASE", "old-pw-1")
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "rotate-passphrase", "--stdin"}, strings.NewReader("new-pw-1"), &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "vault not found") {
		t.Fatalf("missing vault = code %d err=%q, want 1", code, errBuf.String())
	}

	// Positional arg rejected with exit 2.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "rotate-passphrase", "badarg"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("positional arg = code %d err=%q, want 2", code, errBuf.String())
	}

	// Seed secret using initial passphrase.
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "set", "api_tok", "--stdin"}, strings.NewReader("super-secret-value"), &out, &errBuf); code != 0 {
		t.Fatalf("secret set failed: code=%d err=%q", code, errBuf.String())
	}

	// Wrong current passphrase -> exit 3.
	t.Setenv("CORTEX_PASSPHRASE", "wrong-pw")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "rotate-passphrase", "--stdin"}, strings.NewReader("new-pw-1"), &out, &errBuf); code != 3 {
		t.Fatalf("wrong current passphrase = code %d err=%q, want 3", code, errBuf.String())
	}

	// Interactive TTY via os_keyring: mismatch -> exit 3, leaves keyring and vault unchanged.
	t.Setenv("CORTEX_PASSPHRASE", "")
	kr := &rotateTestKeyring{data: map[string]string{vault.KeyringService + "/" + vault.KeyringAccount: "old-pw-1"}}
	out.Reset()
	errBuf.Reset()
	app := &App{
		Stdin:   strings.NewReader(""),
		Stdout:  &out,
		Stderr:  &errBuf,
		Keyring: kr,
		TTY:     &rotateTestTTY{inputs: [][]byte{[]byte("new-pw-2"), []byte("different")}},
	}
	if code := ExecuteArgsWithApp(app, []string{"--config", cfgPath, "secret", "rotate-passphrase"}); code != 3 {
		t.Fatalf("mismatch tty = code %d err=%q, want 3", code, errBuf.String())
	}
	if got := kr.data[vault.KeyringService+"/"+vault.KeyringAccount]; got != "old-pw-1" {
		t.Fatalf("keyring changed after failed rotation: %q", got)
	}

	// Interactive TTY via os_keyring: matching confirmation updates vault and keyring.
	out.Reset()
	errBuf.Reset()
	app = &App{
		Stdin:   strings.NewReader(""),
		Stdout:  &out,
		Stderr:  &errBuf,
		Keyring: kr,
		TTY:     &rotateTestTTY{inputs: [][]byte{[]byte("new-pw-2"), []byte("new-pw-2")}},
	}
	if code := ExecuteArgsWithApp(app, []string{"--config", cfgPath, "secret", "rotate-passphrase"}); code != 0 {
		t.Fatalf("interactive rotate failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "status=ok rotated=true secrets=1 keyring_updated=true") {
		t.Fatalf("unexpected rotate compact output: %q", out.String())
	}
	if got := kr.data[vault.KeyringService+"/"+vault.KeyringAccount]; got != "new-pw-2" {
		t.Fatalf("keyring not updated: %q", got)
	}
	if strings.Contains(out.String()+errBuf.String(), "old-pw-1") || strings.Contains(out.String()+errBuf.String(), "new-pw-2") || strings.Contains(out.String()+errBuf.String(), "super-secret-value") {
		t.Fatalf("output leaked sensitive values")
	}

	// Empty --stdin rejected with exit 2.
	t.Setenv("CORTEX_PASSPHRASE", "new-pw-2")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "passwd", "--stdin"}, strings.NewReader("\r\n"), &out, &errBuf); code != 2 {
		t.Fatalf("empty stdin = code %d err=%q, want 2", code, errBuf.String())
	}

	// Alias `passwd --stdin --json` with configured ssh sync emits sync_notice without leaking secrets.
	writeCfg("passphrase", "[sync]\nbackend = \"ssh\"\nssh_host = \"sync.example.com\"\n")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "--json", "secret", "passwd", "--stdin"}, strings.NewReader("new-pw-3\n"), &out, &errBuf); code != 0 {
		t.Fatalf("passwd --stdin --json failed: code=%d err=%q", code, errBuf.String())
	}
	var jsonRes map[string]any
	if err := json.Unmarshal(out.Bytes(), &jsonRes); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, out.String())
	}
	if jsonRes["status"] != "ok" || jsonRes["rotated"] != true || jsonRes["secrets"] != float64(1) || jsonRes["keyring_updated"] != false {
		t.Fatalf("unexpected json response: %+v", jsonRes)
	}
	if notice, _ := jsonRes["sync_notice"].(string); !strings.Contains(notice, "cortex sync push") {
		t.Fatalf("expected sync_notice mentioning cortex sync push, got %+v", jsonRes)
	}
	if strings.Contains(out.String()+errBuf.String(), "new-pw-2") || strings.Contains(out.String()+errBuf.String(), "new-pw-3") || strings.Contains(out.String()+errBuf.String(), "super-secret-value") {
		t.Fatalf("json output leaked sensitive values")
	}

	// Compact mode with configured ssh sync prints note on stderr.
	t.Setenv("CORTEX_PASSPHRASE", "new-pw-3")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "rotate-passphrase", "--stdin"}, strings.NewReader("new-pw-4\n"), &out, &errBuf); code != 0 {
		t.Fatalf("compact rotate with sync failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "note: remote sync is configured") {
		t.Fatalf("expected sync note on stderr, got %q", errBuf.String())
	}

	// Failing keyring Set still exits 0 and rotates vault on disk.
	writeCfg("os_keyring", "[sync]\nbackend = \"none\"\n")
	t.Setenv("CORTEX_PASSPHRASE", "")
	failKR := &rotateTestKeyring{
		data:   map[string]string{vault.KeyringService + "/" + vault.KeyringAccount: "new-pw-4"},
		setErr: errors.New("keyring locked"),
	}
	out.Reset()
	errBuf.Reset()
	app = &App{
		Stdin:   strings.NewReader("new-pw-5\n"),
		Stdout:  &out,
		Stderr:  &errBuf,
		Keyring: failKR,
	}
	if code := ExecuteArgsWithApp(app, []string{"--config", cfgPath, "--json", "secret", "rotate-passphrase", "--stdin"}); code != 0 {
		t.Fatalf("rotate with failing keyring Set failed: code=%d err=%q", code, errBuf.String())
	}
	var krFailRes map[string]any
	if err := json.Unmarshal(out.Bytes(), &krFailRes); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, out.String())
	}
	if krFailRes["keyring_updated"] != false || !strings.Contains(krFailRes["keyring_warning"].(string), "keyring locked") {
		t.Fatalf("unexpected keyring failure response: %+v", krFailRes)
	}
	t.Setenv("CORTEX_PASSPHRASE", "new-pw-4")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "list"}, strings.NewReader(""), &out, &errBuf); code != 3 {
		t.Fatalf("old passphrase still opened vault after rotation: code=%d err=%q", code, errBuf.String())
	}
	t.Setenv("CORTEX_PASSPHRASE", "new-pw-5")
	out.Reset()
	errBuf.Reset()
	if code := ExecuteArgs([]string{"--config", cfgPath, "secret", "list"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "api_tok") {
		t.Fatalf("new passphrase failed to list secret: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
