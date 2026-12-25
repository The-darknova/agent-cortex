package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testKeyring struct {
	store map[string]string
}

func (k *testKeyring) Get(s, a string) (string, error) {
	v, ok := k.store[s+"/"+a]
	if !ok {
		return "", errors.New("missing")
	}
	return v, nil
}
func (k *testKeyring) Set(s, a, v string) error { k.store[s+"/"+a] = v; return nil }
func (k *testKeyring) Delete(s, a string) error { delete(k.store, s+"/"+a); return nil }

type testClipboard struct {
	val     string
	cleared bool
}

func (c *testClipboard) ReadAndClear() (string, error) {
	v := c.val
	c.val = ""
	c.cleared = true
	return v, nil
}

type testTTY struct {
	answers [][]byte
	idx     int
	called  bool
}

func (t *testTTY) ReadPassphrase(prompt string) ([]byte, error) {
	t.called = true
	if t.idx >= len(t.answers) {
		return nil, errors.New("no tty input")
	}
	a := append([]byte(nil), t.answers[t.idx]...)
	t.idx++
	return a, nil
}

func runCLIWithApp(t *testing.T, app *App, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	app.Stdin = strings.NewReader(stdin)
	app.Stdout = &out
	app.Stderr = &errOut
	code := ExecuteArgsWithApp(app, args)
	return code, out.String(), errOut.String()
}

func TestPhase2SecretCommandsAndZeroPlaintextExport(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeTestConfig(t, tmp, "compact")
	t.Setenv("CORTEX_CONFIG", cfgPath)
	t.Setenv("CORTEX_PASSPHRASE", "phase2-master-pw")

	// Hard check: NO plaintext export subcommands exist under `secret`
	root := NewRootCmd(&App{})
	secretCmd, _, err := root.Find([]string{"secret"})
	if err != nil {
		t.Fatalf("find secret cmd: %v", err)
	}
	for _, forbidden := range []string{"get", "show", "dump", "export", "print", "cat"} {
		for _, sub := range secretCmd.Commands() {
			if sub.Name() == forbidden {
				t.Fatalf("forbidden plaintext export subcommand %q exists under secret", forbidden)
			}
		}
	}

	// Reject positional secret value args (exit 2)
	code, _, _ := runCLI(t, "", "secret", "set", "api_key", "my_plaintext_secret")
	if code != 2 {
		t.Fatalf("expected exit 2 for positional secret arg, got %d", code)
	}

	// Reject invalid key name (exit 2)
	code, _, _ = runCLI(t, "val", "secret", "set", "bad key!", "--stdin")
	if code != 2 {
		t.Fatalf("expected exit 2 for invalid key name, got %d", code)
	}

	// Set via --stdin
	code, out, errOut := runCLI(t, "s3cr3t/val+1=?", "secret", "set", "api_key", "--scope", "prod", "--desc", "API key", "--allow-bin", "sh", "--stdin")
	if code != 0 {
		t.Fatalf("secret set --stdin failed: code=%d err=%s", code, errOut)
	}
	if strings.Contains(out, "s3cr3t") {
		t.Fatalf("secret set leaked value: %s", out)
	}

	// Set via --from-clipboard
	cb := &testClipboard{val: "clip-secret-999"}
	app := &App{Clipboard: cb, Keyring: &testKeyring{store: map[string]string{}}}
	code, out, errOut = runCLIWithApp(t, app, "", "secret", "set", "clip_key", "--from-clipboard")
	if code != 0 || !cb.cleared || strings.Contains(out, "clip-secret") {
		t.Fatalf("secret set --from-clipboard failed: code=%d cleared=%v out=%q err=%s", code, cb.cleared, out, errOut)
	}

	// Malformed .env import fails with exit 2 without mutating vault
	badEnv := filepath.Join(tmp, "bad.env")
	if err := os.WriteFile(badEnv, []byte("OK_KEY=123\nMALFORMED_LINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runCLI(t, "", "secret", "import", badEnv)
	if code != 2 {
		t.Fatalf("expected exit 2 for malformed .env, got %d", code)
	}

	// Valid .env import
	goodEnv := filepath.Join(tmp, "good.env")
	if err := os.WriteFile(goodEnv, []byte("# comment\nexport DB_PASS='db!@#pass'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t, "", "secret", "import", goodEnv, "--scope", "db")
	if code != 0 || strings.Contains(out, "db!@#pass") {
		t.Fatalf("secret import failed or leaked: code=%d out=%q err=%s", code, out, errOut)
	}

	// secret list outputs metadata only
	code, out, errOut = runCLI(t, "", "--json", "secret", "list")
	if code != 0 {
		t.Fatalf("secret list failed: %s", errOut)
	}
	if strings.Contains(out, "s3cr3t") || strings.Contains(out, "clip-secret") || strings.Contains(out, "db!@#pass") {
		t.Fatalf("secret list leaked secret value: %s", out)
	}
	var listResp struct {
		Secrets []struct {
			Key string `json:"key"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Secrets) != 3 {
		t.Fatalf("unexpected secret list: %s (%v)", out, err)
	}

	// cortex index never triggers TTY prompt when reading vault
	t.Setenv("CORTEX_PASSPHRASE", "")
	tty := &testTTY{}
	idxApp := &App{Keyring: &testKeyring{store: map[string]string{}}, TTY: tty}
	code, out, errOut = runCLIWithApp(t, idxApp, "", "index")
	if code != 0 || tty.called {
		t.Fatalf("cortex index failed or prompted TTY: code=%d ttyCalled=%v out=%q err=%s", code, tty.called, out, errOut)
	}
}

func TestPhase2ExecBrokerMultiEncodingScrubbingAndPolicy(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := writeTestConfig(t, tmp, "compact")
	t.Setenv("CORTEX_CONFIG", cfgPath)
	t.Setenv("CORTEX_PASSPHRASE", "exec-test-pw")

	secretVal := "Top$ecret/42+abc"
	code, _, errOut := runCLI(t, secretVal, "secret", "set", "api_tok", "--allow-bin", "sh", "--stdin")
	if code != 0 {
		t.Fatalf("secret set failed: %s", errOut)
	}

	// Create target entity
	code, _, errOut = runCLI(t, "", "entity", "set", "prod-api", "--type", "service", "--summary", "Production endpoint")
	if code != 0 {
		t.Fatalf("entity set failed: %s", errOut)
	}

	// Run sh printing raw, base64, hex (lower/upper), url (query/path) forms to stdout and stderr
	script := `
raw="$TOK"
b64=$(printf "%s" "$TOK" | base64 -w0)
hex_low=$(printf "%s" "$TOK" | od -An -tx1 | tr -d ' \n')
hex_up=$(printf "%s" "$hex_low" | tr 'a-f' 'A-F')
printf "target=%s raw=%s b64=%s hex_l=%s hex_u=%s\n" "$CORTEX_TARGET_NAME" "$raw" "$b64" "$hex_low" "$hex_up"
printf "err=%s\n" "$raw" >&2
`
	code, out, errOut := runCLI(t, "", "exec", "--target", "prod-api", "--env", "TOK={{secret:api_tok}}", "--", "sh", "-c", script)
	if code != 0 {
		t.Fatalf("exec failed (code=%d): stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(out, "target=prod-api") {
		t.Fatalf("missing target env in stdout: %q", out)
	}
	forbidden := []string{
		secretVal,
		base64.StdEncoding.EncodeToString([]byte(secretVal)),
		hex.EncodeToString([]byte(secretVal)),
		strings.ToUpper(hex.EncodeToString([]byte(secretVal))),
		url.QueryEscape(secretVal),
		url.PathEscape(secretVal),
	}
	for _, f := range forbidden {
		if strings.Contains(out, f) || strings.Contains(errOut, f) {
			t.Fatalf("leaked secret encoding %q: stdout=%q stderr=%q", f, out, errOut)
		}
	}
	if !strings.Contains(out, "[REDACTED:api_tok]") || !strings.Contains(errOut, "err=[REDACTED:api_tok]") {
		t.Fatalf("expected redaction markers, got stdout=%q stderr=%q", out, errOut)
	}

	// --stdin-secret delivers raw secret to child stdin (and scrubs it if echoed back)
	code, out, errOut = runCLI(t, "", "exec", "--stdin-secret", "api_tok", "--", "sh", "-c", `val=$(cat); printf "len=%d val=%s\n" "${#val}" "$val"`)
	if code != 0 || strings.Contains(out, secretVal) || !strings.Contains(out, "len=16 val=[REDACTED:api_tok]") {
		t.Fatalf("stdin-secret test failed: code=%d out=%q err=%s", code, out, errOut)
	}

	// Disallowed binary exits 3
	code, _, _ = runCLI(t, "", "exec", "--env", "TOK={{secret:api_tok}}", "--", "cat", "/dev/null")
	if code != 3 {
		t.Fatalf("expected exit 3 for disallowed binary, got %d", code)
	}

	// Missing --target exits 1
	code, _, _ = runCLI(t, "", "exec", "--target", "nonexistent", "--", "sh", "-c", "true")
	if code != 1 {
		t.Fatalf("expected exit 1 for missing --target, got %d", code)
	}

	// Non-zero child exit code propagated silently without extra error line
	code, out, errOut = runCLI(t, "", "exec", "--env", "TOK={{secret:api_tok}}", "--", "sh", "-c", `printf "%s" "$TOK" >&2; exit 17`)
	if code != 17 || errOut != "[REDACTED:api_tok]" {
		t.Fatalf("expected exit 17 and scrubbed stderr, got code=%d stderr=%q", code, errOut)
	}
}
