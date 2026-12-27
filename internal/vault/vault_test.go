package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memKeyring struct {
	data map[string]string
}

func newMemKeyring() *memKeyring {
	return &memKeyring{data: make(map[string]string)}
}

func (m *memKeyring) Get(service, account string) (string, error) {
	v, ok := m.data[service+"/"+account]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

func (m *memKeyring) Set(service, account, value string) error {
	m.data[service+"/"+account] = value
	return nil
}

func (m *memKeyring) Delete(service, account string) error {
	delete(m.data, service+"/"+account)
	return nil
}

type fakeTTY struct {
	responses [][]byte
	idx       int
}

func (f *fakeTTY) ReadPassphrase(prompt string) ([]byte, error) {
	if f.idx >= len(f.responses) {
		return nil, errors.New("no tty input")
	}
	r := append([]byte(nil), f.responses[f.idx]...)
	f.idx++
	return r, nil
}

func TestEnvelopeEncryptDecryptAndTamper(t *testing.T) {
	pt := []byte(`{"version":1,"entries":{"token":{"value":"s3cr3t!"}}}`)
	pw := []byte("shared-passphrase-123")

	blob, err := EnvelopeEncrypt(pt, pw)
	if err != nil {
		t.Fatalf("EnvelopeEncrypt: %v", err)
	}
	if !bytes.HasPrefix(blob, []byte(MagicHeader)) {
		t.Fatalf("missing CRTXV1 magic header")
	}
	if bytes.Contains(blob, []byte("s3cr3t!")) {
		t.Fatalf("ciphertext leaked plaintext!")
	}

	got, err := EnvelopeDecrypt(blob, pw)
	if err != nil {
		t.Fatalf("EnvelopeDecrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("decrypted mismatch: got %q, want %q", got, pt)
	}

	// Wrong passphrase
	if _, err := EnvelopeDecrypt(blob, []byte("wrong")); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong passphrase, got %v", err)
	}

	// Tampered salt (verified via AAD)
	tampered := append([]byte(nil), blob...)
	tampered[10] ^= 0xff
	if _, err := EnvelopeDecrypt(tampered, pw); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered salt/AAD, got %v", err)
	}

	// Bad magic
	badMagic := append([]byte(nil), blob...)
	badMagic[0] = 'X'
	if _, err := EnvelopeDecrypt(badMagic, pw); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope on bad magic, got %v", err)
	}
}

func TestValidateKey(t *testing.T) {
	for _, valid := range []string{"API_KEY", "db.pass-1", "a", "A0_.-z"} {
		if err := ValidateKey(valid); err != nil {
			t.Fatalf("ValidateKey(%q) unexpected err: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "bad key", "foo=bar", "a/b", "$(cmd)", "k$v"} {
		if err := ValidateKey(invalid); err == nil {
			t.Fatalf("ValidateKey(%q) expected error", invalid)
		}
	}
}

func TestResolvePassphrasePrecedenceAndInitialSetup(t *testing.T) {
	kr := newMemKeyring()

	// 1. Headless without env/keyring/tty -> ErrAuthDenied
	t.Setenv("CORTEX_PASSPHRASE", "")
	_, _, err := ResolvePassphrase(PassphraseOptions{
		UnlockMethod:     "os_keyring",
		AllowInteractive: false,
		Keyring:          kr,
	})
	if !errors.Is(err, ErrAuthDenied) {
		t.Fatalf("expected ErrAuthDenied, got %v", err)
	}

	// 2. Initial setup with confirmation via TTY saves to os_keyring
	tty := &fakeTTY{responses: [][]byte{[]byte("shared-pw"), []byte("shared-pw")}}
	pw, fromTTY, err := ResolvePassphrase(PassphraseOptions{
		UnlockMethod:     "os_keyring",
		Creating:         true,
		AllowInteractive: true,
		Keyring:          kr,
		TTY:              tty,
	})
	if err != nil || !fromTTY || string(pw) != "shared-pw" {
		t.Fatalf("initial setup = (%q, %v, %v)", pw, fromTTY, err)
	}
	saved, kerr := kr.Get(KeyringService, KeyringAccount)
	if kerr != nil || saved != "shared-pw" {
		t.Fatalf("keyring did not save shared passphrase: (%q, %v)", saved, kerr)
	}

	// 3. Subsequent unlock uses keyring silently
	pw2, err := ResolvePassphraseSilent("os_keyring", kr)
	if err != nil || string(pw2) != "shared-pw" {
		t.Fatalf("silent keyring unlock = (%q, %v)", pw2, err)
	}

	// 4. CORTEX_PASSPHRASE overrides keyring
	t.Setenv("CORTEX_PASSPHRASE", "env-pw")
	pw3, fromTTY3, err := ResolvePassphrase(PassphraseOptions{
		UnlockMethod:     "os_keyring",
		AllowInteractive: false,
		Keyring:          kr,
	})
	if err != nil || fromTTY3 || string(pw3) != "env-pw" {
		t.Fatalf("env override = (%q, %v, %v)", pw3, fromTTY3, err)
	}
}

func TestVaultCRUDDotEnvAndTombstone(t *testing.T) {
	t.Setenv("CORTEX_PASSPHRASE", "vault-test-pw")
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")

	v, err := Open(vaultPath, "DEV1", PassphraseOptions{
		UnlockMethod:    "passphrase",
		CreateIfMissing: true,
	})
	if err != nil {
		t.Fatalf("Open create: %v", err)
	}

	if err := v.Set("gh_token", "ghp_secret123", "github", "GitHub PAT", []string{"gh", "curl"}, true, true, true); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := v.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	v.Close()

	fi, err := os.Stat(vaultPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("vault.enc perm = %o (err=%v), want 0600", fi.Mode().Perm(), err)
	}

	// Malformed .env must fail BEFORE touching vault
	if _, err := ParseDotEnv([]byte("GOOD_KEY=123\nBAD LINE NO EQUALS\n")); err == nil {
		t.Fatal("expected ParseDotEnv error on malformed line")
	}
	if _, err := ParseDotEnv([]byte("BAD KEY=123\n")); err == nil {
		t.Fatal("expected ParseDotEnv error on invalid key")
	}
	for _, bad := range []string{
		"EMPTY_KEY=\n",
		"EMPTY_QUOTED=\"\"\n",
		"EMPTY_SINGLE=''\n",
		"UNCLOSED=\"abc\n",
		"TRAILING=\"abc\" garbage\n",
		"ONLY_COMMENT=# comment\n",
	} {
		if _, err := ParseDotEnv([]byte(bad)); err == nil {
			t.Fatalf("expected ParseDotEnv error for %q", bad)
		}
	}

	pairs, err := ParseDotEnv([]byte("# comment\n\nexport API_KEY=\"val # keep\" # inline comment\nPLAIN='s#1' # tail\nUNQUOTED=abc123 # inline\n"))
	if err != nil {
		t.Fatalf("ParseDotEnv valid: %v", err)
	}
	if len(pairs) != 3 || pairs[0].Key != "API_KEY" || pairs[0].Value != "val # keep" || pairs[1].Value != "s#1" || pairs[2].Value != "abc123" {
		t.Fatalf("unexpected parsed pairs: %+v", pairs)
	}

	// Verify existing gh_token + new pairs import cleanly
	pairs, err = ParseDotEnv([]byte("# comment\n\nexport API_KEY=\"val with spaces\"\nPLAIN='s1'\ngh_token=ghp_updated\n"))
	if err != nil {
		t.Fatalf("ParseDotEnv valid 2: %v", err)
	}

	v2, err := Open(vaultPath, "DEV1", PassphraseOptions{UnlockMethod: "passphrase"})
	if err != nil {
		t.Fatalf("re-open: %v", err)
	}
	defer v2.Close()

	if err := v2.ImportPairs(pairs, "imported", nil, true, false); err != nil {
		t.Fatalf("ImportPairs: %v", err)
	}
	// Existing description on gh_token must be preserved
	e, ok := v2.Get("gh_token")
	if !ok || e.Value != "ghp_updated" || e.Description != "GitHub PAT" {
		t.Fatalf("unexpected gh_token after import: %+v (ok=%v)", e, ok)
	}

	if err := v2.Delete("PLAIN"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := v2.Save(); err != nil {
		t.Fatalf("Save after delete: %v", err)
	}
	if _, ok := v2.Get("PLAIN"); ok {
		t.Fatal("deleted key still active")
	}
	if list := v2.List(""); len(list) != 2 {
		t.Fatalf("List count = %d, want 2", len(list))
	}
}

func TestVaultErrorMessagesAndDotEnvEscapes(t *testing.T) {
	// 1. ParseDotEnv unescapes \n, \r, \t inside double quotes.
	pairs, err := ParseDotEnv([]byte("ESC=\"line1\\nline2\\r\\tend\"\n"))
	if err != nil {
		t.Fatalf("ParseDotEnv escapes: %v", err)
	}
	if len(pairs) != 1 || pairs[0].Value != "line1\nline2\r\tend" {
		t.Fatalf("unexpected escaped value: %+v", pairs)
	}

	// 2. Wrong passphrase error says decryption failed and does NOT say "no passphrase available".
	t.Setenv("CORTEX_PASSPHRASE", "right-pw")
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	v, err := Open(vaultPath, "DEV1", PassphraseOptions{UnlockMethod: "passphrase", CreateIfMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	t.Setenv("CORTEX_PASSPHRASE", "wrong-pw")
	_, err = Open(vaultPath, "DEV1", PassphraseOptions{UnlockMethod: "passphrase"})
	if !errors.Is(err, ErrAuthDenied) || !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrAuthDenied+ErrDecryptFailed, got %v", err)
	}
	if strings.Contains(err.Error(), "no passphrase available") {
		t.Fatalf("wrong passphrase error misleadingly claimed no passphrase available: %v", err)
	}
}

func TestOpenWarnsOnPermissiveVaultMode(t *testing.T) {
	t.Setenv("CORTEX_PASSPHRASE", "mode-warn-pw")
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")

	v, err := Open(vaultPath, "DEV1", PassphraseOptions{
		UnlockMethod:    "passphrase",
		CreateIfMissing: true,
	})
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

	var warnBuf bytes.Buffer
	v2, err := Open(vaultPath, "DEV1", PassphraseOptions{
		UnlockMethod: "passphrase",
		WarnWriter:   &warnBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	v2.Close()

	if !strings.Contains(warnBuf.String(), "0644") || !strings.Contains(warnBuf.String(), "chmod 600") {
		t.Fatalf("expected permission warning for 0644 vault.enc, got %q", warnBuf.String())
	}
}

func TestResolveNewPassphrase(t *testing.T) {
	if _, err := ResolveNewPassphrase(nil); !errors.Is(err, ErrNoPassphrase) {
		t.Fatalf("nil tty = %v, want ErrNoPassphrase", err)
	}
	emptyTTY := &fakeTTY{responses: [][]byte{[]byte("")}}
	if _, err := ResolveNewPassphrase(emptyTTY); !errors.Is(err, ErrNoPassphrase) {
		t.Fatalf("empty tty = %v, want ErrNoPassphrase", err)
	}
	mismatchTTY := &fakeTTY{responses: [][]byte{[]byte("new-a"), []byte("new-b")}}
	if _, err := ResolveNewPassphrase(mismatchTTY); !errors.Is(err, ErrAuthDenied) || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("mismatch tty = %v, want ErrAuthDenied(do not match)", err)
	}
	matchTTY := &fakeTTY{responses: [][]byte{[]byte("new-ok"), []byte("new-ok")}}
	pw, err := ResolveNewPassphrase(matchTTY)
	if err != nil || string(pw) != "new-ok" {
		t.Fatalf("match tty = (%q, %v), want (new-ok, nil)", pw, err)
	}
}

func TestVaultRotatePassphrase(t *testing.T) {
	t.Setenv("CORTEX_PASSPHRASE", "old-passphrase")
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")

	v, err := Open(vaultPath, "DEV1", PassphraseOptions{
		UnlockMethod:    "passphrase",
		CreateIfMissing: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set("k1", "val1", "prod", "Primary token", []string{"/usr/bin/curl"}, true, true, true); err != nil {
		t.Fatal(err)
	}
	if err := v.Set("k2", "val2", "global", "Temp", nil, true, true, false); err != nil {
		t.Fatal(err)
	}
	if err := v.Delete("k2"); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}

	if err := v.RotatePassphrase(nil); err == nil {
		t.Fatalf("expected error on empty new passphrase")
	}

	oldBlob, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := v.RotatePassphrase([]byte("new-passphrase")); err != nil {
		t.Fatalf("RotatePassphrase: %v", err)
	}
	v.Close()

	info, err := os.Stat(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("vault mode = %04o, want 0600", info.Mode().Perm())
	}

	newBlob, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldBlob, newBlob) {
		t.Fatalf("expected re-encrypted vault bytes to differ")
	}

	// Old passphrase fails cleanly.
	t.Setenv("CORTEX_PASSPHRASE", "old-passphrase")
	if _, err := Open(vaultPath, "DEV1", PassphraseOptions{UnlockMethod: "passphrase"}); !errors.Is(err, ErrAuthDenied) || !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("old passphrase open = %v, want ErrAuthDenied+ErrDecryptFailed", err)
	}

	// New passphrase unlocks and preserves metadata and tombstones.
	t.Setenv("CORTEX_PASSPHRASE", "new-passphrase")
	v2, err := Open(vaultPath, "DEV1", PassphraseOptions{UnlockMethod: "passphrase"})
	if err != nil {
		t.Fatalf("new passphrase open: %v", err)
	}
	defer v2.Close()

	e1, ok := v2.Get("k1")
	if !ok || e1.Value != "val1" || e1.Scope != "prod" || e1.Description != "Primary token" || len(e1.AllowedBins) != 1 || e1.AllowedBins[0] != "/usr/bin/curl" {
		t.Fatalf("unexpected k1 after rotation: %+v (ok=%v)", e1, ok)
	}
	if _, ok := v2.Get("k2"); ok {
		t.Fatalf("expected k2 tombstone to remain deleted after rotation")
	}
	if got := v2.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount = %d, want 1", got)
	}
}
