package execproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-darknova/agent-cortex/internal/vault"
)

func TestScrubWriterMultiEncodingAndChunkedBoundaries(t *testing.T) {
	secret := "s3cr3t/val+1=?"
	secrets := []SecretValue{{Key: "api_key", Value: []byte(secret)}}
	encodings := []string{"raw", "base64", "hex", "url"}

	rawBytes := []byte(secret)
	qLower := lowercasePercentHex(url.QueryEscape(secret))
	pLower := lowercasePercentHex(url.PathEscape(secret))

	payload := strings.Join([]string{
		"raw=" + secret,
		"b64_std=" + base64.StdEncoding.EncodeToString(rawBytes),
		"b64_rawstd=" + base64.RawStdEncoding.EncodeToString(rawBytes),
		"b64_url=" + base64.URLEncoding.EncodeToString(rawBytes),
		"b64_rawurl=" + base64.RawURLEncoding.EncodeToString(rawBytes),
		"hex_low=" + hex.EncodeToString(rawBytes),
		"hex_up=" + strings.ToUpper(hex.EncodeToString(rawBytes)),
		"url_q=" + url.QueryEscape(secret),
		"url_p=" + url.PathEscape(secret),
		"url_q_low=" + qLower,
		"url_p_low=" + pLower,
	}, "\n")

	var out bytes.Buffer
	sw := NewScrubWriter(&out, secrets, encodings)
	// Write 1 byte at a time to stress streaming boundary buffering!
	for i := 0; i < len(payload); i++ {
		if _, err := sw.Write([]byte{payload[i]}); err != nil {
			t.Fatalf("Write byte %d: %v", i, err)
		}
	}
	if err := sw.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	got := out.String()
	forbidden := []string{
		secret,
		base64.StdEncoding.EncodeToString(rawBytes),
		base64.RawStdEncoding.EncodeToString(rawBytes),
		base64.URLEncoding.EncodeToString(rawBytes),
		base64.RawURLEncoding.EncodeToString(rawBytes),
		hex.EncodeToString(rawBytes),
		strings.ToUpper(hex.EncodeToString(rawBytes)),
		url.QueryEscape(secret),
		url.PathEscape(secret),
		qLower,
		pLower,
	}
	for _, f := range forbidden {
		if strings.Contains(got, f) {
			t.Fatalf("scrubbed output leaked encoded secret %q:\n%s", f, got)
		}
	}
	if strings.Count(got, "[REDACTED:api_key]") != 11 {
		t.Fatalf("expected 11 redactions, got %d:\n%s", strings.Count(got, "[REDACTED:api_key]"), got)
	}
}

func TestScrubWriterWrappedBase64JSONDoubleURLAndMultiline(t *testing.T) {
	// Long secret (> 60 raw bytes -> > 80 base64 chars) with JSON-escapable characters.
	secret := `sk_live_<&>"\` + strings.Repeat("AbCdEf0123", 7) + "/+?=%"
	b64Std := base64.StdEncoding.EncodeToString([]byte(secret))
	b64Wrap76LF := wrapLines(b64Std, 76, "\n")
	b64Wrap76CRLF := wrapLines(b64Std, 76, "\r\n")
	b64Wrap64LF := wrapLines(b64Std, 64, "\n")
	b64Wrap64CRLF := wrapLines(b64Std, 64, "\r\n")
	jsonHTML := jsonEscapeString(secret, true)
	jsonPlain := jsonEscapeString(secret, false)
	doubleURLQ := url.QueryEscape(url.QueryEscape(secret))
	doubleURLQLow := lowercasePercentHex(doubleURLQ)

	pemLine1 := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"
	pemLine2 := "dGVzdC1tdWx0aWxpbmUtc2VjcmV0LWxpbmUtMTIzNDU2Nzg5MA=="
	pemSecret := "-----BEGIN PRIVATE KEY-----\n" + pemLine1 + "\n" + pemLine2 + "\n-----END PRIVATE KEY-----"

	secrets := []SecretValue{
		{Key: "api_tok", Value: []byte(secret)},
		{Key: "pem_key", Value: []byte(pemSecret)},
	}
	payload := strings.Join([]string{
		"w76lf=" + b64Wrap76LF,
		"w76crlf=" + b64Wrap76CRLF,
		"w64lf=" + b64Wrap64LF,
		"w64crlf=" + b64Wrap64CRLF,
		"json_html=" + jsonHTML,
		"json_plain=" + jsonPlain,
		"durl_up=" + doubleURLQ,
		"durl_low=" + doubleURLQLow,
		"pem_l1=" + pemLine1,
		"pem_l2=" + pemLine2,
	}, "\n")

	var out bytes.Buffer
	sw := NewScrubWriter(&out, secrets, []string{"raw", "base64", "hex", "url"})
	for i := 0; i < len(payload); i++ {
		if _, err := sw.Write([]byte{payload[i]}); err != nil {
			t.Fatalf("Write byte %d: %v", i, err)
		}
	}
	if err := sw.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	got := out.String()
	for _, leak := range []string{
		secret, b64Std, b64Wrap76LF, b64Wrap76CRLF, b64Wrap64LF, b64Wrap64CRLF,
		jsonHTML, jsonPlain, doubleURLQ, doubleURLQLow, pemLine1, pemLine2,
	} {
		if strings.Contains(got, leak) {
			t.Fatalf("output leaked transformed secret %q:\n%s", leak, got)
		}
	}
	if strings.Count(got, "[REDACTED:api_tok]") != 8 {
		t.Fatalf("expected 8 api_tok redactions, got %d:\n%s", strings.Count(got, "[REDACTED:api_tok]"), got)
	}
	if strings.Count(got, "[REDACTED:pem_key]") != 2 {
		t.Fatalf("expected 2 pem_key redactions, got %d:\n%s", strings.Count(got, "[REDACTED:pem_key]"), got)
	}
}

func TestAllowedBinsCanonicalAndRelativeBypassBlocked(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found")
	}
	resolvedSh, usedPath, err := ResolveBinary("sh")
	if err != nil || !usedPath {
		t.Fatalf("ResolveBinary(sh) = (%q, %v, %v)", resolvedSh, usedPath, err)
	}

	// Bare allowed "sh" permits PATH "sh"
	if err := CheckAllowedBins("sh", resolvedSh, true, []string{"sh"}); err != nil {
		t.Fatalf("expected PATH sh to be allowed: %v", err)
	}

	// Create a fake ./sh in a temp dir and test relative/non-PATH execution
	tmp := t.TempDir()
	fakeSh := filepath.Join(tmp, "sh")
	if err := os.WriteFile(fakeSh, []byte("#!/bin/sh\necho pwn\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	resolvedFake, usedFakePath, err := ResolveBinary(fakeSh)
	if err != nil || usedFakePath {
		t.Fatalf("ResolveBinary(fakeSh) = (%q, %v, %v)", resolvedFake, usedFakePath, err)
	}
	if err := CheckAllowedBins(fakeSh, resolvedFake, false, []string{"sh"}); err == nil {
		t.Fatalf("expected /tmp/.../sh to be blocked when allowed_bins=[sh]")
	}

	// Even a symlink to real /bin/sh executed via ./sh (non-PATH) is blocked when allowed_bins=["sh"]
	symSh := filepath.Join(tmp, "symsh")
	if err := os.Symlink(shPath, symSh); err != nil {
		t.Fatal(err)
	}
	resolvedSym, usedSymPath, err := ResolveBinary(symSh)
	if err != nil || usedSymPath {
		t.Fatalf("ResolveBinary(symSh) = (%q, %v, %v)", resolvedSym, usedSymPath, err)
	}
	if err := CheckAllowedBins("./symsh", resolvedSym, false, []string{"sh"}); err == nil {
		t.Fatalf("expected ./symsh to be blocked when allowed_bins=[sh]")
	}

	// Explicit path in allowed_bins matches canonical symlink target
	if err := CheckAllowedBins(symSh, resolvedSym, false, []string{shPath}); err != nil {
		t.Fatalf("expected symlink resolving to %s to match allowed %s: %v", shPath, shPath, err)
	}

	// Caller PATH hijacking must NOT bypass bare allowed_bins=["sh"]
	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))
	hijackedSh, usedHijackPath, err := ResolveBinary("sh")
	if err != nil || !usedHijackPath || hijackedSh != fakeSh {
		t.Fatalf("expected hijacked sh resolution to %s, got (%q, %v, %v)", fakeSh, hijackedSh, usedHijackPath, err)
	}
	if err := CheckAllowedBins("sh", hijackedSh, true, []string{"sh"}); err == nil {
		t.Fatalf("expected caller PATH-hijacked sh (%s) to be blocked when allowed_bins=[sh]", hijackedSh)
	}
}

func TestRunStripsCortexEnvAndPropagatesExitCodeAndFlushesOnNonZero(t *testing.T) {
	ctx := context.Background()
	t.Setenv("CORTEX_PASSPHRASE", "master-pw-must-not-leak")
	t.Setenv("CORTEX_LLM_KEY", "llm-key-must-not-leak")

	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	v, err := vault.Open(vaultPath, "DEV1", vault.PassphraseOptions{
		UnlockMethod:    "passphrase",
		CreateIfMissing: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set("my_secret", "top/secret+val", "global", "", []string{"sh"}, true, false, true); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	var stdout, stderr bytes.Buffer
	code, err := Run(ctx, Options{
		Cmd:            []string{"sh", "-c", `printf "env=%s|%s|%s\n" "$MY_SEC" "$CORTEX_PASSPHRASE" "$CORTEX_LLM_KEY"; printf "err=%s" "$MY_SEC" >&2; exit 42`},
		EnvBindings:    []string{"MY_SEC={{secret:my_secret}}"},
		ScrubEncodings: []string{"raw", "base64", "hex", "url"},
		OpenVault: func() (*vault.Vault, error) {
			return vault.Open(vaultPath, "DEV1", vault.PassphraseOptions{UnlockMethod: "passphrase"})
		},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("Run unexpected err: %v", err)
	}
	if code != 42 {
		t.Fatalf("exit code = %d, want 42", code)
	}
	if strings.Contains(stdout.String(), "top/secret+val") || strings.Contains(stdout.String(), "master-pw") || strings.Contains(stdout.String(), "llm-key") {
		t.Fatalf("stdout leaked secret or cortex env: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "env=[REDACTED:my_secret]||") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
	if stderr.String() != "err=[REDACTED:my_secret]" {
		t.Fatalf("stderr not flushed/scrubbed on non-zero exit: %q", stderr.String())
	}

	// Disallowed binary exits 3
	var out2, err2 bytes.Buffer
	code2, execErr := Run(ctx, Options{
		Cmd:            []string{"env"},
		EnvBindings:    []string{"MY_SEC={{secret:my_secret}}"},
		ScrubEncodings: []string{"raw"},
		OpenVault: func() (*vault.Vault, error) {
			return vault.Open(vaultPath, "DEV1", vault.PassphraseOptions{UnlockMethod: "passphrase"})
		},
		Stdout: &out2,
		Stderr: &err2,
	})
	var ee *ExecError
	if code2 != 3 || !errors.As(execErr, &ee) || ee.Code != 3 {
		t.Fatalf("expected exit 3 for disallowed binary, got code=%d err=%v", code2, execErr)
	}
}

func TestRunPassesThroughStdinWhenStdinSecretUnset(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer
	code, err := Run(ctx, Options{
		Cmd:    []string{"sh", "-c", "cat"},
		Stdin:  strings.NewReader("hello from pipe\n"),
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("Run stdin passthrough = (%d, %v), stderr=%q", code, err, stderr.String())
	}
	if stdout.String() != "hello from pipe\n" {
		t.Fatalf("child stdin stdout = %q, want %q", stdout.String(), "hello from pipe\n")
	}

	// --stdin-secret takes precedence over opts.Stdin.
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	t.Setenv("CORTEX_PASSPHRASE", "stdin-pw-test")
	v, err := vault.Open(vaultPath, "DEV1", vault.PassphraseOptions{UnlockMethod: "passphrase", CreateIfMissing: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set("s_tok", "secret-stdin-override", "global", "", []string{"sh"}, true, false, true); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	stdout.Reset()
	stderr.Reset()
	code, err = Run(ctx, Options{
		Cmd:            []string{"sh", "-c", "cat"},
		Stdin:          strings.NewReader("parent-stdin-ignored"),
		StdinSecret:    "s_tok",
		ScrubEncodings: []string{"raw"},
		OpenVault: func() (*vault.Vault, error) {
			return vault.Open(vaultPath, "DEV1", vault.PassphraseOptions{UnlockMethod: "passphrase"})
		},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("Run stdin-secret override = (%d, %v), stderr=%q", code, err, stderr.String())
	}
	if stdout.String() != "[REDACTED:s_tok]" {
		t.Fatalf("expected scrubbed stdin secret, got %q", stdout.String())
	}
}
