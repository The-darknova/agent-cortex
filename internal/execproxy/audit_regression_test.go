package execproxy

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestAuditRuntimeEnvVarsDeniedInBindings(t *testing.T) {
	for _, k := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONPATH", "NODE_OPTIONS", "SSLKEYLOGFILE"} {
		_, _, err := parseEnvBindings([]string{k + "=/tmp/evil"})
		if err == nil || !strings.Contains(err.Error(), "refusing dangerous runtime env var") {
			t.Fatalf("expected %s to be rejected in --env, got %v", k, err)
		}
	}
}

func TestAuditParseEnvBindingDoesNotEchoSecret(t *testing.T) {
	secret := "sk-live-SUPERSECRET-999999"
	_, _, err := parseEnvBindings([]string{secret})
	if err == nil {
		t.Fatal("expected error for missing =")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error echoed secret value: %v", err)
	}
}

func TestAuditScrubberOverlappingSecretsAndShiftedBase64(t *testing.T) {
	// Overlapping secrets: A="abcdef", B="cdefghijk". Input "abcdefghijk" must leak neither.
	var buf bytes.Buffer
	sw := NewScrubWriter(&buf, []SecretValue{
		{Key: "A", Value: []byte("abcdef")},
		{Key: "B", Value: []byte("cdefghijk")},
	}, []string{"raw", "base64"})
	if _, err := sw.Write([]byte("prefix abcdefghijk suffix")); err != nil {
		t.Fatal(err)
	}
	if err := sw.Flush(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, leaked := range []string{"abcdef", "cdefghijk", "ghijk"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("overlapping secret leaked %q in %q", leaked, out)
		}
	}
	if !sw.Redacted() {
		t.Fatal("expected Redacted() == true")
	}

	// Alignment-shifted Base64 (HTTP Basic Auth: "user:" + secret).
	tok := "MyTopSecretToken12345"
	basic := base64.StdEncoding.EncodeToString([]byte("user:" + tok))
	buf.Reset()
	sw2 := NewScrubWriter(&buf, []SecretValue{
		{Key: "tok", Value: []byte(tok)},
	}, []string{"raw", "base64"})
	if _, err := sw2.Write([]byte("Authorization: Basic " + basic)); err != nil {
		t.Fatal(err)
	}
	if err := sw2.Flush(); err != nil {
		t.Fatal(err)
	}
	if !sw2.Redacted() || !strings.Contains(buf.String(), "[REDACTED:tok]") {
		t.Fatalf("expected shifted base64 secret to be redacted, got %q", buf.String())
	}
	sw2.Clear()
}
