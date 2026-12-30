package vault

import (
	"strings"
	"testing"
)

func TestAuditValidateKeyAndDotEnvNoSecretLeakAndUTF8(t *testing.T) {
	secret := "sk-live-DO-NOT-LEAK-123"
	if err := ValidateKey("API_KEY=" + secret); err == nil {
		t.Fatal("expected error for KEY=VALUE")
	} else if strings.Contains(err.Error(), secret) {
		t.Fatalf("ValidateKey leaked secret: %v", err)
	}

	if _, err := ParseDotEnv([]byte(`KEY="abc"` + secret + "\n")); err == nil {
		t.Fatal("expected error for trailing quote chars")
	} else if strings.Contains(err.Error(), secret) {
		t.Fatalf("ParseDotEnv leaked secret suffix: %v", err)
	}

	// UTF-8 char 'à' ends with byte 0xA0 (NBSP in Latin-1), must NOT be treated as whitespace before '#'.
	pairs, err := ParseDotEnv([]byte("PW=fooà#bar\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(pairs) != 1 || pairs[0].Value != "fooà#bar" {
		t.Fatalf("UTF-8 unquoted value corrupted: got %+v", pairs)
	}
}
