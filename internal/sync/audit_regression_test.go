package sync

import (
	"testing"
)

func TestAuditValidateTursoBaseURL(t *testing.T) {
	orig := "https://db.turso.io/v2/pipeline"
	if _, err := validateTursoBaseURL(orig, "http://attacker.invalid"); err == nil {
		t.Fatal("expected attacker base_url rejection")
	}
	if _, err := validateTursoBaseURL(orig, "http://db.turso.io"); err == nil {
		t.Fatal("expected HTTPS->HTTP downgrade rejection")
	}
	if _, err := validateTursoBaseURL(orig, "https://other.turso.io"); err == nil {
		t.Fatal("expected mismatched host rejection")
	}
	if _, err := validateTursoBaseURL(orig, "https://user:pass@db.turso.io"); err == nil {
		t.Fatal("expected userinfo rejection")
	}
	got, err := validateTursoBaseURL(orig, "https://db.turso.io")
	if err != nil || got != "https://db.turso.io/v2/pipeline" {
		t.Fatalf("expected valid same-origin base_url, got %q (%v)", got, err)
	}
}
