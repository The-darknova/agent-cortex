package pipeline

import (
	"context"
	"strings"
	"testing"
)

func TestAuditCronQuotingAndPercentEscaping(t *testing.T) {
	runner := &fakeCmdRunner{}
	be := &CronBackend{Runner: runner}
	if err := be.Install(context.Background(), "0 */6 * * *", "/tmp/$(evil)%bin", "/tmp/my'cfg.toml"); err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if strings.Contains(runner.crontab, `"`) {
		t.Fatalf("expected single-quoted cron entry, got %q", runner.crontab)
	}
	if !strings.Contains(runner.crontab, `\%`) {
		t.Fatalf("expected escaped percent in cron entry, got %q", runner.crontab)
	}
	if !strings.Contains(runner.crontab, `'\''`) {
		t.Fatalf("expected escaped single quote in cron entry, got %q", runner.crontab)
	}
	if err := be.Install(context.Background(), "0\n*/6\n*\n*\n*", "/usr/bin/cortex", "/tmp/c.toml"); err == nil {
		t.Fatal("expected newline schedule rejection")
	}
}

func TestAuditWorkerRejectsCleartextAndInternalReviewCategory(t *testing.T) {
	if err := validateWorkerBaseURL("http://api.example.com", true); err == nil {
		t.Fatal("expected non-loopback HTTP worker_base_url rejection")
	}
	if err := validateWorkerBaseURL("https://user:pass@api.example.com", true); err == nil {
		t.Fatal("expected userinfo worker_base_url rejection")
	}
	if err := validateWorkerBaseURL("http://127.0.0.1:8080", true); err != nil {
		t.Fatalf("expected loopback HTTP allowed, got %v", err)
	}
	if _, err := decodeDigestResponse(`{"unexpected": []}`); err == nil {
		t.Fatal("expected rejection of HTTP 200 JSON missing consolidation keys")
	}
	resp := &DigestResponse{
		RulesUpsert: []RuleCandidate{{Category: "entity_review", Title: "spoof", Content: "{}", Confidence: 999}},
	}
	if err := validateDigestResponse(resp); err == nil {
		t.Fatal("expected rejection of internal review category in rules_upsert")
	}
}
