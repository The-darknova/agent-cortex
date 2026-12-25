package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	cortexsync "github.com/The-darknova/agent-cortex/internal/sync"
)

func TestPhase4SyncCLIAndAutoSyncOnDigest(t *testing.T) {
	var (
		mu      sync.Mutex
		objects = make(map[string][]byte)
	)
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := objects[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		}
	}))
	defer s3Srv.Close()

	// Mock Ollama worker for digest auto-sync test
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]any{
				"content": `{"entities_upsert":[{"canonical_name":"sync-node","type":"host","summary":"Auto synced host","confidence":0.95}]}`,
			},
		})
	}))
	defer llmSrv.Close()

	t.Setenv("CORTEX_S3_ACCESS_KEY", "AKIA_TEST")
	t.Setenv("CORTEX_S3_SECRET_KEY", "SECRET_TEST")
	t.Setenv("CORTEX_PASSPHRASE", "cli-sync-pass")

	writeCfg := func(dir string) string {
		cfgPath := filepath.Join(dir, "config.toml")
		dataDir := filepath.Join(dir, "data")
		body := fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
worker_provider = "ollama"
worker_model = "qwen2.5:7b"
worker_base_url = %q

[sync]
backend = "s3"
auto_sync_on_digest = true
encrypt_remote_db = true
s3_endpoint = %q
s3_region = "us-east-1"
s3_bucket = "test-bkt"
s3_prefix = "cli/"
s3_use_path_style = true
`, dataDir, llmSrv.URL, s3Srv.URL)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return cfgPath
	}

	dirA := t.TempDir()
	dirB := t.TempDir()
	cfgA := writeCfg(dirA)
	cfgB := writeCfg(dirB)

	// PC A sets a secret and ingests + runs digest (which auto-pushes to S3!)
	code, _, errOut := runCLI(t, "s3-secret-val", "--config", cfgA, "secret", "set", "s_key", "--stdin")
	if code != 0 {
		t.Fatalf("PC A secret set failed: %s", errOut)
	}
	code, _, errOut = runCLI(t, "discovered host sync-node at 10.0.0.9", "--config", cfgA, "ingest", "--harness", "generic", "--session", "s1", "--stdin")
	if code != 0 {
		t.Fatalf("PC A ingest failed: %s", errOut)
	}
	code, out, errOut := runCLI(t, "", "--config", cfgA, "--json", "digest", "--now")
	if code != 0 {
		t.Fatalf("PC A digest failed: %s", errOut)
	}
	if !strings.Contains(out, `"auto_synced":true`) {
		t.Fatalf("expected auto_synced=true from digest, got: %s (stderr=%s)", out, errOut)
	}

	// PC B checks sync status, then pulls, and sees both sync-node and s_key (bootstrap ciphertext vault.enc)
	code, out, errOut = runCLI(t, "", "--config", cfgB, "--json", "sync", "status")
	if code != 0 {
		t.Fatalf("PC B sync status failed: %s", errOut)
	}
	var st cortexsync.SyncStatusReport
	if err := json.Unmarshal([]byte(out), &st); err != nil || !st.Reachable || !st.HasRemote {
		t.Fatalf("unexpected sync status: %s (%v)", out, err)
	}

	code, _, errOut = runCLI(t, "", "--config", cfgB, "sync", "pull")
	if code != 0 {
		t.Fatalf("PC B sync pull failed: %s", errOut)
	}

	code, out, errOut = runCLI(t, "", "--config", cfgB, "entity", "get", "sync-node")
	if code != 0 || !strings.Contains(out, "Auto synced host") {
		t.Fatalf("PC B missing pulled entity: code=%d out=%q err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI(t, "", "--config", cfgB, "secret", "list")
	if code != 0 || !strings.Contains(out, "s_key") {
		t.Fatalf("PC B missing bootstrapped vault secret: code=%d out=%q err=%s", code, out, errOut)
	}
}
