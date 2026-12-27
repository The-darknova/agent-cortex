package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelationCLICommandAndEntityCompactDisplay(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	dataDir := filepath.Join(tmp, "data")
	if err := os.WriteFile(cfgPath, []byte("[core]\ndata_dir = \""+dataDir+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		full := append([]string{"--config", cfgPath}, args...)
		code := ExecuteArgs(full, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// Unknown subcommand exits 2.
	if code, _, errS := run("relation", "bogus"); code != 2 || !strings.Contains(errS, "unknown command") {
		t.Fatalf("relation bogus = code %d err=%q, want 2", code, errS)
	}

	if code, _, errS := run("entity", "set", "web", "--type", "service", "--alias", "frontend"); code != 0 {
		t.Fatalf("entity set web failed: %s", errS)
	}
	if code, _, errS := run("entity", "set", "api", "--type", "service"); code != 0 {
		t.Fatalf("entity set api failed: %s", errS)
	}

	// Add relation via alias + metadata in JSON mode.
	code, outS, errS := run("--json", "relation", "add", "frontend", "calls", "api", "--meta", "proto=grpc")
	if code != 0 {
		t.Fatalf("relation add failed: code=%d err=%s", code, errS)
	}
	var added struct {
		ID             string `json:"id"`
		FromEntityName string `json:"from_entity_name"`
		ToEntityName   string `json:"to_entity_name"`
	}
	if err := json.Unmarshal([]byte(outS), &added); err != nil || added.ID == "" || added.FromEntityName != "web" || added.ToEntityName != "api" {
		t.Fatalf("unexpected relation add JSON: %q (%v)", outS, err)
	}

	// List compact & entity get compact show relation.
	code, listOut, errS := run("relation", "list", "--entity", "frontend", "--type", "calls")
	if code != 0 || !strings.Contains(listOut, "web -[calls]-> api meta=proto=grpc") {
		t.Fatalf("relation list unexpected: code=%d out=%q err=%s", code, listOut, errS)
	}
	code, entOut, errS := run("entity", "get", "web")
	if code != 0 || !strings.Contains(entOut, "relations=web-[calls]->api") {
		t.Fatalf("entity get compact missing relations: code=%d out=%q err=%s", code, entOut, errS)
	}

	// Delete relation.
	code, delOut, errS := run("relation", "delete", added.ID)
	if code != 0 || !strings.Contains(delOut, "deleted="+added.ID) {
		t.Fatalf("relation delete failed: code=%d out=%q err=%s", code, delOut, errS)
	}
	code, afterOut, _ := run("relation", "list")
	if code != 0 || strings.TrimSpace(afterOut) != "none" {
		t.Fatalf("expected none after relation delete, got code=%d out=%q", code, afterOut)
	}
}
