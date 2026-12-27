package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionHonorsConfigOutputDefault(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[core]\noutput_default = \"json\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := ExecuteArgs([]string{"--config", cfgPath, "version"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("version failed: code=%d err=%s", code, errBuf.String())
	}
	var payload map[string]string
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("expected JSON output from version under output_default=json, got %q: %v", out.String(), err)
	}
	if _, ok := payload["version"]; !ok {
		t.Fatalf("missing version key in %v", payload)
	}

	// Explicit --compact still overrides config output_default.
	out.Reset()
	errBuf.Reset()
	code = ExecuteArgs([]string{"--config", cfgPath, "--compact", "version"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.HasPrefix(out.String(), "cortex ") {
		t.Fatalf("version --compact override failed: code=%d out=%q err=%s", code, out.String(), errBuf.String())
	}
}
