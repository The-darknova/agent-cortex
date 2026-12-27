package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestUnknownSubcommandsExit2AcrossParentGroups(t *testing.T) {
	t.Setenv("CORTEX_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	// Zero args prints help and exits 0.
	var helpOut, helpErr bytes.Buffer
	code := ExecuteArgs([]string{"secret"}, strings.NewReader(""), &helpOut, &helpErr)
	if code != 0 || !strings.Contains(helpOut.String(), "Available Commands:") {
		t.Fatalf("cortex secret (no args) = code %d, out=%q, err=%q", code, helpOut.String(), helpErr.String())
	}

	// Forbidden secret verbs and unknown subcommands on all 8 parent commands exit 2.
	cases := [][]string{
		{"secret", "get", "mykey"},
		{"secret", "show", "mykey"},
		{"secret", "export"},
		{"secret", "dump"},
		{"entity", "bogus"},
		{"rule", "bogus"},
		{"sync", "bogus"},
		{"config", "bogus"},
		{"harness", "bogus"},
		{"schedule", "bogus"},
		{"log", "bogus"},
	}

	for _, args := range cases {
		// Compact mode
		var out, errBuf bytes.Buffer
		c := ExecuteArgs(args, strings.NewReader(""), &out, &errBuf)
		if c != 2 {
			t.Fatalf("%v compact: got exit %d, want 2 (out=%q err=%q)", args, c, out.String(), errBuf.String())
		}
		if strings.TrimSpace(out.String()) != "" {
			t.Fatalf("%v compact: expected empty stdout, got %q", args, out.String())
		}
		if !strings.Contains(errBuf.String(), "unknown command") {
			t.Fatalf("%v compact: expected unknown command on stderr, got %q", args, errBuf.String())
		}

		// JSON mode
		out.Reset()
		errBuf.Reset()
		jsonArgs := append([]string{"--json"}, args...)
		c = ExecuteArgs(jsonArgs, strings.NewReader(""), &out, &errBuf)
		if c != 2 {
			t.Fatalf("%v json: got exit %d, want 2 (out=%q err=%q)", jsonArgs, c, out.String(), errBuf.String())
		}
		if strings.TrimSpace(out.String()) != "" {
			t.Fatalf("%v json: expected empty stdout, got %q", jsonArgs, out.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(errBuf.Bytes(), &payload); err != nil {
			t.Fatalf("%v json: expected JSON error on stderr, got %q: %v", jsonArgs, errBuf.String(), err)
		}
	}
}
