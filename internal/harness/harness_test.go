package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListPrintAndInstallAllHarnesses(t *testing.T) {
	items := ListHarnesses()
	if len(items) != 4 {
		t.Fatalf("expected 4 harnesses, got %d", len(items))
	}

	for _, item := range items {
		t.Run(item.Name, func(t *testing.T) {
			printed, err := PrintHook(item.Name)
			if err != nil {
				t.Fatalf("PrintHook(%s): %v", item.Name, err)
			}
			if !strings.Contains(printed, "cortex ingest") {
				t.Fatalf("PrintHook(%s) missing cortex ingest command", item.Name)
			}

			dir := filepath.Join(t.TempDir(), item.Name)
			res, err := InstallHook(item.Name, dir)
			if err != nil {
				t.Fatalf("InstallHook(%s): %v", item.Name, err)
			}
			fi, err := os.Stat(res.ScriptPath)
			if err != nil {
				t.Fatalf("stat script: %v", err)
			}
			if fi.Mode().Perm()&0o111 == 0 {
				t.Fatalf("script %s not executable (%o)", res.ScriptPath, fi.Mode().Perm())
			}

			// Non-destructive snippet check: existing snippet is preserved
			custom := []byte("user customized snippet")
			if err := os.WriteFile(res.SnippetPath, custom, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := InstallHook(item.Name, dir); err != nil {
				t.Fatalf("re-install failed: %v", err)
			}
			got, _ := os.ReadFile(res.SnippetPath)
			if string(got) != string(custom) {
				t.Fatalf("InstallHook overwrote existing snippet %s", res.SnippetPath)
			}
		})
	}

	if _, err := GetHarness("unknown-harness"); err == nil {
		t.Fatal("expected error for unknown harness")
	}
}
