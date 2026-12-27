package pipeline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeLaunchctlRunner struct {
	calls     []string
	loadErr   error
	listErr   error
	listOut   string
	unloadErr error
}

func (f *fakeLaunchctlRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name == "launchctl" && len(args) > 0 {
		switch args[0] {
		case "load":
			return "", "load failed", f.loadErr
		case "unload":
			return "", "", f.unloadErr
		case "list":
			return f.listOut, "", f.listErr
		}
	}
	return "", "", errors.New("unexpected command")
}

func TestCronToLaunchdCalendarIntervals(t *testing.T) {
	// Step hours: 0 */6 * * * -> 4 entries (0, 6, 12, 18) with Minute=0.
	ivs, err := CronToLaunchdCalendarIntervals("0 */6 * * *")
	if err != nil || len(ivs) != 4 {
		t.Fatalf("0 */6 * * * = (%d, %v), want 4", len(ivs), err)
	}
	if *ivs[0].Hour != 0 || *ivs[3].Hour != 18 || *ivs[0].Minute != 0 || ivs[0].Day != nil || ivs[0].Weekday != nil {
		t.Fatalf("unexpected intervals: %+v", ivs)
	}

	// Vixie OR semantics when both DOM and DOW are set (day 15 OR Monday).
	ivs, err = CronToLaunchdCalendarIntervals("30 9 15 * 1")
	if err != nil || len(ivs) != 2 {
		t.Fatalf("DOM+DOW = (%d, %v), want 2", len(ivs), err)
	}
	if ivs[0].Day == nil || *ivs[0].Day != 15 || ivs[0].Weekday != nil {
		t.Fatalf("expected DOM entry first, got %+v", ivs[0])
	}
	if ivs[1].Weekday == nil || *ivs[1].Weekday != 1 || ivs[1].Day != nil {
		t.Fatalf("expected DOW entry second, got %+v", ivs[1])
	}

	// Weekday 7 maps to Sunday (0).
	ivs, err = CronToLaunchdCalendarIntervals("0 8 * * 7")
	if err != nil || len(ivs) != 1 || ivs[0].Weekday == nil || *ivs[0].Weekday != 0 {
		t.Fatalf("weekday 7 = (%+v, %v), want weekday 0", ivs, err)
	}
}

func TestLaunchdBackendInstallStatusUninstallAndRollback(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	runner := &fakeLaunchctlRunner{}
	be, err := ResolveSchedulerBackend(ctx, "launchd", runner, home)
	if err != nil || be.Name() != "launchd" {
		t.Fatalf("ResolveSchedulerBackend(launchd) = (%v, %v)", be, err)
	}

	// Install succeeds and writes valid 0600 XML plist.
	if err := be.Install(ctx, "0 */6 * * *", "/usr/local/bin/cortex", "/tmp/a&b/config.toml"); err != nil {
		t.Fatalf("Install: %v", err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchdLabel+".plist")
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("plist mode = %04o, want 0600", info.Mode().Perm())
	}
	if !strings.Contains(string(raw), "<string>/tmp/a&amp;b/config.toml</string>") || !strings.Contains(string(raw), "<key>StartCalendarInterval</key>") {
		t.Fatalf("unexpected plist contents:\n%s", string(raw))
	}

	st, err := be.Status(ctx)
	if err != nil || !st.Installed || !st.Active || st.Backend != "launchd" {
		t.Fatalf("Status = (%+v, %v)", st, err)
	}

	// Uninstall removes plist cleanly.
	if err := be.Uninstall(ctx); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Stat(plistPath); !os.IsNotExist(err) {
		t.Fatalf("plist still exists after uninstall")
	}

	// Rollback removes newly written plist when launchctl load fails.
	runner.loadErr = errors.New("exit 1")
	if err := be.Install(ctx, "0 */6 * * *", "/usr/local/bin/cortex", "/tmp/config.toml"); err == nil {
		t.Fatalf("expected error on launchctl load failure")
	}
	if _, err := os.Stat(plistPath); !os.IsNotExist(err) {
		t.Fatalf("expected rollback to remove plist on load failure")
	}
}
