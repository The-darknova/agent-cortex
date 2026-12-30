package pipeline

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/config"
)

const (
	cronTag      = "# agent-cortex-digest"
	launchdLabel = "com.agent-cortex.digest"
)

// CmdRunner abstracts external command execution for schedule backends.
type CmdRunner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) (stdout string, stderr string, err error)
}

type ExecCmdRunner struct{}

func (ExecCmdRunner) Run(ctx context.Context, stdin string, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// ScheduleStatus describes installed digest schedule state.
type ScheduleStatus struct {
	Backend   string `json:"backend"`
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Schedule  string `json:"schedule,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// SchedulerBackend manages OS-level periodic digest triggers.
type SchedulerBackend interface {
	Name() string
	Install(ctx context.Context, schedule, execPath, configPath string) error
	Uninstall(ctx context.Context) error
	Status(ctx context.Context) (*ScheduleStatus, error)
}

// ResolveSchedulerBackend selects systemd, cron, or launchd based on config ("auto", "systemd", "cron", "launchd").
func ResolveSchedulerBackend(ctx context.Context, mode string, runner CmdRunner, homeDir string) (SchedulerBackend, error) {
	if runner == nil {
		runner = ExecCmdRunner{}
	}
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return nil, err
		}
	}

	switch mode {
	case "systemd":
		return &SystemdBackend{Runner: runner, HomeDir: homeDir}, nil
	case "cron":
		return &CronBackend{Runner: runner}, nil
	case "launchd":
		return &LaunchdBackend{Runner: runner, HomeDir: homeDir}, nil
	case "auto", "":
		if runtime.GOOS == "darwin" {
			return &LaunchdBackend{Runner: runner, HomeDir: homeDir}, nil
		}
		out, _, err := runner.Run(ctx, "", "systemctl", "--user", "is-system-running")
		state := strings.TrimSpace(out)
		if err == nil || state == "running" || state == "degraded" || state == "starting" {
			return &SystemdBackend{Runner: runner, HomeDir: homeDir}, nil
		}
		return &CronBackend{Runner: runner}, nil
	default:
		return nil, fmt.Errorf("invalid scheduler_backend %q", mode)
	}
}

type SystemdBackend struct {
	Runner  CmdRunner
	HomeDir string
}

func (b *SystemdBackend) Name() string { return "systemd" }

func (b *SystemdBackend) unitDir() string {
	return filepath.Join(b.HomeDir, ".config", "systemd", "user")
}

func (b *SystemdBackend) Install(ctx context.Context, schedule, execPath, configPath string) error {
	if err := config.ValidateCron(schedule); err != nil {
		return fmt.Errorf("invalid schedule %q: %w", schedule, err)
	}
	onCalLines, err := CronToOnCalendarLines(schedule)
	if err != nil {
		return fmt.Errorf("invalid systemd schedule %q: %w", schedule, err)
	}
	if _, isExec := b.Runner.(ExecCmdRunner); isExec {
		if _, lookErr := exec.LookPath("systemd-analyze"); lookErr == nil {
			for _, spec := range onCalLines {
				if _, stderr, err := b.Runner.Run(ctx, "", "systemd-analyze", "calendar", spec); err != nil {
					return fmt.Errorf("invalid systemd OnCalendar %q: %s", spec, strings.TrimSpace(stderr))
				}
			}
		}
	}

	dir := b.unitDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create systemd user dir: %w", err)
	}

	var timerLines strings.Builder
	for _, spec := range onCalLines {
		fmt.Fprintf(&timerLines, "OnCalendar=%s\n", spec)
	}

	envFile := filepath.Join(filepath.Dir(configPath), "env")
	for label, p := range map[string]string{"execPath": execPath, "configPath": configPath, "envFile": envFile} {
		if strings.ContainsAny(p, "\r\n\x00") {
			return fmt.Errorf("invalid %s: contains control character", label)
		}
	}
	escapedEnvFile := escapeSystemdPath(envFile)
	serviceBody := fmt.Sprintf(`[Unit]
Description=agent-cortex consolidation digest

[Service]
Type=oneshot
# Optional environment file for CORTEX_LLM_KEY, CORTEX_S3_*, CORTEX_TURSO_TOKEN, or CORTEX_PASSPHRASE.
EnvironmentFile=-%s
ExecStart=%s --config %s digest --now
`, escapedEnvFile, escapeSystemdExecArg(execPath), escapeSystemdExecArg(configPath))

	timerBody := fmt.Sprintf(`[Unit]
Description=Periodic agent-cortex consolidation digest

[Timer]
%sPersistent=true

[Install]
WantedBy=timers.target
`, timerLines.String())

	servicePath := filepath.Join(dir, "cortex-digest.service")
	timerPath := filepath.Join(dir, "cortex-digest.timer")

	prevService, prevServiceErr := os.ReadFile(servicePath)
	prevTimer, prevTimerErr := os.ReadFile(timerPath)
	daemonReloaded := false
	rollback := func() {
		if prevServiceErr == nil {
			_ = os.WriteFile(servicePath, prevService, 0o600)
		} else if errors.Is(prevServiceErr, os.ErrNotExist) {
			_ = os.Remove(servicePath)
		}
		if prevTimerErr == nil {
			_ = os.WriteFile(timerPath, prevTimer, 0o600)
		} else if errors.Is(prevTimerErr, os.ErrNotExist) {
			_ = os.Remove(timerPath)
		}
		if daemonReloaded {
			_, _, _ = b.Runner.Run(ctx, "", "systemctl", "--user", "daemon-reload")
		}
	}

	if err := writeFileAtomicMode(servicePath, []byte(serviceBody), 0o600); err != nil {
		rollback()
		return err
	}
	if err := writeFileAtomicMode(timerPath, []byte(timerBody), 0o600); err != nil {
		rollback()
		return err
	}

	if _, stderr, err := b.Runner.Run(ctx, "", "systemctl", "--user", "daemon-reload"); err != nil {
		rollback()
		return formatCmdErr("systemctl daemon-reload", err, stderr)
	}
	daemonReloaded = true
	if _, stderr, err := b.Runner.Run(ctx, "", "systemctl", "--user", "enable", "--now", "cortex-digest.timer"); err != nil {
		rollback()
		return formatCmdErr("systemctl enable timer", err, stderr)
	}
	return nil
}

func (b *SystemdBackend) Uninstall(ctx context.Context) error {
	_, _, _ = b.Runner.Run(ctx, "", "systemctl", "--user", "disable", "--now", "cortex-digest.timer")
	for _, f := range []string{"cortex-digest.timer", "cortex-digest.service"} {
		p := filepath.Join(b.unitDir(), f)
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	_, _, _ = b.Runner.Run(ctx, "", "systemctl", "--user", "daemon-reload")
	return nil
}

func (b *SystemdBackend) Status(ctx context.Context) (*ScheduleStatus, error) {
	timerPath := filepath.Join(b.unitDir(), "cortex-digest.timer")
	raw, err := os.ReadFile(timerPath)
	if errors.Is(err, os.ErrNotExist) {
		return &ScheduleStatus{Backend: "systemd", Installed: false, Active: false}, nil
	}
	if err != nil {
		return nil, err
	}

	var scheds []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "OnCalendar=") {
			scheds = append(scheds, strings.TrimPrefix(line, "OnCalendar="))
		}
	}
	sched := strings.Join(scheds, "; ")
	out, _, actErr := b.Runner.Run(ctx, "", "systemctl", "--user", "is-active", "cortex-digest.timer")
	active := actErr == nil && strings.TrimSpace(out) == "active"
	return &ScheduleStatus{
		Backend:   "systemd",
		Installed: true,
		Active:    active,
		Schedule:  sched,
		Detail:    timerPath,
	}, nil
}

type CronBackend struct {
	Runner CmdRunner
}

func (b *CronBackend) Name() string { return "cron" }

func (b *CronBackend) Install(ctx context.Context, schedule, execPath, configPath string) error {
	if strings.ContainsAny(schedule, "\r\n\x00") {
		return fmt.Errorf("invalid schedule: contains control character")
	}
	schedule = strings.Join(strings.Fields(schedule), " ")
	if err := config.ValidateCron(schedule); err != nil {
		return fmt.Errorf("invalid schedule %q: %w", schedule, err)
	}
	for label, p := range map[string]string{"execPath": execPath, "configPath": configPath} {
		if strings.ContainsAny(p, "\r\n\x00") {
			return fmt.Errorf("invalid %s: contains control character", label)
		}
	}
	existing, stderr, err := b.Runner.Run(ctx, "", "crontab", "-l")
	if err != nil && !isEmptyCrontabErr(stderr, err) {
		return formatCmdErr("crontab -l", err, stderr)
	}

	var kept []string
	for _, line := range strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n") {
		if isCortexCronLine(line) {
			continue
		}
		kept = append(kept, line)
	}
	for len(kept) > 0 && kept[len(kept)-1] == "" {
		kept = kept[:len(kept)-1]
	}
	entry := fmt.Sprintf("%s %s --config %s digest --now %s",
		schedule, cronShellQuote(execPath), cronShellQuote(configPath), cronTag)
	kept = append(kept, entry)

	newTab := strings.Join(kept, "\n") + "\n"
	if _, stderr, err := b.Runner.Run(ctx, newTab, "crontab", "-"); err != nil {
		return formatCmdErr("install crontab", err, stderr)
	}
	return nil
}

func (b *CronBackend) Uninstall(ctx context.Context) error {
	existing, stderr, err := b.Runner.Run(ctx, "", "crontab", "-l")
	if err != nil {
		if isEmptyCrontabErr(stderr, err) {
			return nil
		}
		return formatCmdErr("crontab -l", err, stderr)
	}
	var kept []string
	hasContent := false
	for _, line := range strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n") {
		if isCortexCronLine(line) {
			continue
		}
		if strings.TrimSpace(line) != "" {
			hasContent = true
		}
		kept = append(kept, line)
	}
	for len(kept) > 0 && kept[len(kept)-1] == "" {
		kept = kept[:len(kept)-1]
	}
	if !hasContent {
		if _, stderr, err := b.Runner.Run(ctx, "", "crontab", "-r"); err != nil && !isEmptyCrontabErr(stderr, err) {
			// Fallback to installing empty crontab for test runners that don't handle -r.
			if _, _, err2 := b.Runner.Run(ctx, "", "crontab", "-"); err2 != nil {
				return formatCmdErr("remove crontab", err, stderr)
			}
		}
		return nil
	}
	newTab := strings.Join(kept, "\n") + "\n"
	if _, stderr, err := b.Runner.Run(ctx, newTab, "crontab", "-"); err != nil {
		return formatCmdErr("update crontab", err, stderr)
	}
	return nil
}

func isCortexCronLine(line string) bool {
	return strings.HasSuffix(strings.TrimSpace(line), cronTag)
}

func cronShellQuote(s string) string {
	escaped := strings.ReplaceAll(s, `%`, `\%`)
	escaped = strings.ReplaceAll(escaped, `'`, `'\''`)
	return "'" + escaped + "'"
}

func escapeSystemdExecArg(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		`%`, `%%`,
		`$`, `$$`,
	)
	return `"` + r.Replace(s) + `"`
}

func escapeSystemdPath(s string) string {
	esc := strings.ReplaceAll(s, `%`, `%%`)
	if strings.ContainsAny(esc, " \t\"") {
		esc = strings.ReplaceAll(esc, `\`, `\\`)
		esc = strings.ReplaceAll(esc, `"`, `\"`)
		return `"` + esc + `"`
	}
	return esc
}

func (b *CronBackend) Status(ctx context.Context) (*ScheduleStatus, error) {
	existing, stderr, err := b.Runner.Run(ctx, "", "crontab", "-l")
	if err != nil {
		if isEmptyCrontabErr(stderr, err) {
			return &ScheduleStatus{Backend: "cron", Installed: false, Active: false}, nil
		}
		return nil, formatCmdErr("crontab -l", err, stderr)
	}
	for _, line := range strings.Split(existing, "\n") {
		if strings.Contains(line, cronTag) {
			fields := strings.Fields(line)
			sched := ""
			if len(fields) >= 5 {
				sched = strings.Join(fields[:5], " ")
			}
			return &ScheduleStatus{
				Backend:   "cron",
				Installed: true,
				Active:    true,
				Schedule:  sched,
				Detail:    strings.TrimSpace(line),
			}, nil
		}
	}
	return &ScheduleStatus{Backend: "cron", Installed: false, Active: false}, nil
}

func isEmptyCrontabErr(stderr string, err error) bool {
	s := strings.ToLower(stderr + " " + err.Error())
	return strings.Contains(s, "no crontab")
}

func formatCmdErr(op string, err error, stderr string) error {
	trimmed := strings.TrimSpace(stderr)
	if errors.Is(err, exec.ErrNotFound) && strings.Contains(op, "crontab") {
		return fmt.Errorf("%s: crontab binary not found in PATH (install cron/cronie or configure pipeline.scheduler_backend = \"systemd\")", op)
	}
	if errors.Is(err, exec.ErrNotFound) && strings.Contains(op, "launchctl") {
		return fmt.Errorf("%s: launchctl binary not found in PATH", op)
	}
	if trimmed != "" {
		return fmt.Errorf("%s: %v (%s)", op, err, trimmed)
	}
	return fmt.Errorf("%s: %v", op, err)
}

// LaunchdCalendarInterval represents a single macOS launchd StartCalendarInterval dictionary.
type LaunchdCalendarInterval struct {
	Minute  *int
	Hour    *int
	Day     *int
	Month   *int
	Weekday *int
}

// CronToLaunchdCalendarIntervals converts a 5-field cron expression into launchd
// StartCalendarInterval entries, preserving Vixie OR semantics when both DOM and DOW are set.
func CronToLaunchdCalendarIntervals(expr string) ([]LaunchdCalendarInterval, error) {
	if err := config.ValidateCron(expr); err != nil {
		return nil, err
	}
	f := strings.Fields(strings.TrimSpace(expr))
	mins, minWild, err := expandCronValues(f[0], 0, 59, false)
	if err != nil {
		return nil, fmt.Errorf("minute: %w", err)
	}
	hours, hourWild, err := expandCronValues(f[1], 0, 23, false)
	if err != nil {
		return nil, fmt.Errorf("hour: %w", err)
	}
	doms, domWild, err := expandCronValues(f[2], 1, 31, false)
	if err != nil {
		return nil, fmt.Errorf("day-of-month: %w", err)
	}
	mons, monWild, err := expandCronValues(f[3], 1, 12, false)
	if err != nil {
		return nil, fmt.Errorf("month: %w", err)
	}
	dows, dowWild, err := expandCronValues(f[4], 0, 7, true)
	if err != nil {
		return nil, fmt.Errorf("day-of-week: %w", err)
	}

	optVals := func(vals []int, wild bool) []*int {
		if wild {
			return []*int{nil}
		}
		out := make([]*int, 0, len(vals))
		for _, v := range vals {
			cv := v
			out = append(out, &cv)
		}
		return out
	}

	minOpts := optVals(mins, minWild)
	hourOpts := optVals(hours, hourWild)
	monOpts := optVals(mons, monWild)
	domOpts := optVals(doms, domWild)
	dowOpts := optVals(dows, dowWild)

	const maxIntervals = 1000
	var out []LaunchdCalendarInterval
	appendProduct := func(dayList, wkList []*int) error {
		for _, mo := range monOpts {
			for _, d := range dayList {
				for _, w := range wkList {
					for _, h := range hourOpts {
						for _, m := range minOpts {
							if len(out) >= maxIntervals {
								return fmt.Errorf("cron expression expands to more than %d launchd calendar intervals", maxIntervals)
							}
							out = append(out, LaunchdCalendarInterval{
								Minute:  m,
								Hour:    h,
								Day:     d,
								Month:   mo,
								Weekday: w,
							})
						}
					}
				}
			}
		}
		return nil
	}

	if !domWild && !dowWild {
		if err := appendProduct(domOpts, []*int{nil}); err != nil {
			return nil, err
		}
		if err := appendProduct([]*int{nil}, dowOpts); err != nil {
			return nil, err
		}
	} else {
		if err := appendProduct(domOpts, dowOpts); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func expandCronValues(field string, minVal, maxVal int, isDOW bool) ([]int, bool, error) {
	if field == "*" {
		return nil, true, nil
	}
	seen := make(map[int]struct{})
	add := func(v int) {
		if isDOW && v == 7 {
			v = 0
		}
		seen[v] = struct{}{}
	}
	for _, part := range strings.Split(field, ",") {
		if strings.Contains(part, "/") {
			halves := strings.SplitN(part, "/", 2)
			step, err := strconv.Atoi(halves[1])
			if err != nil || step < 1 {
				return nil, false, fmt.Errorf("invalid step %q", part)
			}
			start, end := minVal, maxVal
			if isDOW && halves[0] == "*" {
				end = 6
			}
			if halves[0] != "*" {
				if strings.Contains(halves[0], "-") {
					start, end, err = parseNumericRange(halves[0], minVal, maxVal)
					if err != nil {
						return nil, false, err
					}
				} else {
					start, err = strconv.Atoi(halves[0])
					if err != nil || start < minVal || start > maxVal {
						return nil, false, fmt.Errorf("invalid step start %q", part)
					}
					if isDOW && start == 0 {
						end = 6
					}
				}
			}
			for v := start; v <= end; v += step {
				add(v)
			}
			continue
		}
		if strings.Contains(part, "-") {
			start, end, err := parseNumericRange(part, minVal, maxVal)
			if err != nil {
				return nil, false, err
			}
			for v := start; v <= end; v++ {
				add(v)
			}
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < minVal || n > maxVal {
			return nil, false, fmt.Errorf("invalid value %q", part)
		}
		add(n)
	}
	vals := make([]int, 0, len(seen))
	for v := range seen {
		vals = append(vals, v)
	}
	sort.Ints(vals)
	return vals, false, nil
}

// LaunchdBackend manages macOS LaunchAgent plists for periodic digest runs.
type LaunchdBackend struct {
	Runner  CmdRunner
	HomeDir string
}

func (b *LaunchdBackend) Name() string { return "launchd" }

func (b *LaunchdBackend) plistPath() string {
	return filepath.Join(b.HomeDir, "Library", "LaunchAgents", launchdLabel+".plist")
}

func (b *LaunchdBackend) logPath() string {
	return filepath.Join(b.HomeDir, "Library", "Logs", "agent-cortex-digest.log")
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func formatLaunchdPlist(execPath, configPath, logPath string, intervals []LaunchdCalendarInterval) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	b.WriteString("  <key>Label</key>\n  <string>" + xmlEscape(launchdLabel) + "</string>\n")
	b.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, arg := range []string{execPath, "--config", configPath, "digest", "--now"} {
		b.WriteString("    <string>" + xmlEscape(arg) + "</string>\n")
	}
	b.WriteString("  </array>\n")

	writeDict := func(iv LaunchdCalendarInterval, indent string) {
		if iv.Minute == nil && iv.Hour == nil && iv.Day == nil && iv.Month == nil && iv.Weekday == nil {
			b.WriteString(indent + "<dict/>\n")
			return
		}
		b.WriteString(indent + "<dict>\n")
		if iv.Month != nil {
			fmt.Fprintf(&b, "%s  <key>Month</key><integer>%d</integer>\n", indent, *iv.Month)
		}
		if iv.Day != nil {
			fmt.Fprintf(&b, "%s  <key>Day</key><integer>%d</integer>\n", indent, *iv.Day)
		}
		if iv.Weekday != nil {
			fmt.Fprintf(&b, "%s  <key>Weekday</key><integer>%d</integer>\n", indent, *iv.Weekday)
		}
		if iv.Hour != nil {
			fmt.Fprintf(&b, "%s  <key>Hour</key><integer>%d</integer>\n", indent, *iv.Hour)
		}
		if iv.Minute != nil {
			fmt.Fprintf(&b, "%s  <key>Minute</key><integer>%d</integer>\n", indent, *iv.Minute)
		}
		b.WriteString(indent + "</dict>\n")
	}

	b.WriteString("  <key>StartCalendarInterval</key>\n")
	if len(intervals) == 1 {
		writeDict(intervals[0], "  ")
	} else {
		b.WriteString("  <array>\n")
		for _, iv := range intervals {
			writeDict(iv, "    ")
		}
		b.WriteString("  </array>\n")
	}

	b.WriteString("  <key>StandardOutPath</key>\n  <string>" + xmlEscape(logPath) + "</string>\n")
	b.WriteString("  <key>StandardErrorPath</key>\n  <string>" + xmlEscape(logPath) + "</string>\n")
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

func writeFileAtomicMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Chmod(path, mode)
}

func (b *LaunchdBackend) Install(ctx context.Context, schedule, execPath, configPath string) error {
	intervals, err := CronToLaunchdCalendarIntervals(schedule)
	if err != nil {
		return fmt.Errorf("invalid launchd schedule %q: %w", schedule, err)
	}
	plistPath := b.plistPath()
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o700); err != nil {
		return fmt.Errorf("create LaunchAgents dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(b.logPath()), 0o700); err != nil {
		return fmt.Errorf("create launchd log dir: %w", err)
	}

	prev, prevErr := os.ReadFile(plistPath)
	hadPrev := prevErr == nil
	content := formatLaunchdPlist(execPath, configPath, b.logPath(), intervals)
	if err := writeFileAtomicMode(plistPath, []byte(content), 0o600); err != nil {
		return fmt.Errorf("write launchd plist: %w", err)
	}

	_, _, _ = b.Runner.Run(ctx, "", "launchctl", "unload", plistPath)
	if _, stderr, err := b.Runner.Run(ctx, "", "launchctl", "load", "-w", plistPath); err != nil {
		if hadPrev {
			_ = writeFileAtomicMode(plistPath, prev, 0o600)
			_, _, _ = b.Runner.Run(ctx, "", "launchctl", "load", "-w", plistPath)
		} else {
			_ = os.Remove(plistPath)
		}
		return formatCmdErr("launchctl load", err, stderr)
	}
	return nil
}

func (b *LaunchdBackend) Uninstall(ctx context.Context) error {
	plistPath := b.plistPath()
	_, _, _ = b.Runner.Run(ctx, "", "launchctl", "unload", "-w", plistPath)
	if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove launchd plist: %w", err)
	}
	return nil
}

func (b *LaunchdBackend) Status(ctx context.Context) (*ScheduleStatus, error) {
	plistPath := b.plistPath()
	if _, err := os.Stat(plistPath); errors.Is(err, os.ErrNotExist) {
		return &ScheduleStatus{Backend: "launchd", Installed: false, Active: false}, nil
	} else if err != nil {
		return nil, fmt.Errorf("stat launchd plist: %w", err)
	}
	_, _, err := b.Runner.Run(ctx, "", "launchctl", "list", launchdLabel)
	return &ScheduleStatus{
		Backend:   "launchd",
		Installed: true,
		Active:    err == nil,
		Detail:    plistPath,
	}, nil
}

// CronToOnCalendar converts a 5-field cron string into its primary systemd OnCalendar specification.
// For cron expressions restricting both DOM and DOW (Vixie OR semantics), use CronToOnCalendarLines.
func CronToOnCalendar(expr string) string {
	lines, err := CronToOnCalendarLines(expr)
	if err != nil || len(lines) == 0 {
		return "*-*-* *:00:00"
	}
	return lines[0]
}

var systemdWeekdays = [8]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

// CronToOnCalendarLines converts a 5-field cron string into one or more valid systemd
// OnCalendar specifications, preserving Vixie cron OR semantics when both DOM and DOW are set.
func CronToOnCalendarLines(expr string) ([]string, error) {
	if err := config.ValidateCron(expr); err != nil {
		return nil, err
	}
	f := strings.Fields(strings.TrimSpace(expr))
	minF, hourF, domF, monF, dowF := f[0], f[1], f[2], f[3], f[4]

	monSpec, err := convertCronNumericField(monF, 1, 12)
	if err != nil {
		return nil, fmt.Errorf("month: %w", err)
	}
	domSpec, err := convertCronNumericField(domF, 1, 31)
	if err != nil {
		return nil, fmt.Errorf("day-of-month: %w", err)
	}
	hourSpec, err := convertCronNumericField(hourF, 0, 23)
	if err != nil {
		return nil, fmt.Errorf("hour: %w", err)
	}
	minSpec, err := convertCronNumericField(minF, 0, 59)
	if err != nil {
		return nil, fmt.Errorf("minute: %w", err)
	}
	dowSpec, err := convertCronDOWField(dowF)
	if err != nil {
		return nil, fmt.Errorf("day-of-week: %w", err)
	}

	timeSpec := fmt.Sprintf("%s:%s:00", hourSpec, minSpec)
	if domF != "*" && dowF != "*" {
		return []string{
			fmt.Sprintf("*-%s-%s %s", monSpec, domSpec, timeSpec),
			fmt.Sprintf("%s *-%s-* %s", dowSpec, monSpec, timeSpec),
		}, nil
	}
	if dowF != "*" {
		return []string{fmt.Sprintf("%s *-%s-%s %s", dowSpec, monSpec, domSpec, timeSpec)}, nil
	}
	return []string{fmt.Sprintf("*-%s-%s %s", monSpec, domSpec, timeSpec)}, nil
}

func convertCronNumericField(field string, minVal, maxVal int) (string, error) {
	if field == "*" {
		return "*", nil
	}
	parts := strings.Split(field, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.HasPrefix(part, "*/") {
			stepStr := strings.TrimPrefix(part, "*/")
			step, err := strconv.Atoi(stepStr)
			if err != nil || step < 1 {
				return "", fmt.Errorf("invalid step %q", part)
			}
			out = append(out, fmt.Sprintf("%02d/%d", minVal, step))
			continue
		}
		if strings.Contains(part, "/") {
			halves := strings.SplitN(part, "/", 2)
			step, err := strconv.Atoi(halves[1])
			if err != nil || step < 1 {
				return "", fmt.Errorf("invalid step %q", part)
			}
			var start, end int
			if halves[0] == "*" {
				start, end = minVal, maxVal
			} else if strings.Contains(halves[0], "-") {
				start, end, err = parseNumericRange(halves[0], minVal, maxVal)
				if err != nil {
					return "", err
				}
			} else {
				start, err = strconv.Atoi(halves[0])
				if err != nil || start < minVal || start > maxVal {
					return "", fmt.Errorf("invalid step start %q", part)
				}
				end = maxVal
			}
			for v := start; v <= end; v += step {
				out = append(out, fmt.Sprintf("%02d", v))
			}
			continue
		}
		if strings.Contains(part, "-") {
			start, end, err := parseNumericRange(part, minVal, maxVal)
			if err != nil {
				return "", err
			}
			out = append(out, fmt.Sprintf("%02d..%02d", start, end))
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < minVal || n > maxVal {
			return "", fmt.Errorf("invalid value %q", part)
		}
		out = append(out, fmt.Sprintf("%02d", n))
	}
	return strings.Join(out, ","), nil
}

func convertCronDOWField(field string) (string, error) {
	if field == "*" {
		return "*", nil
	}
	parts := strings.Split(field, ",")
	var out []string
	seen := make(map[string]struct{})
	addName := func(name string) {
		if _, dup := seen[name]; !dup {
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	for _, part := range parts {
		if strings.Contains(part, "/") {
			halves := strings.SplitN(part, "/", 2)
			step, err := strconv.Atoi(halves[1])
			if err != nil || step < 1 {
				return "", fmt.Errorf("invalid step %q", part)
			}
			start, end := 0, 6
			if halves[0] != "*" {
				if strings.Contains(halves[0], "-") {
					start, end, err = parseNumericRange(halves[0], 0, 7)
					if err != nil {
						return "", err
					}
				} else {
					start, err = strconv.Atoi(halves[0])
					if err != nil || start < 0 || start > 7 {
						return "", fmt.Errorf("invalid weekday step start %q", part)
					}
					if start == 0 {
						end = 6
					} else {
						end = 7
					}
				}
			}
			for v := start; v <= end; v += step {
				addName(systemdWeekdays[v])
			}
			continue
		}
		if strings.Contains(part, "-") {
			start, end, err := parseNumericRange(part, 0, 7)
			if err != nil {
				return "", err
			}
			// systemd orders weekdays Mon..Sun and rejects Sun..* ranges.
			if (start == 0 && end >= 6) || (start == 1 && end == 7) {
				return "Mon..Sun", nil
			}
			if start == end {
				addName(systemdWeekdays[start])
				continue
			}
			if start == 0 {
				addName("Sun")
				if end == 1 {
					addName("Mon")
				} else {
					addName("Mon.." + systemdWeekdays[end])
				}
				continue
			}
			addName(systemdWeekdays[start] + ".." + systemdWeekdays[end])
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 7 {
			return "", fmt.Errorf("invalid weekday %q", part)
		}
		addName(systemdWeekdays[n])
	}
	return strings.Join(out, ","), nil
}

func parseNumericRange(expr string, minVal, maxVal int) (int, int, error) {
	bounds := strings.SplitN(expr, "-", 2)
	if len(bounds) != 2 {
		return 0, 0, fmt.Errorf("invalid range %q", expr)
	}
	start, err1 := strconv.Atoi(bounds[0])
	end, err2 := strconv.Atoi(bounds[1])
	if err1 != nil || err2 != nil || start < minVal || end > maxVal || start > end {
		return 0, 0, fmt.Errorf("invalid range %q", expr)
	}
	return start, end, nil
}
