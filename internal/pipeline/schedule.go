package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/config"
)

const cronTag = "# agent-cortex-digest"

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

// ResolveSchedulerBackend selects systemd or cron based on config ("auto", "systemd", "cron").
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
	case "auto", "":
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
	onCal := CronToOnCalendar(schedule)

	dir := b.unitDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create systemd user dir: %w", err)
	}

	envFile := filepath.Join(filepath.Dir(configPath), "env")
	serviceBody := fmt.Sprintf(`[Unit]
Description=agent-cortex consolidation digest

[Service]
Type=oneshot
# Optional environment file for CORTEX_LLM_KEY, CORTEX_S3_*, CORTEX_TURSO_TOKEN, or CORTEX_PASSPHRASE.
EnvironmentFile=-%s
ExecStart=%q --config %q digest --now
`, envFile, execPath, configPath)

	timerBody := fmt.Sprintf(`[Unit]
Description=Periodic agent-cortex consolidation digest

[Timer]
OnCalendar=%s
Persistent=true

[Install]
WantedBy=timers.target
`, onCal)

	if err := os.WriteFile(filepath.Join(dir, "cortex-digest.service"), []byte(serviceBody), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "cortex-digest.timer"), []byte(timerBody), 0o600); err != nil {
		return err
	}

	if _, stderr, err := b.Runner.Run(ctx, "", "systemctl", "--user", "daemon-reload"); err != nil {
		return formatCmdErr("systemctl daemon-reload", err, stderr)
	}
	if _, stderr, err := b.Runner.Run(ctx, "", "systemctl", "--user", "enable", "--now", "cortex-digest.timer"); err != nil {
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

	sched := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "OnCalendar=") {
			sched = strings.TrimPrefix(line, "OnCalendar=")
			break
		}
	}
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
	if err := config.ValidateCron(schedule); err != nil {
		return fmt.Errorf("invalid schedule %q: %w", schedule, err)
	}
	existing, stderr, err := b.Runner.Run(ctx, "", "crontab", "-l")
	if err != nil && !isEmptyCrontabErr(stderr, err) {
		return formatCmdErr("crontab -l", err, stderr)
	}

	var kept []string
	for _, line := range strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n") {
		if strings.Contains(line, cronTag) {
			continue
		}
		if strings.TrimSpace(line) != "" {
			kept = append(kept, line)
		}
	}
	entry := fmt.Sprintf("%s %q --config %q digest --now %s", schedule, execPath, configPath, cronTag)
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
	for _, line := range strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n") {
		if strings.Contains(line, cronTag) {
			continue
		}
		if strings.TrimSpace(line) != "" {
			kept = append(kept, line)
		}
	}
	newTab := ""
	if len(kept) > 0 {
		newTab = strings.Join(kept, "\n") + "\n"
	}
	if _, stderr, err := b.Runner.Run(ctx, newTab, "crontab", "-"); err != nil {
		return formatCmdErr("update crontab", err, stderr)
	}
	return nil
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
	if trimmed != "" {
		return fmt.Errorf("%s: %v (%s)", op, err, trimmed)
	}
	return fmt.Errorf("%s: %v", op, err)
}

// CronToOnCalendar converts a 5-field cron string into a systemd OnCalendar specification.
func CronToOnCalendar(expr string) string {
	f := strings.Fields(strings.TrimSpace(expr))
	if len(f) != 5 {
		return "*-*-* *:00:00"
	}
	minF, hourF, domF, monF, dowF := f[0], f[1], f[2], f[3], f[4]
	conv := func(field, zeroPad string) string {
		if field == "*" {
			return "*"
		}
		if strings.HasPrefix(field, "*/") {
			step := strings.TrimPrefix(field, "*/")
			return zeroPad + "/" + step
		}
		if n, err := strconv.Atoi(field); err == nil {
			return fmt.Sprintf("%02d", n)
		}
		return field
	}
	dowPrefix := ""
	if dowF != "*" {
		dowPrefix = dowF + " "
	}
	return fmt.Sprintf("%s*-%s-%s %s:%s:00",
		dowPrefix,
		conv(monF, "01"),
		conv(domF, "01"),
		conv(hourF, "00"),
		conv(minF, "00"),
	)
}
