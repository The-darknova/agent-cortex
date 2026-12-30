package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/The-darknova/agent-cortex/internal/pipeline"
	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newScheduleCmd)
}

func newScheduleCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "schedule",
		Short: "Install, uninstall, or check periodic digest scheduling (systemd, cron, launchd)",
		RunE:  parentSubcommandRunE,
	}

	installCmd := &cobra.Command{
		Use:   "install",
		Short: "Install periodic digest timer/cron matching pipeline.schedule",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			be, err := pipeline.ResolveSchedulerBackend(cmd.Context(), app.Cfg.Pipeline.SchedulerBackend, app.CmdRunner, app.HomeDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			execPath, err := os.Executable()
			if err != nil {
				lp, lerr := exec.LookPath("cortex")
				if lerr != nil {
					return WrapExitError(1, fmt.Errorf("resolve cortex executable: %w", err))
				}
				execPath = lp
			}
			absExec, err := filepath.Abs(execPath)
			if err != nil {
				return WrapExitError(1, fmt.Errorf("abs executable path: %w", err))
			}
			absCfg, err := filepath.Abs(app.ConfigPath)
			if err != nil {
				return WrapExitError(1, fmt.Errorf("abs config path: %w", err))
			}
			if err := be.Install(cmd.Context(), app.Cfg.Pipeline.Schedule, absExec, absCfg); err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"status":   "installed",
					"backend":  be.Name(),
					"schedule": app.Cfg.Pipeline.Schedule,
				})
			}
			_, err = fmt.Fprintf(app.Stdout, "status=installed backend=%s schedule=%q\n", be.Name(), app.Cfg.Pipeline.Schedule)
			return err
		},
	}

	uninstallCmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove periodic digest timer/cron",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			be, err := pipeline.ResolveSchedulerBackend(cmd.Context(), app.Cfg.Pipeline.SchedulerBackend, app.CmdRunner, app.HomeDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			if err := be.Uninstall(cmd.Context()); err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"status":  "uninstalled",
					"backend": be.Name(),
				})
			}
			_, err = fmt.Fprintf(app.Stdout, "status=uninstalled backend=%s\n", be.Name())
			return err
		},
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show digest schedule status",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			be, err := pipeline.ResolveSchedulerBackend(cmd.Context(), app.Cfg.Pipeline.SchedulerBackend, app.CmdRunner, app.HomeDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			st, err := be.Status(cmd.Context())
			if err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, st)
			}
			_, err = fmt.Fprintf(app.Stdout, "backend=%s installed=%t active=%t schedule=%q\n",
				st.Backend, st.Installed, st.Active, st.Schedule)
			return err
		},
	}

	parent.AddCommand(installCmd, uninstallCmd, statusCmd)
	return parent
}
