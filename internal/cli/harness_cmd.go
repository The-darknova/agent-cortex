package cli

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/The-darknova/agent-cortex/internal/harness"
	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newHarnessCmd)
}

func newHarnessCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "harness",
		Short: "Inspect and install post-turn ingestion hooks for AI coding harnesses",
		RunE:  parentSubcommandRunE,
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List supported harness integrations",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			items := harness.ListHarnesses()
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{"harnesses": items})
			}
			for _, it := range items {
				if _, err := fmt.Fprintf(app.Stdout, "%s script=%s snippet=%s - %s\n",
					it.Name, it.ScriptName, it.SnippetName, it.Description); err != nil {
					return err
				}
			}
			return nil
		},
	}

	printCmd := &cobra.Command{
		Use:   "print <name>",
		Short: "Print embedded hook script and configuration snippet",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			info, err := harness.GetHarness(args[0])
			if err != nil {
				return WrapExitError(2, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, info)
			}
			out, err := harness.PrintHook(args[0])
			if err != nil {
				return WrapExitError(2, err)
			}
			_, err = fmt.Fprint(app.Stdout, out)
			return err
		},
	}

	var dirFlag string
	installCmd := &cobra.Command{
		Use:   "install <name>",
		Short: "Install hook script and example snippet into target directory",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := harness.InstallHook(args[0], dirFlag)
			if err != nil {
				return WrapExitError(2, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, res)
			}
			_, err = fmt.Fprintf(app.Stdout, "status=installed harness=%s script=%s snippet=%s\n",
				res.Harness, res.ScriptPath, res.SnippetPath)
			return err
		},
	}
	installCmd.Flags().StringVar(&dirFlag, "dir", "", "Target installation directory (default ~/.config/cortex/hooks/<name>)")

	var (
		watchDirsFlag  []string
		watchHarness   string
		watchPollFlag  string
		watchOnceFlag  bool
		watchFlushEOF  bool
		watchRoleFlag  string
		watchWorkspace string
	)
	watchCmd := &cobra.Command{
		Use:   "watch",
		Short: "Poll local log directories or files and ingest new turns into staging.db",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			specs := watchDirsFlag
			if len(specs) == 0 && app.Cfg != nil {
				specs = app.Cfg.Harnesses.WatchDirs
			}
			if len(specs) == 0 {
				return NewExitError(2, "no watch targets specified (pass --dir or configure harnesses.watch_dirs)")
			}

			targets := make([]harness.WatchTarget, 0, len(specs))
			for _, spec := range specs {
				t, err := harness.ParseWatchTarget(spec, watchHarness)
				if err != nil {
					return WrapExitError(2, err)
				}
				targets = append(targets, t)
			}

			pollInterval := 2 * time.Second
			if app.Cfg != nil && app.Cfg.Harnesses.WatchPollSeconds > 0 {
				pollInterval = time.Duration(app.Cfg.Harnesses.WatchPollSeconds) * time.Second
			}
			if strings.TrimSpace(watchPollFlag) != "" {
				d, err := time.ParseDuration(watchPollFlag)
				if err != nil || d <= 0 {
					return NewExitError(2, fmt.Sprintf("invalid --poll duration %q", watchPollFlag))
				}
				pollInterval = d
			}

			switch watchRoleFlag {
			case "user", "assistant", "tool":
			default:
				return NewExitError(2, fmt.Sprintf("invalid --role %q (expected user|assistant|tool)", watchRoleFlag))
			}

			ss, err := app.OpenStaging()
			if err != nil {
				return err
			}
			defer func() { _ = ss.Close() }()

			ctx := cmd.Context()
			if !watchOnceFlag {
				var stop func()
				ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
				defer stop()
			}

			sum, err := harness.Watch(ctx, ss, harness.WatchOptions{
				Targets:      targets,
				PollInterval: pollInterval,
				Once:         watchOnceFlag,
				FlushEOF:     watchFlushEOF,
				DefaultRole:  watchRoleFlag,
				Workspace:    watchWorkspace,
			})
			if err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, sum)
			}
			_, err = fmt.Fprintf(app.Stdout, "cycles=%d files=%d ingested=%d errors=%d\n",
				sum.Cycles, sum.FilesScanned, sum.ChunksIngested, len(sum.Errors))
			return err
		},
	}
	watchCmd.Flags().StringArrayVar(&watchDirsFlag, "dir", nil, "File, directory, or <harness>:<path> to watch (repeatable)")
	watchCmd.Flags().StringVar(&watchHarness, "harness", "generic", "Default harness name for watch targets without a prefix")
	watchCmd.Flags().StringVar(&watchPollFlag, "poll", "", "Poll interval duration (default harnesses.watch_poll_seconds)")
	watchCmd.Flags().BoolVar(&watchOnceFlag, "once", false, "Run a single scan cycle and exit")
	watchCmd.Flags().BoolVar(&watchFlushEOF, "flush-eof", false, "Consume trailing non-newline-terminated bytes (for closed archive files only)")
	watchCmd.Flags().StringVar(&watchRoleFlag, "role", "assistant", "Default role for plain-text log lines (user|assistant|tool)")
	watchCmd.Flags().StringVar(&watchWorkspace, "workspace", "", "Workspace path recorded on ingested sessions")

	parent.AddCommand(listCmd, printCmd, installCmd, watchCmd)
	return parent
}
