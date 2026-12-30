package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/pipeline"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
	"github.com/spf13/cobra"
)

// App holds shared CLI runtime state, I/O streams, and resolved configuration.
type App struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	CompactFlag bool
	JSONFlag    bool
	ConfigFlag  string

	ConfigPath    string
	ConfigExp     bool
	ConfigLoadErr error
	Cfg           *config.Config
	JSONMode      bool

	// Injectable hooks for tests (nil defaults to OS implementations).
	Keyring   vault.Keyring
	TTY       vault.TTYPrompt
	Clipboard vault.Clipboard
	CmdRunner pipeline.CmdRunner
	HomeDir   string
}

func (a *App) keyring() vault.Keyring {
	if a.Keyring != nil {
		return a.Keyring
	}
	return vault.OSKeyring{}
}

func (a *App) tty() vault.TTYPrompt {
	if a.TTY != nil {
		return a.TTY
	}
	return vault.DevTTYPrompt{}
}

func (a *App) clipboard() vault.Clipboard {
	if a.Clipboard != nil {
		return a.Clipboard
	}
	return vault.SystemClipboard{}
}

var extraCmdBuilders []func(*App) *cobra.Command

// RegisterCommand registers a top-level subcommand builder to be attached to the root command.
// Later phases call this from init() in their own internal/cli/<cmd>.go files.
func RegisterCommand(builder func(*App) *cobra.Command) {
	extraCmdBuilders = append(extraCmdBuilders, builder)
}

// UsageArgs wraps a Cobra PositionalArgs validator so any argument error maps to exit code 2.
func UsageArgs(fn cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := fn(cmd, args); err != nil {
			return WrapExitError(2, err)
		}
		return nil
	}
}

// NewRootCmd builds the Cobra command tree bound to app.
func NewRootCmd(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:           "cortex",
		Short:         "Local-first knowledge factory, secrets broker, and sync CLI for AI agents",
		Version:       Version,
		SilenceErrors: true,
		SilenceUsage:  true,
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("compact") && cmd.Flags().Changed("json") {
				return NewExitError(2, "--compact and --json are mutually exclusive")
			}
			// init handles creating a missing config file itself; doctor reports config errors as diagnostics.
			if cmd.Name() == "init" || cmd.Name() == "doctor" {
				return app.ResolveModeWithoutRequiredConfig(cmd)
			}
			return app.LoadConfig(cmd)
		},
	}

	root.SetIn(app.Stdin)
	root.SetOut(app.Stdout)
	root.SetErr(app.Stderr)
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return WrapExitError(2, err)
	})

	pf := root.PersistentFlags()
	pf.BoolVar(&app.CompactFlag, "compact", false, "Compact token-minimized output")
	pf.BoolVar(&app.JSONFlag, "json", false, "Machine-readable JSON output")
	pf.StringVar(&app.ConfigFlag, "config", "", "Path to config.toml")

	root.AddCommand(
		newInitCmd(app),
		newConfigCmd(app),
		newIndexCmd(app),
		newRecallCmd(app),
		newRememberCmd(app),
		newEntityCmd(app),
		newRuleCmd(app),
		newIngestCmd(app),
		newLogCmd(app),
	)
	for _, build := range extraCmdBuilders {
		root.AddCommand(build(app))
	}

	return root
}

// ResolveModeWithoutRequiredConfig resolves config path and output mode when config.toml
// may be missing or invalid (used by `cortex init` and `cortex doctor`).
func (a *App) ResolveModeWithoutRequiredConfig(cmd *cobra.Command) error {
	p, exp, err := config.ResolveConfigPath(a.ConfigFlag)
	if err != nil {
		return WrapExitError(2, err)
	}
	a.ConfigPath = p
	a.ConfigExp = exp

	cfg, err := config.LoadOrDefault(p, false)
	if err == nil {
		a.Cfg = cfg
		a.ConfigLoadErr = nil
	} else {
		a.ConfigLoadErr = err
		def := config.DefaultConfig()
		_ = def.ExpandPaths()
		a.Cfg = def
	}
	a.resolveOutputMode(cmd)
	return nil
}

// LoadConfig resolves, loads, validates config, and sets JSONMode according to precedence.
func (a *App) LoadConfig(cmd *cobra.Command) error {
	p, exp, err := config.ResolveConfigPath(a.ConfigFlag)
	if err != nil {
		return WrapExitError(2, err)
	}
	a.ConfigPath = p
	a.ConfigExp = exp

	cfg, err := config.LoadOrDefault(p, exp)
	if err != nil {
		return WrapExitError(2, err)
	}
	a.Cfg = cfg
	a.resolveOutputMode(cmd)
	return nil
}

func (a *App) resolveOutputMode(cmd *cobra.Command) {
	if cmd.Flags().Changed("json") {
		a.JSONMode = a.JSONFlag
		return
	}
	if cmd.Flags().Changed("compact") {
		a.JSONMode = !a.CompactFlag
		return
	}
	if a.Cfg != nil && a.Cfg.Core.OutputDefault == "json" {
		a.JSONMode = true
		return
	}
	a.JSONMode = false
}

// OpenCortex opens cortex.db using the loaded configuration.
func (a *App) OpenCortex() (*store.CortexStore, error) {
	cs, err := store.OpenCortex(a.Cfg.Core.DataDir)
	if err != nil {
		return nil, WrapExitError(1, err)
	}
	return cs, nil
}

// OpenStaging opens staging.db using the loaded configuration.
func (a *App) OpenStaging() (*store.StagingStore, error) {
	ss, err := store.OpenStaging(a.Cfg.Core.DataDir)
	if err != nil {
		return nil, WrapExitError(1, err)
	}
	return ss, nil
}

// parentSubcommandRunE prints help when a parent command group is invoked with no args,
// and exits 2 when passed an unknown subcommand name.
func parentSubcommandRunE(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return NewExitError(2, fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath()))
	}
	return cmd.Help()
}

// Execute runs the CLI with os.Args[1:] and standard I/O streams, returning the exit code.
func Execute() int {
	return ExecuteArgs(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
}

// ExecuteArgs runs the CLI with explicit arguments and streams, returning the exit code.
func ExecuteArgs(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := &App{
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
	}
	return ExecuteArgsWithApp(app, args)
}

// ExecuteArgsWithApp runs the CLI using a preconfigured App (allowing test injection of keyring/TTY/clipboard).
func ExecuteArgsWithApp(app *App, args []string) int {
	root := NewRootCmd(app)
	root.SetArgs(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}

	code := 2
	silent := false
	var ee *ExitError
	if errors.As(err, &ee) {
		code = ee.Code
		silent = ee.Silent
	}

	if !silent {
		jsonErr := app.JSONMode
		if !jsonErr && wantsJSONBeforePreRun(args) {
			jsonErr = true
		}
		WriteError(app.Stderr, jsonErr, code, err)
	}
	return code
}

func wantsJSONBeforePreRun(args []string) bool {
	hasJSON := false
	hasCompact := false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch {
		case a == "--json" || a == "--json=true":
			hasJSON = true
		case a == "--compact" || a == "--compact=true":
			hasCompact = true
		case strings.HasPrefix(a, "--json="):
			hasJSON = false
		case strings.HasPrefix(a, "--compact="):
			hasCompact = false
		}
	}
	return hasJSON && !hasCompact
}
