package cli

import (
	"fmt"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/spf13/cobra"
)

// Version, Commit, and BuildDate are populated at build time via -ldflags -X.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

func init() {
	RegisterCommand(newVersionCmd)
}

func newVersionCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print cortex build version metadata",
		Args:  UsageArgs(cobra.NoArgs),
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("compact") && cmd.Flags().Changed("json") {
				return NewExitError(2, "--compact and --json are mutually exclusive")
			}
			// Best-effort config load so core.output_default is honored without failing if config is missing.
			if cfgPath, explicit, err := config.ResolveConfigPath(app.ConfigFlag); err == nil {
				if cfg, lerr := config.LoadOrDefault(cfgPath, explicit); lerr == nil {
					app.ConfigPath = cfgPath
					app.Cfg = cfg
				}
			}
			app.resolveOutputMode(cmd)
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]string{
					"version": Version,
					"commit":  Commit,
					"date":    BuildDate,
				})
			}
			_, err := fmt.Fprintf(app.Stdout, "cortex %s commit=%s date=%s\n", Version, Commit, BuildDate)
			return err
		},
	}
}
