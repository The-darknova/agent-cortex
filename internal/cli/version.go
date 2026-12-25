package cli

import (
	"fmt"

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
