package cli

import (
	"fmt"

	"github.com/danny/agent-cortex/internal/harness"
	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newHarnessCmd)
}

func newHarnessCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "harness",
		Short: "Inspect and install post-turn ingestion hooks for AI coding harnesses",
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

	parent.AddCommand(listCmd, printCmd, installCmd)
	return parent
}
