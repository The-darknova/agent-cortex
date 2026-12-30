package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newCompletionCmd)
}

func newCompletionCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "completion",
		Short: "Generate shell completion scripts (bash, zsh, fish)",
		Long: `Generate shell completion scripts for cortex without requiring config.toml.

Examples:
  Bash: source <(cortex completion bash)
  Zsh:  cortex completion zsh > "${fpath[1]}/_cortex"
  Fish: cortex completion fish | source`,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("compact") && cmd.Flags().Changed("json") {
				return NewExitError(2, "--compact and --json are mutually exclusive")
			}
			return nil
		},
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return NewExitError(2, fmt.Sprintf("unknown shell %q (expected bash, zsh, or fish)", args[0]))
			}
			return cmd.Help()
		},
	}

	var bashNoDesc bool
	bashCmd := &cobra.Command{
		Use:                   "bash",
		Short:                 "Generate bash completion script",
		DisableFlagsInUseLine: true,
		Args:                  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			return WrapExitError(1, cmd.Root().GenBashCompletionV2(app.Stdout, !bashNoDesc))
		},
	}
	bashCmd.Flags().BoolVar(&bashNoDesc, "no-descriptions", false, "Disable completion descriptions")

	var zshNoDesc bool
	zshCmd := &cobra.Command{
		Use:                   "zsh",
		Short:                 "Generate zsh completion script",
		DisableFlagsInUseLine: true,
		Args:                  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			if zshNoDesc {
				return WrapExitError(1, cmd.Root().GenZshCompletionNoDesc(app.Stdout))
			}
			return WrapExitError(1, cmd.Root().GenZshCompletion(app.Stdout))
		},
	}
	zshCmd.Flags().BoolVar(&zshNoDesc, "no-descriptions", false, "Disable completion descriptions")

	var fishNoDesc bool
	fishCmd := &cobra.Command{
		Use:                   "fish",
		Short:                 "Generate fish completion script",
		DisableFlagsInUseLine: true,
		Args:                  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			return WrapExitError(1, cmd.Root().GenFishCompletion(app.Stdout, !fishNoDesc))
		},
	}
	fishCmd.Flags().BoolVar(&fishNoDesc, "no-descriptions", false, "Disable completion descriptions")

	parent.AddCommand(bashCmd, zshCmd, fishCmd)
	return parent
}
