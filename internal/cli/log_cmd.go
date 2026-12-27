package cli

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

func newLogCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "log",
		Short: "Search and slice local staging logs progressively",
		RunE:  parentSubcommandRunE,
	}

	var (
		limitFlag   int
		harnessFlag string
		matchFlag   string
	)
	searchCmd := &cobra.Command{
		Use:   "search <query>",
		Short: "Search staging logs and return pointers with <=20-word snippets",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if limitFlag < 1 {
				return NewExitError(2, fmt.Sprintf("invalid --limit %d (must be >= 1)", limitFlag))
			}
			matchMode, err := store.ValidateMatchMode(matchFlag)
			if err != nil {
				return WrapExitError(2, err)
			}

			ss, err := app.OpenStaging()
			if err != nil {
				return err
			}
			defer func() { _ = ss.Close() }()

			results, err := ss.SearchLogWithMatch(cmd.Context(), args[0], harnessFlag, limitFlag, matchMode)
			if err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"query":   args[0],
					"match":   matchMode,
					"results": results,
				})
			}

			if len(results) == 0 {
				_, err = fmt.Fprintln(app.Stdout, "none")
				return err
			}
			for _, r := range results {
				ec := "null"
				if r.ExitCode != nil {
					ec = strconv.Itoa(*r.ExitCode)
				}
				if _, err := fmt.Fprintf(app.Stdout, "%s session=%s harness=%s turn=%d role=%s exit=%s snippet=%q\n",
					r.ChunkID, r.SessionID, r.Harness, r.TurnIndex, r.Role, ec, r.Snippet,
				); err != nil {
					return err
				}
			}
			return nil
		},
	}
	searchCmd.Flags().IntVar(&limitFlag, "limit", 5, "Maximum number of results")
	searchCmd.Flags().StringVar(&harnessFlag, "harness", "", "Filter by harness name")
	searchCmd.Flags().StringVar(&matchFlag, "match", "auto", "FTS multi-word match mode (auto|all|any)")

	var windowFlag int
	sliceCmd := &cobra.Command{
		Use:   "slice <chunk_id>",
		Short: "Fetch an exact turn window around a chunk_id",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if windowFlag < 0 {
				return NewExitError(2, fmt.Sprintf("invalid --window %d (must be >= 0)", windowFlag))
			}

			ss, err := app.OpenStaging()
			if err != nil {
				return err
			}
			defer func() { _ = ss.Close() }()

			chunks, err := ss.SliceLog(cmd.Context(), args[0], windowFlag)
			if errors.Is(err, store.ErrNotFound) {
				return WrapExitError(1, fmt.Errorf("chunk %q not found", args[0]))
			}
			if err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"chunk_id": args[0],
					"window":   windowFlag,
					"chunks":   chunks,
				})
			}

			for _, c := range chunks {
				ec := "null"
				if c.ExitCode != nil {
					ec = strconv.Itoa(*c.ExitCode)
				}
				if _, err := fmt.Fprintf(app.Stdout, "[turn=%d id=%s role=%s tool=%s exit=%s] %s\n",
					c.TurnIndex, c.ID, c.Role, c.ToolName, ec, c.Content,
				); err != nil {
					return err
				}
			}
			return nil
		},
	}
	sliceCmd.Flags().IntVar(&windowFlag, "window", 2, "Number of turns before and after target chunk")

	parent.AddCommand(searchCmd, sliceCmd)
	return parent
}
