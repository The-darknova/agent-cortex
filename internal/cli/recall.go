package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

func newRecallCmd(app *App) *cobra.Command {
	var (
		typeFlag  string
		limitFlag int
		matchFlag string
	)

	cmd := &cobra.Command{
		Use:   "recall <query>",
		Short: "Recall entities and rules matching a query",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if typeFlag != "all" && typeFlag != "entity" && typeFlag != "rule" {
				return NewExitError(2, fmt.Sprintf("invalid --type %q (expected all|entity|rule)", typeFlag))
			}
			if limitFlag < 1 {
				return NewExitError(2, fmt.Sprintf("invalid --limit %d (must be >= 1)", limitFlag))
			}
			matchMode, err := store.ValidateMatchMode(matchFlag)
			if err != nil {
				return WrapExitError(2, err)
			}

			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			results, err := cs.RecallWithMatch(cmd.Context(), args[0], typeFlag, limitFlag, matchMode)
			if err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"query":   args[0],
					"type":    typeFlag,
					"limit":   limitFlag,
					"match":   matchMode,
					"results": results,
				})
			}

			if len(results) == 0 {
				_, err = fmt.Fprintln(app.Stdout, "none")
				return err
			}
			for _, r := range results {
				attrStr := ""
				if len(r.Attributes) > 0 {
					keys := make([]string, 0, len(r.Attributes))
					for k := range r.Attributes {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					parts := make([]string, 0, len(keys))
					for _, k := range keys {
						parts = append(parts, fmt.Sprintf("%s=%s", k, r.Attributes[k]))
					}
					attrStr = " {" + strings.Join(parts, ", ") + "}"
				}
				if _, err := fmt.Fprintf(app.Stdout, "[%s] %s (%s, score=%.2f): %s%s\n",
					r.RecordType, r.Title, r.Subtitle, r.Score, r.Snippet, attrStr,
				); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&typeFlag, "type", "all", "Record type filter (all|entity|rule)")
	cmd.Flags().IntVar(&limitFlag, "limit", 5, "Maximum number of results")
	cmd.Flags().StringVar(&matchFlag, "match", "auto", "FTS multi-word match mode (auto|all|any)")
	return cmd
}
