package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

func newRuleCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "rule",
		Short: "Manage curated rules and preferences",
		RunE:  parentSubcommandRunE,
	}

	var (
		listScope  string
		listStatus string
	)
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List curated rules",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch listStatus {
			case "", "active", "pending_review", "rejected", "all":
			default:
				return NewExitError(2, fmt.Sprintf("invalid --status %q (expected active|pending_review|rejected|all)", listStatus))
			}

			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			rules, err := cs.ListRules(cmd.Context(), listScope, listStatus)
			if err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{"rules": rules})
			}
			if len(rules) == 0 {
				_, err = fmt.Fprintln(app.Stdout, "none")
				return err
			}
			for _, r := range rules {
				if _, err := fmt.Fprintf(app.Stdout, "%s [%s/%s] (%s) %s: %s\n", r.ID, r.Category, r.Scope, r.Status, r.Title, r.Content); err != nil {
					return err
				}
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&listScope, "scope", "", "Filter by scope")
	listCmd.Flags().StringVar(&listStatus, "status", "active", "Filter by status (active|pending_review|rejected|all)")

	var (
		addCat   string
		addTitle string
		addScope string
	)
	addCmd := &cobra.Command{
		Use:   "add <content>",
		Short: "Add a curated rule",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch addCat {
			case "preference", "constraint", "playbook", "general":
			default:
				return NewExitError(2, fmt.Sprintf("invalid --category %q (expected preference|constraint|playbook|general)", addCat))
			}
			content := strings.TrimSpace(args[0])
			if content == "" {
				return NewExitError(2, "rule content must not be empty")
			}

			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			r, err := cs.AddRule(cmd.Context(), store.AddRuleInput{
				Category: addCat,
				Title:    strings.TrimSpace(addTitle),
				Content:  content,
				Scope:    addScope,
				Source:   "user_direct",
				Status:   "active",
			})
			if err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, r)
			}
			_, err = fmt.Fprintf(app.Stdout, "id=%s category=%s scope=%s title=%q\n", r.ID, r.Category, r.Scope, r.Title)
			return err
		},
	}
	addCmd.Flags().StringVar(&addCat, "category", "general", "Rule category (preference|constraint|playbook|general)")
	addCmd.Flags().StringVar(&addTitle, "title", "", "Rule title")
	addCmd.Flags().StringVar(&addScope, "scope", "global", "Rule scope")

	deleteCmd := &cobra.Command{
		Use:   "delete <id_or_title>",
		Short: "Soft-delete a rule by ID or title",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			if err := cs.DeleteRule(cmd.Context(), args[0]); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return WrapExitError(1, fmt.Errorf("rule %q not found", args[0]))
				}
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{"deleted": args[0]})
			}
			_, err = fmt.Fprintf(app.Stdout, "deleted=%s\n", args[0])
			return err
		},
	}

	parent.AddCommand(listCmd, addCmd, deleteCmd)
	return parent
}
