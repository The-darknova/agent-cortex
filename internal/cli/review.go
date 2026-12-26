package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/pipeline"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newReviewCmd)
}

func newReviewCmd(app *App) *cobra.Command {
	var (
		listFlag         bool
		listRejectedFlag bool
		reopenID         string
		approveID        string
		rejectID         string
		editID           string
		editContent      string
	)

	cmd := &cobra.Command{
		Use:   "review",
		Short: "Review, approve, edit, or reject pending_review consolidation items",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			modeCount := 0
			if listFlag {
				modeCount++
			}
			if listRejectedFlag {
				modeCount++
			}
			if reopenID != "" {
				modeCount++
			}
			if approveID != "" {
				modeCount++
			}
			if rejectID != "" {
				modeCount++
			}
			if editID != "" {
				modeCount++
			}
			if modeCount > 1 {
				return NewExitError(2, "--list, --list-rejected, --reopen, --approve, --reject, and --edit are mutually exclusive")
			}
			if editID != "" && strings.TrimSpace(editContent) == "" {
				return NewExitError(2, "--edit requires non-empty --content")
			}
			if cmd.Flags().Changed("content") && editID == "" {
				return NewExitError(2, "--content requires --edit")
			}

			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			if listFlag || listRejectedFlag {
				var items []store.Rule
				key := "pending"
				if listRejectedFlag {
					key = "rejected"
					items, err = cs.ListRejectedReview(cmd.Context())
				} else {
					items, err = cs.ListPendingReview(cmd.Context())
				}
				if err != nil {
					return WrapExitError(1, err)
				}
				if app.JSONMode {
					return WriteJSON(app.Stdout, map[string]any{key: items})
				}
				if len(items) == 0 {
					_, err = fmt.Fprintln(app.Stdout, "none")
					return err
				}
				for _, it := range items {
					if _, err := fmt.Fprintf(app.Stdout, "%s [%s] conf=%.2f title=%q content=%q\n",
						it.ID, it.Category, it.Confidence, it.Title, it.Content); err != nil {
						return err
					}
				}
				return nil
			}

			if reopenID != "" {
				item, err := cs.ReopenRejectedReview(cmd.Context(), reopenID)
				if errors.Is(err, store.ErrNotFound) {
					return WrapExitError(1, fmt.Errorf("review item %q not found", reopenID))
				}
				if err != nil {
					return WrapExitError(1, err)
				}
				if app.JSONMode {
					return WriteJSON(app.Stdout, map[string]any{"id": item.ID, "status": item.Status})
				}
				_, err = fmt.Fprintf(app.Stdout, "id=%s status=%s\n", item.ID, item.Status)
				return err
			}

			if approveID != "" || rejectID != "" || editID != "" {
				targetID := approveID
				action := "approve"
				if rejectID != "" {
					targetID = rejectID
					action = "reject"
				} else if editID != "" {
					targetID = editID
					action = "edit"
				}

				item, err := cs.GetRuleByID(cmd.Context(), targetID)
				if errors.Is(err, store.ErrNotFound) {
					return WrapExitError(1, fmt.Errorf("review item %q not found", targetID))
				}
				if err != nil {
					return WrapExitError(1, err)
				}
				if item.Status != "pending_review" {
					return NewExitError(1, fmt.Sprintf("item %q is not pending_review (status=%s)", targetID, item.Status))
				}
				if err := pipeline.ResolveReviewItem(cmd.Context(), cs, item, action, editContent); err != nil {
					return WrapExitError(1, err)
				}
				if app.JSONMode {
					return WriteJSON(app.Stdout, map[string]any{"id": targetID, "action": action, "status": "ok"})
				}
				_, err = fmt.Fprintf(app.Stdout, "id=%s action=%s status=ok\n", targetID, action)
				return err
			}

			if app.JSONMode {
				return NewExitError(2, "interactive review does not support --json; use --list, --approve, --edit, or --reject")
			}

			res, err := pipeline.RunInteractiveReview(cmd.Context(), cs, app.Stdin, app.Stderr)
			if err != nil {
				return WrapExitError(1, err)
			}
			_, err = fmt.Fprintf(app.Stdout, "pending=%d approved=%d edited=%d rejected=%d skipped=%d\n",
				res.Pending, res.Approved, res.Edited, res.Rejected, res.Skipped)
			return err
		},
	}

	cmd.Flags().BoolVar(&listFlag, "list", false, "List pending_review items")
	cmd.Flags().BoolVar(&listRejectedFlag, "list-rejected", false, "List rejected review items")
	cmd.Flags().StringVar(&reopenID, "reopen", "", "Reopen a rejected review item back to pending_review")
	cmd.Flags().StringVar(&approveID, "approve", "", "Approve a pending_review item by ID")
	cmd.Flags().StringVar(&rejectID, "reject", "", "Reject a pending_review item by ID")
	cmd.Flags().StringVar(&editID, "edit", "", "Edit and approve a pending_review item by ID")
	cmd.Flags().StringVar(&editContent, "content", "", "Edited content/summary for --edit")
	return cmd
}
