package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
)

// ReviewResult reports counts of review actions taken.
type ReviewResult struct {
	Pending  int          `json:"pending"`
	Approved int          `json:"approved"`
	Edited   int          `json:"edited"`
	Rejected int          `json:"rejected"`
	Skipped  int          `json:"skipped"`
	Items    []store.Rule `json:"items,omitempty"`
}

// ResolveReviewItem applies approve, edit, or reject to a pending_review item,
// dispatching entity_review, refinement_review, and standard rule items cleanly.
func ResolveReviewItem(ctx context.Context, cs *store.CortexStore, item *store.Rule, action, editedContent string) error {
	switch action {
	case "reject":
		_, err := cs.UpdateRule(ctx, item.ID, "", "", "", "rejected", "", nil)
		return err
	case "approve", "edit":
	default:
		return fmt.Errorf("invalid review action %q", action)
	}

	switch item.Category {
	case "entity_review":
		var cand EntityCandidate
		if err := json.Unmarshal([]byte(item.Content), &cand); err != nil {
			return fmt.Errorf("parse entity_review payload: %w", err)
		}
		if action == "edit" && strings.TrimSpace(editedContent) != "" {
			cand.Summary = strings.TrimSpace(editedContent)
		}
		var sumPtr *string
		if strings.TrimSpace(cand.Summary) != "" {
			s := strings.TrimSpace(cand.Summary)
			sumPtr = &s
		}
		conf := cand.Confidence
		if _, err := cs.SetEntity(ctx, store.SetEntityInput{
			CanonicalName: cand.CanonicalName,
			Type:          cand.Type,
			Summary:       sumPtr,
			Attributes:    cand.Attributes,
			Aliases:       cand.Aliases,
			Confidence:    &conf,
			Source:        "digest_reviewed",
		}); err != nil {
			return err
		}
		return cs.SoftDeleteRuleByID(ctx, item.ID)

	case "refinement_review":
		var ref Refinement
		if err := json.Unmarshal([]byte(item.Content), &ref); err != nil {
			return fmt.Errorf("parse refinement_review payload: %w", err)
		}
		if action == "edit" && strings.TrimSpace(editedContent) != "" {
			ref.UpdatedSummary = strings.TrimSpace(editedContent)
		}
		updated := strings.TrimSpace(ref.UpdatedSummary)
		conf := ref.Confidence
		switch ref.TargetType {
		case "rule":
			r, err := cs.FindRuleByIDOrTitle(ctx, ref.TargetNameOrID)
			if err == nil {
				if _, uerr := cs.UpdateRule(ctx, r.ID, "", updated, "", "active", "digest_reviewed", &conf); uerr != nil {
					return uerr
				}
			} else if errors.Is(err, store.ErrNotFound) {
				if _, aerr := cs.AddRule(ctx, store.AddRuleInput{
					Category:   "general",
					Title:      ref.TargetNameOrID,
					Content:    updated,
					Scope:      "global",
					Confidence: &conf,
					Source:     "digest_reviewed",
					Status:     "active",
				}); aerr != nil {
					return aerr
				}
			} else {
				return err
			}
		default:
			var entType string
			canonical := ref.TargetNameOrID
			if existing, err := cs.GetEntity(ctx, ref.TargetNameOrID); err == nil {
				canonical = existing.Entity.CanonicalName
				entType = existing.Entity.Type
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if _, err := cs.SetEntity(ctx, store.SetEntityInput{
				CanonicalName: canonical,
				Type:          entType,
				Summary:       &updated,
				Confidence:    &conf,
				Source:        "digest_reviewed",
			}); err != nil {
				return err
			}
		}
		return cs.SoftDeleteRuleByID(ctx, item.ID)

	default:
		newContent := item.Content
		if action == "edit" && strings.TrimSpace(editedContent) != "" {
			newContent = strings.TrimSpace(editedContent)
		}
		_, err := cs.UpdateRule(ctx, item.ID, "", newContent, "", "active", "digest_reviewed", nil)
		return err
	}
}

// RunInteractiveReview walks pending_review items interactively via in/out streams.
func RunInteractiveReview(ctx context.Context, cs *store.CortexStore, in io.Reader, out io.Writer) (*ReviewResult, error) {
	items, err := cs.ListPendingReview(ctx)
	if err != nil {
		return nil, err
	}
	res := &ReviewResult{Pending: len(items)}
	if len(items) == 0 {
		_, _ = fmt.Fprintln(out, "no pending items for review")
		return res, nil
	}

	reader := bufio.NewReader(in)
	for i := range items {
		it := items[i]
		_, _ = fmt.Fprintf(out, "\n[%d/%d] id=%s category=%s scope=%s confidence=%.2f title=%q\n%s\n",
			i+1, len(items), it.ID, it.Category, it.Scope, it.Confidence, it.Title, it.Content)

		for {
			_, _ = fmt.Fprint(out, "[a]pprove / [e]dit / [r]eject / [s]kip / [q]uit: ")
			line, rerr := reader.ReadString('\n')
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return res, rerr
			}
			choice := strings.ToLower(strings.TrimSpace(line))
			if choice == "" && errors.Is(rerr, io.EOF) {
				return res, nil
			}
			switch choice {
			case "a", "approve":
				if err := ResolveReviewItem(ctx, cs, &it, "approve", ""); err != nil {
					return res, err
				}
				res.Approved++
				goto nextItem
			case "e", "edit":
				_, _ = fmt.Fprint(out, "New content/summary: ")
				editLine, eerr := reader.ReadString('\n')
				if eerr != nil && !errors.Is(eerr, io.EOF) {
					return res, eerr
				}
				if err := ResolveReviewItem(ctx, cs, &it, "edit", strings.TrimSpace(editLine)); err != nil {
					return res, err
				}
				res.Edited++
				goto nextItem
			case "r", "reject":
				if err := ResolveReviewItem(ctx, cs, &it, "reject", ""); err != nil {
					return res, err
				}
				res.Rejected++
				goto nextItem
			case "s", "skip":
				res.Skipped++
				goto nextItem
			case "q", "quit":
				return res, nil
			default:
				if errors.Is(rerr, io.EOF) {
					return res, nil
				}
				_, _ = fmt.Fprintln(out, "invalid choice; enter a, e, r, s, or q")
			}
		}
	nextItem:
	}
	return res, nil
}
