package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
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
		if item.Status != "pending_review" {
			return fmt.Errorf("review item %q is not pending_review (status=%s)", item.ID, item.Status)
		}
		if action == "edit" && strings.TrimSpace(editedContent) == "" {
			return errors.New("edited content must not be empty")
		}
	default:
		return fmt.Errorf("invalid review action %q", action)
	}

	switch item.Category {
	case "entity_review":
		var cand EntityCandidate
		if err := json.Unmarshal([]byte(item.Content), &cand); err != nil {
			return fmt.Errorf("parse entity_review payload: %w", err)
		}
		existing, err := cs.GetEntity(ctx, cand.CanonicalName)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if action == "edit" && strings.TrimSpace(editedContent) != "" {
			cand.Summary = strings.TrimSpace(editedContent)
		}
		var (
			sumPtr     *string
			targetName = cand.CanonicalName
			entType    = cand.Type
			attrs      = cand.Attributes
			aliases    = cand.Aliases
			source     = "digest_reviewed"
		)
		if existing != nil {
			targetName = existing.Entity.CanonicalName
			if existing.Entity.Source == "user_direct" {
				source = "user_direct"
			}
			if action == "edit" && existing.Entity.Source == "user_direct" {
				// Preserve user_direct type and existing attribute values when only summary is edited.
				entType = existing.Entity.Type
				filtered := make(map[string]string)
				for k, v := range cand.Attributes {
					if _, exists := existing.Entity.Attributes[k]; !exists {
						filtered[k] = v
					}
				}
				attrs = filtered
			}
		}
		if strings.TrimSpace(cand.Summary) != "" {
			s := strings.TrimSpace(cand.Summary)
			sumPtr = &s
		}
		conf := cand.Confidence
		if existing != nil && existing.Entity.Source == "user_direct" {
			conf = existing.Entity.Confidence
		}
		if _, err := cs.SetEntity(ctx, store.SetEntityInput{
			CanonicalName: targetName,
			Type:          entType,
			Summary:       sumPtr,
			Attributes:    attrs,
			Aliases:       aliases,
			Confidence:    &conf,
			Source:        source,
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
				src := "digest_reviewed"
				rconf := conf
				if r.Source == "user_direct" {
					src = "user_direct"
					rconf = r.Confidence
				}
				if _, uerr := cs.UpdateRule(ctx, r.ID, "", updated, "", "active", src, &rconf); uerr != nil {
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
			src := "digest_reviewed"
			econf := conf
			if existing, err := cs.GetEntity(ctx, ref.TargetNameOrID); err == nil {
				canonical = existing.Entity.CanonicalName
				entType = existing.Entity.Type
				if existing.Entity.Source == "user_direct" {
					src = "user_direct"
					econf = existing.Entity.Confidence
				}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if _, err := cs.SetEntity(ctx, store.SetEntityInput{
				CanonicalName: canonical,
				Type:          entType,
				Summary:       &updated,
				Confidence:    &econf,
				Source:        src,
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
		existing, err := cs.FindActiveRuleByKey(ctx, item.Category, item.Title, item.Scope)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if existing != nil && existing.ID != item.ID {
			conf := item.Confidence
			src := "digest_reviewed"
			if existing.Source == "user_direct" {
				src = "user_direct"
				conf = existing.Confidence
			}
			if _, uerr := cs.UpdateRule(ctx, existing.ID, item.Title, newContent, item.Scope, "active", src, &conf); uerr != nil {
				return uerr
			}
			return cs.SoftDeleteRuleByID(ctx, item.ID)
		}
		_, err = cs.UpdateRule(ctx, item.ID, "", newContent, "", "active", "digest_reviewed", nil)
		return err
	}
}

func formatReviewDiff(ctx context.Context, cs *store.CortexStore, it *store.Rule) string {
	var lines []string
	switch it.Category {
	case "entity_review":
		var cand EntityCandidate
		if err := json.Unmarshal([]byte(it.Content), &cand); err != nil {
			return ""
		}
		existing, err := cs.GetEntity(ctx, cand.CanonicalName)
		if err != nil || existing == nil {
			return ""
		}
		if strings.TrimSpace(cand.Type) != "" && cand.Type != existing.Entity.Type {
			lines = append(lines, fmt.Sprintf("  diff type: %q -> %q", existing.Entity.Type, cand.Type))
		}
		if strings.TrimSpace(cand.Summary) != "" && strings.TrimSpace(cand.Summary) != strings.TrimSpace(existing.Entity.Summary) {
			lines = append(lines, fmt.Sprintf("  diff summary: %q -> %q", existing.Entity.Summary, cand.Summary))
		}
		keys := make([]string, 0, len(cand.Attributes))
		for k := range cand.Attributes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if cur, ok := existing.Entity.Attributes[k]; ok && cur != cand.Attributes[k] {
				lines = append(lines, fmt.Sprintf("  diff attr[%s]: %q -> %q", k, cur, cand.Attributes[k]))
			}
		}
	case "refinement_review":
		var ref Refinement
		if err := json.Unmarshal([]byte(it.Content), &ref); err != nil {
			return ""
		}
		if ref.TargetType == "rule" {
			if r, err := cs.FindRuleByIDOrTitle(ctx, ref.TargetNameOrID); err == nil {
				lines = append(lines, fmt.Sprintf("  diff rule %q: %q -> %q", r.Title, r.Content, ref.UpdatedSummary))
			}
		} else if d, err := cs.GetEntity(ctx, ref.TargetNameOrID); err == nil {
			lines = append(lines, fmt.Sprintf("  diff entity %q summary: %q -> %q", d.Entity.CanonicalName, d.Entity.Summary, ref.UpdatedSummary))
		}
	default:
		if existing, err := cs.FindActiveRuleByKey(ctx, it.Category, it.Title, it.Scope); err == nil && existing.ID != it.ID {
			lines = append(lines, fmt.Sprintf("  diff rule (%s/%s) %q: %q -> %q", it.Category, it.Scope, it.Title, existing.Content, it.Content))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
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
		if diffText := formatReviewDiff(ctx, cs, &it); diffText != "" {
			_, _ = fmt.Fprint(out, diffText)
		}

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
