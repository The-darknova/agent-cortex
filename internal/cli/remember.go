package cli

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

func newRememberCmd(app *App) *cobra.Command {
	var (
		typeFlag       string
		nameFlag       string
		scopeFlag      string
		attrFlags      []string
		allowDuplicate bool
	)

	cmd := &cobra.Command{
		Use:   "remember <statement>",
		Short: "Store a direct user memory (entity, preference, constraint, or playbook)",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			stmt := strings.TrimSpace(args[0])
			if stmt == "" {
				return NewExitError(2, "statement must not be empty")
			}
			switch typeFlag {
			case "entity", "preference", "constraint", "playbook":
			default:
				return NewExitError(2, fmt.Sprintf("invalid --type %q (expected entity|preference|constraint|playbook)", typeFlag))
			}
			if typeFlag == "entity" && cmd.Flags().Changed("scope") {
				return NewExitError(2, "--scope applies only to rule types (preference|constraint|playbook), not --type entity")
			}
			if typeFlag != "entity" && cmd.Flags().Changed("attr") {
				return NewExitError(2, "--attr applies only to --type entity")
			}

			attrs, err := parseAttrs(attrFlags)
			if err != nil {
				return WrapExitError(2, err)
			}

			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			if typeFlag == "entity" {
				name := strings.TrimSpace(nameFlag)
				if name == "" {
					name = deriveEntitySlug(stmt)
				}
				detail, err := cs.SetEntity(cmd.Context(), store.SetEntityInput{
					CanonicalName: name,
					Type:          "concept",
					Summary:       &stmt,
					Attributes:    attrs,
					Source:        "user_direct",
				})
				if err != nil {
					return WrapExitError(1, err)
				}
				if app.JSONMode {
					return WriteJSON(app.Stdout, map[string]any{
						"kind":   "entity",
						"entity": detail.Entity,
					})
				}
				_, err = fmt.Fprintf(app.Stdout, "remembered=entity id=%s name=%s\n", detail.Entity.ID, detail.Entity.CanonicalName)
				return err
			}

			rule, err := cs.AddRule(cmd.Context(), store.AddRuleInput{
				Category:       typeFlag,
				Title:          strings.TrimSpace(nameFlag),
				Content:        stmt,
				Scope:          scopeFlag,
				Source:         "user_direct",
				Status:         "active",
				AllowDuplicate: allowDuplicate,
			})
			if err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"kind": "rule",
					"rule": rule,
				})
			}
			_, err = fmt.Fprintf(app.Stdout, "remembered=rule id=%s category=%s scope=%s title=%q\n", rule.ID, rule.Category, rule.Scope, rule.Title)
			return err
		},
	}

	cmd.Flags().StringVar(&typeFlag, "type", "preference", "Memory type (entity|preference|constraint|playbook)")
	cmd.Flags().StringVar(&nameFlag, "name", "", "Optional entity canonical name or rule title")
	cmd.Flags().StringVar(&scopeFlag, "scope", "global", "Rule scope")
	cmd.Flags().StringArrayVar(&attrFlags, "attr", nil, "Entity attribute in k=v form")
	cmd.Flags().BoolVar(&allowDuplicate, "allow-duplicate", false, "Insert rule even if an identical active rule exists")
	return cmd
}

func parseAttrs(raw []string) (map[string]string, error) {
	attrs := make(map[string]string, len(raw))
	for _, item := range raw {
		k, v, ok := strings.Cut(item, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid --attr %q: expected k=v with non-empty key", item)
		}
		attrs[k] = v
	}
	return attrs, nil
}

func deriveEntitySlug(stmt string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(stmt) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "entity-" + store.NewULID()[:8]
	}
	return s
}
