package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

func newEntityCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "entity",
		Short: "Manage curated entities and aliases",
		RunE:  parentSubcommandRunE,
	}

	getCmd := &cobra.Command{
		Use:   "get <name_or_alias>",
		Short: "Get an entity by canonical name or alias",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			detail, err := cs.GetEntity(cmd.Context(), args[0])
			if errors.Is(err, store.ErrNotFound) {
				return WrapExitError(1, fmt.Errorf("entity %q not found", args[0]))
			}
			if err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, detail)
			}
			relViews, _ := cs.ListRelations(cmd.Context(), detail.Entity.CanonicalName, "")
			return printEntityDetailCompact(app, detail, relViews)
		},
	}

	var (
		setType          string
		setSummary       string
		setAttrs         []string
		setUnsetAttrs    []string
		setAliases       []string
		setRemoveAliases []string
		setForce         bool
	)
	setCmd := &cobra.Command{
		Use:   "set <name>",
		Short: "Create or update an entity",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("type") && strings.TrimSpace(setType) == "" {
				return NewExitError(2, "--type must not be empty")
			}
			attrs, err := parseAttrs(setAttrs)
			if err != nil {
				return WrapExitError(2, err)
			}
			var sumPtr *string
			if cmd.Flags().Changed("summary") {
				s := setSummary
				sumPtr = &s
			}

			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			detail, err := cs.SetEntity(cmd.Context(), store.SetEntityInput{
				CanonicalName:   args[0],
				Type:            setType,
				Summary:         sumPtr,
				Attributes:      attrs,
				UnsetAttributes: setUnsetAttrs,
				Aliases:         setAliases,
				RemoveAliases:   setRemoveAliases,
				ForceAliases:    setForce,
				Source:          "user_direct",
			})
			if err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, detail)
			}
			relViews, _ := cs.ListRelations(cmd.Context(), detail.Entity.CanonicalName, "")
			return printEntityDetailCompact(app, detail, relViews)
		},
	}
	setCmd.Flags().StringVar(&setType, "type", "", "Entity type")
	setCmd.Flags().StringVar(&setSummary, "summary", "", "Entity summary")
	setCmd.Flags().StringArrayVar(&setAttrs, "attr", nil, "Attribute k=v")
	setCmd.Flags().StringArrayVar(&setUnsetAttrs, "unset-attr", nil, "Remove an attribute by key")
	setCmd.Flags().StringArrayVar(&setAliases, "alias", nil, "Alias for this entity")
	setCmd.Flags().StringArrayVar(&setRemoveAliases, "remove-alias", nil, "Soft-delete an alias from this entity")
	setCmd.Flags().BoolVar(&setForce, "force", false, "Allow reassigning an active alias from another entity")

	var listType string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active entities",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			items, err := cs.ListEntities(cmd.Context(), listType)
			if err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{"entities": items})
			}
			if len(items) == 0 {
				_, err = fmt.Fprintln(app.Stdout, "none")
				return err
			}
			for _, e := range items {
				if _, err := fmt.Fprintf(app.Stdout, "%s type=%s id=%s summary=%q\n", e.CanonicalName, e.Type, e.ID, e.Summary); err != nil {
					return err
				}
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&listType, "type", "", "Filter by entity type")

	deleteCmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Soft-delete an entity",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			if err := cs.DeleteEntity(cmd.Context(), args[0]); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return WrapExitError(1, fmt.Errorf("entity %q not found", args[0]))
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

	parent.AddCommand(getCmd, setCmd, listCmd, deleteCmd)
	return parent
}

func printEntityDetailCompact(app *App, d *store.EntityDetail, relViews ...[]store.RelationView) error {
	e := d.Entity
	if _, err := fmt.Fprintf(app.Stdout, "id=%s name=%s type=%s source=%s confidence=%.2f\n", e.ID, e.CanonicalName, e.Type, e.Source, e.Confidence); err != nil {
		return err
	}
	if e.Summary != "" {
		if _, err := fmt.Fprintf(app.Stdout, "summary=%s\n", e.Summary); err != nil {
			return err
		}
	}
	if len(d.Aliases) > 0 {
		if _, err := fmt.Fprintf(app.Stdout, "aliases=%s\n", strings.Join(d.Aliases, ",")); err != nil {
			return err
		}
	}
	if len(e.Attributes) > 0 {
		keys := make([]string, 0, len(e.Attributes))
		for k := range e.Attributes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%s", k, e.Attributes[k]))
		}
		if _, err := fmt.Fprintf(app.Stdout, "attrs=%s\n", strings.Join(parts, " ")); err != nil {
			return err
		}
	}
	if len(relViews) > 0 && len(relViews[0]) > 0 {
		parts := make([]string, 0, len(relViews[0]))
		for _, rv := range relViews[0] {
			parts = append(parts, fmt.Sprintf("%s-[%s]->%s", rv.FromEntityName, rv.RelationType, rv.ToEntityName))
		}
		if _, err := fmt.Fprintf(app.Stdout, "relations=%s\n", strings.Join(parts, ", ")); err != nil {
			return err
		}
	}
	return nil
}
