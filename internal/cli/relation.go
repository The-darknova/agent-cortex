package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newRelationCmd)
}

func newRelationCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "relation",
		Short: "Manage directed relations between curated entities",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return NewExitError(2, fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath()))
			}
			return cmd.Help()
		},
	}

	var addMeta []string
	addCmd := &cobra.Command{
		Use:   "add <from> <type> <to>",
		Short: "Create or update a directed relation between two entities",
		Args:  UsageArgs(cobra.ExactArgs(3)),
		RunE: func(cmd *cobra.Command, args []string) error {
			rawMeta, err := parseAttrs(addMeta)
			if err != nil {
				return WrapExitError(2, err)
			}
			meta := make(map[string]any, len(rawMeta))
			for k, v := range rawMeta {
				meta[k] = v
			}

			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			rv, err := cs.AddRelation(cmd.Context(), store.AddRelationInput{
				From:         args[0],
				RelationType: args[1],
				To:           args[2],
				Metadata:     meta,
			})
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return WrapExitError(1, err)
				}
				return WrapExitError(2, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, rv)
			}
			_, err = fmt.Fprintf(app.Stdout, "id=%s %s -[%s]-> %s\n", rv.ID, rv.FromEntityName, rv.RelationType, rv.ToEntityName)
			return err
		},
	}
	addCmd.Flags().StringArrayVar(&addMeta, "meta", nil, "Optional relation metadata k=v")

	var (
		listEntity string
		listType   string
	)
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active entity relations",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			items, err := cs.ListRelations(cmd.Context(), listEntity, listType)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return WrapExitError(1, err)
				}
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{"relations": items})
			}
			if len(items) == 0 {
				_, err = fmt.Fprintln(app.Stdout, "none")
				return err
			}
			for _, it := range items {
				metaSuffix := formatRelationMeta(it.Metadata)
				if _, err := fmt.Fprintf(app.Stdout, "%s %s -[%s]-> %s%s\n",
					it.ID, it.FromEntityName, it.RelationType, it.ToEntityName, metaSuffix); err != nil {
					return err
				}
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&listEntity, "entity", "", "Filter by entity canonical name or alias")
	listCmd.Flags().StringVar(&listType, "type", "", "Filter by relation type")

	deleteCmd := &cobra.Command{
		Use:   "delete <id>",
		Short: "Soft-delete (tombstone) a relation by ID",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			if err := cs.DeleteRelation(cmd.Context(), args[0]); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return WrapExitError(1, fmt.Errorf("relation %q not found", args[0]))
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

	parent.AddCommand(addCmd, listCmd, deleteCmd)
	return parent
}

func formatRelationMeta(meta map[string]any) string {
	if len(meta) == 0 {
		return ""
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, meta[k]))
	}
	return " meta=" + strings.Join(parts, ",")
}
