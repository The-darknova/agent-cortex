package cli

import (
	"fmt"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/pipeline"
	"github.com/spf13/cobra"
)

var digestAutoSyncFactory func(app *App) pipeline.AutoSyncFunc

// RegisterDigestAutoSync allows Phase 4 sync to wire auto-push after digest without editing digest.go.
func RegisterDigestAutoSync(fn func(app *App) pipeline.AutoSyncFunc) {
	digestAutoSyncFactory = fn
}

func init() {
	RegisterCommand(newDigestCmd)
}

func newDigestCmd(app *App) *cobra.Command {
	var (
		nowFlag    bool
		dryRunFlag bool
	)

	cmd := &cobra.Command{
		Use:   "digest",
		Short: "Run the 4-stage consolidation and self-improvement pipeline",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			ss, err := app.OpenStaging()
			if err != nil {
				return err
			}
			defer func() { _ = ss.Close() }()

			var autoSync pipeline.AutoSyncFunc
			if digestAutoSyncFactory != nil {
				autoSync = digestAutoSyncFactory(app)
			}

			res, err := pipeline.RunDigest(cmd.Context(), app.Cfg, cs, ss, pipeline.DigestOptions{
				Now:      nowFlag,
				DryRun:   dryRunFlag,
				AutoSync: autoSync,
				Stderr:   app.Stderr,
			})
			if err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, res)
			}

			if _, err := fmt.Fprintf(app.Stdout,
				"dry_run=%t batch=%d unique=%d dedup=%d hints=%d entities=%d rules=%d lessons=%d refinements=%d pending=%d purged=%d synced=%t\n",
				res.DryRun, res.BatchSize, res.UniqueChunks, res.Deduplicated, res.RecoveryHints,
				res.EntitiesMerged, res.RulesMerged, res.LessonsMerged, res.RefinementsMerged,
				res.PendingQueued, res.PurgedExpired, res.AutoSynced,
			); err != nil {
				return err
			}
			if len(res.Plan) > 0 {
				_, err = fmt.Fprintln(app.Stdout, strings.Join(res.Plan, "\n"))
				return err
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&nowFlag, "now", false, "Run consolidation immediately")
	cmd.Flags().BoolVar(&dryRunFlag, "dry-run", false, "Preview proposed consolidation merges without mutating stores")
	return cmd
}
