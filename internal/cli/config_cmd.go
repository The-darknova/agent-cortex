package cli

import (
	"fmt"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/spf13/cobra"
)

func newConfigCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "config",
		Short: "Inspect and validate cortex configuration",
		RunE:  parentSubcommandRunE,
	}

	showCmd := &cobra.Command{
		Use:   "show",
		Short: "Display resolved configuration",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"config_path": app.ConfigPath,
					"config":      app.Cfg,
				})
			}
			c := app.Cfg
			workerHarnessLine := ""
			if c.Pipeline.WorkerHarness != "" {
				workerHarnessLine = fmt.Sprintf("pipeline.worker_harness=%s\n", c.Pipeline.WorkerHarness)
			}
			syncLocalDirLine := ""
			if c.Sync.Backend == "local" {
				syncLocalDirLine = fmt.Sprintf("sync.local_dir=%s\n", c.Sync.LocalDir)
			}
			_, err := fmt.Fprintf(app.Stdout,
				"config_path=%s\n"+
					"core.data_dir=%s\n"+
					"core.output_default=%s\n"+
					"harnesses.enabled=%s\n"+
					"harnesses.auto_ingest=%t\n"+
					"pipeline.schedule=%q\n"+
					"pipeline.staging_ttl_hours=%d\n"+
					"pipeline.purge_only_processed=%t\n"+
					"pipeline.worker_provider=%s\n"+
					"pipeline.worker_model=%s\n"+
					"pipeline.worker_api_key_env=%s\n"+
					"%s"+
					"pipeline.auto_merge_confidence=%.2f\n"+
					"pipeline.self_improve=%t\n"+
					"pipeline.max_chunks_per_digest=%d\n"+
					"pipeline.scheduler_backend=%s\n"+
					"secrets.unlock_method=%s\n"+
					"secrets.scrub_encodings=%s\n"+
					"secrets.audit_log=%t\n"+
					"sync.backend=%s\n"+
					"%s"+
					"sync.auto_sync_on_digest=%t\n"+
					"sync.encrypt_remote_db=%t\n",
				app.ConfigPath,
				c.Core.DataDir,
				c.Core.OutputDefault,
				strings.Join(c.Harnesses.Enabled, ","),
				c.Harnesses.AutoIngest,
				c.Pipeline.Schedule,
				c.Pipeline.StagingTTLHours,
				c.Pipeline.PurgeOnlyProcessed,
				c.Pipeline.WorkerProvider,
				c.Pipeline.WorkerModel,
				c.Pipeline.WorkerAPIKeyEnv,
				workerHarnessLine,
				c.Pipeline.AutoMergeConfidence,
				c.Pipeline.SelfImprove,
				c.Pipeline.MaxChunksPerDigest,
				c.Pipeline.SchedulerBackend,
				c.Secrets.UnlockMethod,
				strings.Join(c.Secrets.ScrubEncodings, ","),
				c.Secrets.AuditLog,
				c.Sync.Backend,
				syncLocalDirLine,
				c.Sync.AutoSyncOnDigest,
				c.Sync.EncryptRemoteDB,
			)
			return err
		},
	}

	validateCmd := &cobra.Command{
		Use:   "validate",
		Short: "Parse and validate config.toml",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := config.Load(app.ConfigPath); err != nil {
				return WrapExitError(2, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"status": "ok",
					"path":   app.ConfigPath,
				})
			}
			_, err := fmt.Fprintf(app.Stdout, "status=ok path=%s\n", app.ConfigPath)
			return err
		},
	}

	parent.AddCommand(showCmd, validateCmd)
	return parent
}
