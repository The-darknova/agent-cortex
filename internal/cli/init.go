package cli

import (
	"fmt"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/spf13/cobra"
)

func newInitCmd(app *App) *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize cortex config, data directory, device ID, and SQLite stores",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			written, err := config.WriteDefault(app.ConfigPath, force)
			if err != nil {
				return WrapExitError(1, err)
			}
			cfg, err := config.Load(app.ConfigPath)
			if err != nil {
				return WrapExitError(2, err)
			}
			app.Cfg = cfg
			app.resolveOutputMode(cmd)

			if err := store.EnsureDataDir(cfg.Core.DataDir); err != nil {
				return WrapExitError(1, err)
			}
			cs, err := store.OpenCortex(cfg.Core.DataDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			defer func() { _ = cs.Close() }()

			ss, err := store.OpenStaging(cfg.Core.DataDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			defer func() { _ = ss.Close() }()

			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"status":         "ok",
					"config_path":    app.ConfigPath,
					"config_written": written,
					"data_dir":       cfg.Core.DataDir,
					"device_id":      cs.DeviceID(),
				})
			}

			_, err = fmt.Fprintf(app.Stdout,
				"status=ok config=%s config_written=%t data_dir=%s device_id=%s\n",
				app.ConfigPath, written, cfg.Core.DataDir, cs.DeviceID(),
			)
			return err
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing config.toml with defaults")
	return cmd
}
