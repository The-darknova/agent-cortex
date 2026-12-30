package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/The-darknova/agent-cortex/internal/pipeline"
	cortexsync "github.com/The-darknova/agent-cortex/internal/sync"
	"github.com/The-darknova/agent-cortex/internal/vault"
	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newSyncCmd)
	RegisterDigestAutoSync(func(app *App) pipeline.AutoSyncFunc {
		return func(ctx context.Context) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			passFn := makeSyncPassphraseProvider(app, false, false)

			be, err := cortexsync.NewBackend(app.Cfg.Sync, passFn)
			if err != nil {
				return err
			}
			mgr := cortexsync.NewManager(app.Cfg, cs, be, passFn)
			_, err = mgr.Push(ctx)
			return err
		}
	})
}

func makeSyncPassphraseProvider(app *App, creating, allowInteractive bool) cortexsync.PassphraseProvider {
	return func() ([]byte, error) {
		pw, _, err := vault.ResolvePassphrase(vault.PassphraseOptions{
			UnlockMethod:     app.Cfg.Secrets.UnlockMethod,
			Creating:         creating,
			AllowInteractive: allowInteractive,
			Keyring:          app.keyring(),
			TTY:              app.tty(),
		})
		return pw, err
	}
}

func newSyncCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "sync",
		Short: "Synchronize curated knowledge and ciphertext vault across PCs",
		RunE:  parentSubcommandRunE,
	}

	pushCmd := &cobra.Command{
		Use:   "push",
		Short: "Merge any remote updates and push snapshot + ciphertext vault",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")
			_, statErr := os.Stat(vaultPath)
			creating := errors.Is(statErr, os.ErrNotExist)
			if creating {
				probe, perr := cortexsync.NewBackend(app.Cfg.Sync, nil)
				if perr != nil {
					return WrapExitError(2, perr)
				}
				st, serr := probe.Status(cmd.Context())
				if serr != nil {
					return WrapExitError(1, fmt.Errorf("check remote sync status before creating local vault: %w", serr))
				}
				if st.HasRemote {
					// Joining an existing remote sync state: prompt to unlock, not create.
					creating = false
				}
			}
			passFn := makeSyncPassphraseProvider(app, creating, true)

			be, err := cortexsync.NewBackend(app.Cfg.Sync, passFn)
			if err != nil {
				return WrapExitError(2, err)
			}
			mgr := cortexsync.NewManager(app.Cfg, cs, be, passFn)
			sum, err := mgr.Push(cmd.Context())
			if err != nil {
				if errors.Is(err, vault.ErrAuthDenied) {
					return WrapExitError(3, err)
				}
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, sum)
			}
			_, err = fmt.Fprintf(app.Stdout,
				"action=push backend=%s entities=%d aliases=%d relations=%d rules=%d ts=%s\n",
				sum.Backend, sum.Entities, sum.Aliases, sum.Relations, sum.Rules, sum.Timestamp)
			return err
		},
	}

	pullCmd := &cobra.Command{
		Use:   "pull",
		Short: "Pull remote state and merge via LWW into cortex.db and vault.enc",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			passFn := makeSyncPassphraseProvider(app, false, true)
			be, err := cortexsync.NewBackend(app.Cfg.Sync, passFn)
			if err != nil {
				return WrapExitError(2, err)
			}
			mgr := cortexsync.NewManager(app.Cfg, cs, be, passFn)
			sum, err := mgr.Pull(cmd.Context())
			if err != nil {
				if errors.Is(err, vault.ErrAuthDenied) {
					return WrapExitError(3, err)
				}
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, sum)
			}
			_, err = fmt.Fprintf(app.Stdout,
				"action=pull backend=%s entities=%d aliases=%d relations=%d rules=%d vault_updated=%t ts=%s\n",
				sum.Backend, sum.Entities, sum.Aliases, sum.Relations, sum.Rules, sum.VaultUpdated, sum.Timestamp)
			return err
		},
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Check remote sync backend connectivity and sync timestamps",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cs, err := app.OpenCortex()
			if err != nil {
				return err
			}
			defer func() { _ = cs.Close() }()

			be, err := cortexsync.NewBackend(app.Cfg.Sync, nil)
			if err != nil {
				return WrapExitError(2, err)
			}
			mgr := cortexsync.NewManager(app.Cfg, cs, be, nil)
			st, err := mgr.Status(cmd.Context())
			if err != nil {
				return WrapExitError(1, err)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, st)
			}
			_, err = fmt.Fprintf(app.Stdout,
				"backend=%s reachable=%t has_remote=%t updated_at=%s last_push=%s last_pull=%s\n",
				st.Backend, st.Reachable, st.HasRemote, st.UpdatedAt, st.LastPushAt, st.LastPullAt)
			return err
		},
	}

	parent.AddCommand(pushCmd, pullCmd, statusCmd)
	return parent
}
