package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/execproxy"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newSecretCmd)
}

func newSecretCmd(app *App) *cobra.Command {
	parent := &cobra.Command{
		Use:   "secret",
		Short: "Manage zero-exposure encrypted vault secrets (never exports plaintext)",
		RunE:  parentSubcommandRunE,
	}

	var (
		setScope         string
		setDesc          string
		setDescription   string
		setAllowBins     []string
		setClearBins     bool
		setStdin         bool
		setRaw           bool
		setClipboard     bool
	)
	setCmd := &cobra.Command{
		Use:   "set <key>",
		Short: "Store a secret via no-echo TTY prompt, --stdin, or --from-clipboard",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return NewExitError(2, "secret set requires exactly 1 positional argument (<key>); never pass secret values as CLI arguments")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			key := args[0]
			if err := vault.ValidateKey(key); err != nil {
				return WrapExitError(2, err)
			}
			if setStdin && setClipboard {
				return NewExitError(2, "--stdin and --from-clipboard are mutually exclusive")
			}
			if setRaw && !setStdin {
				return NewExitError(2, "--raw requires --stdin")
			}
			if cmd.Flags().Changed("allow-bin") && setClearBins {
				return NewExitError(2, "--allow-bin and --clear-allow-bins are mutually exclusive")
			}
			if cmd.Flags().Changed("allow-bin") {
				for _, b := range setAllowBins {
					if strings.TrimSpace(b) == "" {
						return NewExitError(2, "--allow-bin must not be empty; use --clear-allow-bins to remove restrictions")
					}
				}
			}
			hasDesc := cmd.Flags().Changed("desc")
			descVal := setDesc
			if cmd.Flags().Changed("description") {
				if hasDesc && setDesc != setDescription {
					return NewExitError(2, "--desc and --description conflict")
				}
				hasDesc = true
				descVal = setDescription
			}

			var secretVal string
			switch {
			case setStdin:
				const maxSecretBytes = 16 * 1024 * 1024
				raw, err := io.ReadAll(io.LimitReader(app.Stdin, maxSecretBytes+1))
				if err != nil {
					return WrapExitError(1, fmt.Errorf("read stdin: %w", err))
				}
				if len(raw) > maxSecretBytes {
					clear(raw)
					return NewExitError(2, "secret value exceeds 16 MiB limit")
				}
				if setRaw {
					secretVal = string(raw)
				} else {
					secretVal = strings.TrimRight(string(raw), "\r\n")
				}
				clear(raw)
			case setClipboard:
				val, err := app.clipboard().ReadAndClear()
				if err != nil {
					return WrapExitError(1, err)
				}
				secretVal = val
			default:
				pw, err := app.tty().ReadPassphrase(fmt.Sprintf("Secret value for %s: ", key))
				if err != nil {
					return WrapExitError(3, fmt.Errorf("%w: %v", vault.ErrAuthDenied, err))
				}
				secretVal = strings.TrimRight(string(pw), "\r\n")
				clear(pw)
			}
			if secretVal == "" {
				return NewExitError(2, "secret value must not be empty")
			}
			if len(secretVal) < 6 && !app.JSONMode {
				_, _ = fmt.Fprintf(app.Stderr, "warning: secret %q is shorter than 6 characters and may cause over-redaction in cortex exec output\n", key)
			}

			hasBins := cmd.Flags().Changed("allow-bin") || setClearBins
			var binsVal []string
			if cmd.Flags().Changed("allow-bin") {
				var rerr error
				binsVal, rerr = resolveAllowBinFlags(app, setAllowBins)
				if rerr != nil {
					return WrapExitError(2, rerr)
				}
			}

			deviceID, err := store.EnsureDeviceID(app.Cfg.Core.DataDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")
			v, err := vault.Open(vaultPath, deviceID, vault.PassphraseOptions{
				UnlockMethod:     app.Cfg.Secrets.UnlockMethod,
				CreateIfMissing:  true,
				AllowInteractive: true,
				Keyring:          app.keyring(),
				TTY:              app.tty(),
				WarnWriter:       app.Stderr,
			})
			if err != nil {
				return mapVaultOpenErr(err)
			}
			defer v.Close()

			if err := v.Set(
				key,
				secretVal,
				setScope,
				descVal,
				binsVal,
				cmd.Flags().Changed("scope"),
				hasDesc,
				hasBins,
			); err != nil {
				return WrapExitError(2, err)
			}
			if err := v.Save(); err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"status": "ok",
					"key":    key,
				})
			}
			_, err = fmt.Fprintf(app.Stdout, "status=ok key=%s\n", key)
			return err
		},
	}
	setCmd.Flags().StringVar(&setScope, "scope", "global", "Secret scope tag")
	setCmd.Flags().StringVar(&setDesc, "desc", "", "Secret description")
	setCmd.Flags().StringVar(&setDescription, "description", "", "Alias for --desc")
	setCmd.Flags().StringArrayVar(&setAllowBins, "allow-bin", nil, "Restrict execution to specific binary name or path")
	setCmd.Flags().BoolVar(&setClearBins, "clear-allow-bins", false, "Explicitly clear allowed_bins restrictions (allow any binary)")
	setCmd.Flags().BoolVar(&setStdin, "stdin", false, "Read secret value from stdin")
	setCmd.Flags().BoolVar(&setRaw, "raw", false, "Preserve trailing newlines when reading from --stdin")
	setCmd.Flags().BoolVar(&setClipboard, "from-clipboard", false, "Read secret value once from clipboard and clear it")

	var (
		impScope     string
		impAllowBins []string
	)
	importCmd := &cobra.Command{
		Use:   "import <file.env>",
		Short: "Import secrets from a .env file into vault.enc",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			const maxImportBytes = 16 * 1024 * 1024
			f, err := vault.OpenNoFollowRead(args[0])
			if err != nil {
				return WrapExitError(1, fmt.Errorf("open %q: %w", args[0], err))
			}
			info, statErr := f.Stat()
			if statErr != nil {
				_ = f.Close()
				return WrapExitError(1, fmt.Errorf("stat %q: %w", args[0], statErr))
			}
			if !info.Mode().IsRegular() {
				_ = f.Close()
				return NewExitError(2, fmt.Sprintf("%q is not a regular file", args[0]))
			}
			raw, err := io.ReadAll(io.LimitReader(f, maxImportBytes+1))
			_ = f.Close()
			if err != nil {
				return WrapExitError(1, fmt.Errorf("read %q: %w", args[0], err))
			}
			if len(raw) > maxImportBytes {
				clear(raw)
				return NewExitError(2, fmt.Sprintf("%q exceeds 16 MiB limit", args[0]))
			}
			defer clear(raw)

			pairs, err := vault.ParseDotEnv(raw)
			if err != nil {
				return WrapExitError(2, fmt.Errorf("parse %q: %w", args[0], err))
			}
			if len(pairs) == 0 {
				return NewExitError(2, "no entries found in env file")
			}

			var resolvedBins []string
			if cmd.Flags().Changed("allow-bin") {
				for _, b := range impAllowBins {
					if strings.TrimSpace(b) == "" {
						return NewExitError(2, "--allow-bin must not be empty")
					}
				}
				var rerr error
				resolvedBins, rerr = resolveAllowBinFlags(app, impAllowBins)
				if rerr != nil {
					return WrapExitError(2, rerr)
				}
			}

			for _, p := range pairs {
				if len(p.Value) < 6 && !app.JSONMode {
					_, _ = fmt.Fprintf(app.Stderr, "warning: secret %q is shorter than 6 characters and may cause over-redaction in cortex exec output\n", p.Key)
				}
			}

			deviceID, err := store.EnsureDeviceID(app.Cfg.Core.DataDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")
			v, err := vault.Open(vaultPath, deviceID, vault.PassphraseOptions{
				UnlockMethod:     app.Cfg.Secrets.UnlockMethod,
				CreateIfMissing:  true,
				AllowInteractive: true,
				Keyring:          app.keyring(),
				TTY:              app.tty(),
				WarnWriter:       app.Stderr,
			})
			if err != nil {
				return mapVaultOpenErr(err)
			}
			defer v.Close()

			if err := v.ImportPairs(pairs, impScope, resolvedBins, cmd.Flags().Changed("scope"), cmd.Flags().Changed("allow-bin")); err != nil {
				return WrapExitError(2, err)
			}
			if err := v.Save(); err != nil {
				return WrapExitError(1, err)
			}

			keys := make([]string, 0, len(pairs))
			for _, p := range pairs {
				keys = append(keys, p.Key)
			}
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{
					"status":   "ok",
					"imported": len(pairs),
					"keys":     keys,
				})
			}
			_, err = fmt.Fprintf(app.Stdout, "status=ok imported=%d keys=%s\n", len(pairs), strings.Join(keys, ","))
			return err
		},
	}
	importCmd.Flags().StringVar(&impScope, "scope", "global", "Scope tag for imported secrets")
	importCmd.Flags().StringArrayVar(&impAllowBins, "allow-bin", nil, "Restrict imported secrets to specific binary")

	var listScope string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List secret metadata without revealing values",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")
			if _, err := os.Stat(vaultPath); errors.Is(err, os.ErrNotExist) {
				if app.JSONMode {
					return WriteJSON(app.Stdout, map[string]any{"secrets": []vault.VaultEntrySummary{}})
				}
				_, werr := fmt.Fprintln(app.Stdout, "none")
				return werr
			}

			deviceID, err := store.EnsureDeviceID(app.Cfg.Core.DataDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			v, err := vault.Open(vaultPath, deviceID, vault.PassphraseOptions{
				UnlockMethod:     app.Cfg.Secrets.UnlockMethod,
				AllowInteractive: true,
				Keyring:          app.keyring(),
				TTY:              app.tty(),
				WarnWriter:       app.Stderr,
			})
			if err != nil {
				return mapVaultOpenErr(err)
			}
			defer v.Close()

			items := v.List(listScope)
			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{"secrets": items})
			}
			if len(items) == 0 {
				_, err = fmt.Fprintln(app.Stdout, "none")
				return err
			}
			for _, it := range items {
				bins := strings.Join(it.AllowedBins, ",")
				if bins == "" {
					bins = "*"
				}
				if _, err := fmt.Fprintf(app.Stdout, "%s scope=%s bins=%s updated_at=%s desc=%q\n",
					it.Key, it.Scope, bins, it.UpdatedAt, it.Description); err != nil {
					return err
				}
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&listScope, "scope", "", "Filter secrets by scope")

	deleteCmd := &cobra.Command{
		Use:   "delete <key>",
		Short: "Soft-delete (tombstone) a secret from vault.enc",
		Args:  UsageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := args[0]
			if err := vault.ValidateKey(key); err != nil {
				return WrapExitError(2, err)
			}
			vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")
			deviceID, err := store.EnsureDeviceID(app.Cfg.Core.DataDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			v, err := vault.Open(vaultPath, deviceID, vault.PassphraseOptions{
				UnlockMethod:     app.Cfg.Secrets.UnlockMethod,
				AllowInteractive: true,
				Keyring:          app.keyring(),
				TTY:              app.tty(),
				WarnWriter:       app.Stderr,
			})
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return WrapExitError(1, fmt.Errorf("vault not found at %s", vaultPath))
				}
				return mapVaultOpenErr(err)
			}
			defer v.Close()

			if err := v.Delete(key); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return WrapExitError(1, fmt.Errorf("secret %q not found", key))
				}
				return WrapExitError(1, err)
			}
			if err := v.Save(); err != nil {
				return WrapExitError(1, err)
			}

			if app.JSONMode {
				return WriteJSON(app.Stdout, map[string]any{"deleted": key})
			}
			_, err = fmt.Fprintf(app.Stdout, "deleted=%s\n", key)
			return err
		},
	}

	var rotateStdin bool
	rotateCmd := &cobra.Command{
		Use:     "rotate-passphrase",
		Aliases: []string{"passwd"},
		Short:   "Atomically re-encrypt vault.enc with a new passphrase",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return NewExitError(2, "secret rotate-passphrase takes no positional arguments; never pass passphrases as CLI arguments")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")
			deviceID, err := store.EnsureDeviceID(app.Cfg.Core.DataDir)
			if err != nil {
				return WrapExitError(1, err)
			}
			v, err := vault.Open(vaultPath, deviceID, vault.PassphraseOptions{
				UnlockMethod:     app.Cfg.Secrets.UnlockMethod,
				AllowInteractive: true,
				Keyring:          app.keyring(),
				TTY:              app.tty(),
				WarnWriter:       app.Stderr,
			})
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return WrapExitError(1, fmt.Errorf("vault not found at %s", vaultPath))
				}
				return mapVaultOpenErr(err)
			}
			defer v.Close()

			var newPW []byte
			if rotateStdin {
				const maxPassphraseBytes = 16 * 1024
				raw, err := io.ReadAll(io.LimitReader(app.Stdin, maxPassphraseBytes+1))
				if err != nil {
					return WrapExitError(1, fmt.Errorf("read stdin: %w", err))
				}
				if len(raw) > maxPassphraseBytes {
					clear(raw)
					return NewExitError(2, "new passphrase exceeds maximum length")
				}
				trimmed := bytes.TrimRight(raw, "\r\n")
				newPW = append([]byte(nil), trimmed...)
				clear(raw)
				if len(newPW) == 0 {
					return NewExitError(2, "new passphrase must not be empty")
				}
			} else {
				newPW, err = vault.ResolveNewPassphrase(app.tty())
				if err != nil {
					return mapVaultOpenErr(err)
				}
			}
			defer clear(newPW)

			if err := v.RotatePassphrase(newPW); err != nil {
				return WrapExitError(1, err)
			}

			keyringUpdated := false
			keyringWarning := ""
			if app.Cfg.Secrets.UnlockMethod == "os_keyring" {
				if kerr := app.keyring().Set(vault.KeyringService, vault.KeyringAccount, string(newPW)); kerr != nil {
					keyringWarning = fmt.Sprintf("vault rotated on disk, but failed to update OS keyring: %v", kerr)
					if !app.JSONMode {
						_, _ = fmt.Fprintf(app.Stderr, "warning: %s\n", keyringWarning)
					}
				} else {
					keyringUpdated = true
				}
			}

			syncNotice := ""
			if isRemoteSyncConfigured(app.Cfg.Sync) {
				syncNotice = "remote sync is configured; re-push remote snapshots (cortex sync push) and update the shared passphrase on other synced devices"
				if !app.JSONMode {
					_, _ = fmt.Fprintf(app.Stderr, "note: %s\n", syncNotice)
				}
			}

			active := v.ActiveCount()
			if app.JSONMode {
				out := map[string]any{
					"status":          "ok",
					"rotated":         true,
					"secrets":         active,
					"keyring_updated": keyringUpdated,
				}
				if keyringWarning != "" {
					out["keyring_warning"] = keyringWarning
				}
				if syncNotice != "" {
					out["sync_notice"] = syncNotice
				}
				return WriteJSON(app.Stdout, out)
			}
			_, err = fmt.Fprintf(app.Stdout, "status=ok rotated=true secrets=%d keyring_updated=%t\n", active, keyringUpdated)
			return err
		},
	}
	rotateCmd.Flags().BoolVar(&rotateStdin, "stdin", false, "Read new passphrase from stdin")

	parent.AddCommand(setCmd, importCmd, listCmd, deleteCmd, rotateCmd)
	return parent
}

func isRemoteSyncConfigured(cfg config.SyncConfig) bool {
	switch cfg.Backend {
	case "ssh":
		return strings.TrimSpace(cfg.SSHHost) != ""
	case "s3":
		return strings.TrimSpace(cfg.S3Bucket) != ""
	case "turso":
		return strings.TrimSpace(cfg.TursoURL) != ""
	default:
		return false
	}
}

func resolveAllowBinFlags(app *App, rawBins []string) ([]string, error) {
	resolved := make([]string, 0, len(rawBins))
	for _, raw := range rawBins {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			resolved = append(resolved, raw)
			continue
		}
		canon, fromTrusted, err := execproxy.ResolveAllowedBin(trimmed)
		if err != nil {
			return nil, fmt.Errorf("resolve --allow-bin %q: %w", trimmed, err)
		}
		if !fromTrusted && !app.JSONMode {
			_, _ = fmt.Fprintf(app.Stderr, "warning: --allow-bin %q pinned outside trusted system directories: %s\n", trimmed, canon)
		}
		resolved = append(resolved, canon)
	}
	return resolved, nil
}

func mapVaultOpenErr(err error) error {
	if errors.Is(err, vault.ErrAuthDenied) ||
		errors.Is(err, vault.ErrDecryptFailed) ||
		errors.Is(err, vault.ErrInvalidEnvelope) {
		return WrapExitError(3, err)
	}
	if errors.Is(err, os.ErrNotExist) {
		return WrapExitError(3, fmt.Errorf("vault.enc does not exist: %w", err))
	}
	return WrapExitError(1, err)
}
