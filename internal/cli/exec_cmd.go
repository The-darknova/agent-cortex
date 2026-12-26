package cli

import (
	"errors"
	"path/filepath"

	"github.com/The-darknova/agent-cortex/internal/execproxy"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
	"github.com/spf13/cobra"
)

func init() {
	RegisterCommand(newExecCmd)
}

func newExecCmd(app *App) *cobra.Command {
	var (
		targetFlag      string
		envFlags        []string
		stdinSecretFlag string
	)

	cmd := &cobra.Command{
		Use:   "exec [--target <entity>] [--env VAR={{secret:key}}]... [--stdin-secret <key>] -- <cmd> [args...]",
		Short: "Execute a child command with brokered secret injection and scrubbed output",
		Args:  UsageArgs(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")

			credVars := []string{
				app.Cfg.Pipeline.WorkerAPIKeyEnv,
				app.Cfg.Sync.S3AccessKeyEnv,
				app.Cfg.Sync.S3SecretKeyEnv,
				app.Cfg.Sync.TursoAuthTokenEnv,
			}

			code, err := execproxy.Run(cmd.Context(), execproxy.Options{
				Cmd:               args,
				TargetEntity:      targetFlag,
				EnvBindings:       envFlags,
				StdinSecret:       stdinSecretFlag,
				ScrubEncodings:    app.Cfg.Secrets.ScrubEncodings,
				CredentialEnvVars: credVars,
				OpenCortex: func() (*store.CortexStore, error) {
					return app.OpenCortex()
				},
				OpenVault: func() (*vault.Vault, error) {
					deviceID, derr := store.EnsureDeviceID(app.Cfg.Core.DataDir)
					if derr != nil {
						return nil, derr
					}
					return vault.Open(vaultPath, deviceID, vault.PassphraseOptions{
						UnlockMethod:     app.Cfg.Secrets.UnlockMethod,
						AllowInteractive: true,
						Keyring:          app.keyring(),
						TTY:              app.tty(),
					})
				},
				Stdin:  app.Stdin,
				Stdout: app.Stdout,
				Stderr: app.Stderr,
			})
			if err != nil {
				var ee *execproxy.ExecError
				if errors.As(err, &ee) {
					return WrapExitError(ee.Code, ee.Err)
				}
				return WrapExitError(1, err)
			}
			if code != 0 {
				return &ExitError{Code: code, Silent: true}
			}
			return nil
		},
	}

	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVar(&targetFlag, "target", "", "Target entity name or alias to bind into child env")
	cmd.Flags().StringArrayVar(&envFlags, "env", nil, "Environment binding VAR={{secret:key}}")
	cmd.Flags().StringVar(&stdinSecretFlag, "stdin-secret", "", "Inject secret value into child stdin")
	return cmd
}
