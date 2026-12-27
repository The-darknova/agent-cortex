package cli

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/pipeline"
	cortexsync "github.com/The-darknova/agent-cortex/internal/sync"
	"github.com/The-darknova/agent-cortex/internal/vault"
	"github.com/spf13/cobra"
	_ "modernc.org/sqlite"
)

func init() {
	RegisterCommand(newDoctorCmd)
}

// DoctorCheck represents a single diagnostic check result from cortex doctor.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

func newDoctorCmd(app *App) *cobra.Command {
	var checkRemote bool

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run local health diagnostics for config, stores, vault, scheduler, and sync",
		Args:  UsageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			checks := []DoctorCheck{
				checkDoctorConfig(app),
				checkDoctorDataDir(app),
				checkDoctorSQLite(filepath.Join(app.Cfg.Core.DataDir, "cortex.db"), "cortex_db", "cortex_fts", false),
				checkDoctorSQLite(filepath.Join(app.Cfg.Core.DataDir, "staging.db"), "staging_db", "chunks", true),
				checkDoctorVault(app),
				checkDoctorLLM(ctx, app, checkRemote),
				checkDoctorSync(ctx, app, checkRemote),
				checkDoctorScheduler(ctx, app),
			}

			okCount, warnCount, failCount := 0, 0, 0
			for _, c := range checks {
				switch c.Status {
				case "ok":
					okCount++
				case "warn":
					warnCount++
				case "fail":
					failCount++
				}
			}
			overall := "ok"
			if failCount > 0 {
				overall = "fail"
			} else if warnCount > 0 {
				overall = "warn"
			}

			if app.JSONMode {
				if err := WriteJSON(app.Stdout, map[string]any{
					"status": overall,
					"checks": checks,
				}); err != nil {
					return err
				}
			} else {
				for _, c := range checks {
					if _, err := fmt.Fprintf(app.Stdout, "[%s] %s: %s\n", c.Status, c.Name, c.Detail); err != nil {
						return err
					}
				}
				if _, err := fmt.Fprintf(app.Stdout, "status=%s ok=%d warn=%d fail=%d\n", overall, okCount, warnCount, failCount); err != nil {
					return err
				}
			}

			if failCount > 0 {
				return &ExitError{Code: 1, Silent: true}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&checkRemote, "check-remote", false, "Also probe remote LLM worker and sync backend connectivity")
	return cmd
}

func checkDoctorConfig(app *App) DoctorCheck {
	if _, err := os.Stat(app.ConfigPath); errors.Is(err, os.ErrNotExist) {
		if app.ConfigExp {
			return DoctorCheck{Name: "config", Status: "fail", Detail: fmt.Sprintf("explicit config file not found: %s", app.ConfigPath)}
		}
		return DoctorCheck{Name: "config", Status: "warn", Detail: fmt.Sprintf("missing %s (using defaults)", app.ConfigPath)}
	} else if err != nil {
		return DoctorCheck{Name: "config", Status: "fail", Detail: fmt.Sprintf("stat %s: %v", app.ConfigPath, err)}
	}
	if _, err := config.Load(app.ConfigPath); err != nil {
		return DoctorCheck{Name: "config", Status: "fail", Detail: err.Error()}
	}
	return DoctorCheck{Name: "config", Status: "ok", Detail: app.ConfigPath}
}

func checkDoctorDataDir(app *App) DoctorCheck {
	info, err := os.Stat(app.Cfg.Core.DataDir)
	if errors.Is(err, os.ErrNotExist) {
		return DoctorCheck{Name: "data_dir", Status: "warn", Detail: fmt.Sprintf("missing %s (run cortex init)", app.Cfg.Core.DataDir)}
	}
	if err != nil {
		return DoctorCheck{Name: "data_dir", Status: "fail", Detail: err.Error()}
	}
	if !info.IsDir() {
		return DoctorCheck{Name: "data_dir", Status: "fail", Detail: fmt.Sprintf("%s is not a directory", app.Cfg.Core.DataDir)}
	}
	if info.Mode().Perm()&0o077 != 0 {
		return DoctorCheck{Name: "data_dir", Status: "warn", Detail: fmt.Sprintf("%s has permissive mode %04o (recommend 0700)", app.Cfg.Core.DataDir, info.Mode().Perm())}
	}
	return DoctorCheck{Name: "data_dir", Status: "ok", Detail: fmt.Sprintf("%s (mode %04o)", app.Cfg.Core.DataDir, info.Mode().Perm())}
}

func checkDoctorSQLite(path, name, table string, countUnprocessed bool) DoctorCheck {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return DoctorCheck{Name: name, Status: "warn", Detail: "not initialized"}
	} else if err != nil {
		return DoctorCheck{Name: name, Status: "fail", Detail: err.Error()}
	}

	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return DoctorCheck{Name: name, Status: "fail", Detail: err.Error()}
	}
	defer func() { _ = db.Close() }()

	var qc string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&qc); err != nil {
		return DoctorCheck{Name: name, Status: "fail", Detail: fmt.Sprintf("quick_check failed: %v", err)}
	}
	if qc != "ok" {
		return DoctorCheck{Name: name, Status: "fail", Detail: fmt.Sprintf("quick_check=%s", qc)}
	}

	var mode string
	_ = db.QueryRow(`PRAGMA journal_mode`).Scan(&mode)

	var count int
	query := fmt.Sprintf("SELECT COUNT(*) FROM %s", table)
	if countUnprocessed {
		query = "SELECT COUNT(*) FROM chunks WHERE processed = 0"
	}
	if err := db.QueryRow(query).Scan(&count); err != nil {
		return DoctorCheck{Name: name, Status: "fail", Detail: fmt.Sprintf("table check failed: %v", err)}
	}

	detail := fmt.Sprintf("quick_check=ok journal=%s %s=%d", mode, table, count)
	if countUnprocessed {
		detail = fmt.Sprintf("quick_check=ok journal=%s unprocessed=%d", mode, count)
	}
	if !strings.EqualFold(mode, "wal") {
		return DoctorCheck{Name: name, Status: "warn", Detail: detail + " (expected wal)"}
	}
	return DoctorCheck{Name: name, Status: "ok", Detail: detail}
}

func checkDoctorVault(app *App) DoctorCheck {
	vaultPath := filepath.Join(app.Cfg.Core.DataDir, "vault.enc")
	info, err := os.Stat(vaultPath)
	if errors.Is(err, os.ErrNotExist) {
		return DoctorCheck{Name: "vault", Status: "ok", Detail: "not initialized"}
	}
	if err != nil {
		return DoctorCheck{Name: "vault", Status: "fail", Detail: err.Error()}
	}

	blob, err := os.ReadFile(vaultPath)
	if err != nil {
		return DoctorCheck{Name: "vault", Status: "fail", Detail: err.Error()}
	}
	if len(blob) < len(vault.MagicHeader) || !bytes.Equal(blob[:len(vault.MagicHeader)], []byte(vault.MagicHeader)) {
		return DoctorCheck{Name: "vault", Status: "fail", Detail: "invalid CRTXV1 envelope header"}
	}
	minSize := vault.HeaderSize + 16
	if len(blob) < minSize {
		return DoctorCheck{Name: "vault", Status: "fail", Detail: fmt.Sprintf("truncated CRTXV1 envelope (%d bytes, minimum %d)", len(blob), minSize)}
	}

	warnings := []string{}
	if info.Mode().Perm()&0o077 != 0 {
		warnings = append(warnings, fmt.Sprintf("permissive mode %04o (recommend 0600)", info.Mode().Perm()))
	}
	pw, perr := vault.ResolvePassphraseSilent(app.Cfg.Secrets.UnlockMethod, app.keyring())
	if perr != nil {
		warnings = append(warnings, "passphrase requires interactive prompt")
	} else {
		plaintext, derr := vault.EnvelopeDecrypt(blob, pw)
		clear(pw)
		if derr != nil {
			return DoctorCheck{Name: "vault", Status: "fail", Detail: fmt.Sprintf("silent unlock failed: %v", derr)}
		}
		clear(plaintext)
	}
	if len(warnings) > 0 {
		return DoctorCheck{Name: "vault", Status: "warn", Detail: strings.Join(warnings, "; ")}
	}
	return DoctorCheck{Name: "vault", Status: "ok", Detail: fmt.Sprintf("CRTXV1 mode=%04o silent_unlock=ok", info.Mode().Perm())}
}

func checkDoctorLLM(ctx context.Context, app *App, checkRemote bool) DoctorCheck {
	p := app.Cfg.Pipeline.WorkerProvider
	m := app.Cfg.Pipeline.WorkerModel
	envName := strings.TrimSpace(app.Cfg.Pipeline.WorkerAPIKeyEnv)
	status := "ok"
	notes := []string{fmt.Sprintf("provider=%s model=%s", p, m)}

	if p != "ollama" {
		if envName == "" || os.Getenv(envName) == "" {
			status = "warn"
			notes = append(notes, fmt.Sprintf("env %s not set", envName))
		} else {
			notes = append(notes, fmt.Sprintf("env %s set", envName))
		}
	}

	if checkRemote {
		base := strings.TrimRight(strings.TrimSpace(app.Cfg.Pipeline.WorkerBaseURL), "/")
		probeURL := ""
		if p == "ollama" {
			if base == "" {
				base = "http://127.0.0.1:11434"
			}
			probeURL = base + "/api/tags"
		} else if base != "" {
			probeURL = base
		}
		if probeURL != "" {
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(pctx, http.MethodGet, probeURL, nil)
			if err != nil {
				status = "warn"
				notes = append(notes, fmt.Sprintf("invalid remote probe URL: %v", err))
			} else {
				resp, rerr := http.DefaultClient.Do(req)
				if rerr != nil {
					status = "warn"
					notes = append(notes, fmt.Sprintf("remote probe failed: %v", rerr))
				} else {
					_ = resp.Body.Close()
					if resp.StatusCode >= 400 {
						status = "warn"
					}
					notes = append(notes, fmt.Sprintf("remote HTTP %d", resp.StatusCode))
				}
			}
		}
	}

	return DoctorCheck{Name: "llm_worker", Status: status, Detail: strings.Join(notes, ", ")}
}

func checkDoctorSync(ctx context.Context, app *App, checkRemote bool) DoctorCheck {
	sc := app.Cfg.Sync
	if sc.Backend == "none" {
		return DoctorCheck{Name: "sync", Status: "ok", Detail: "disabled (none)"}
	}

	status := "ok"
	notes := []string{"backend=" + sc.Backend}
	switch sc.Backend {
	case "ssh":
		if strings.TrimSpace(sc.SSHHost) == "" {
			status = "warn"
			notes = append(notes, "ssh_host not configured")
		} else {
			notes = append(notes, "host="+sc.SSHHost)
		}
		if kp := strings.TrimSpace(sc.SSHKeyPath); kp != "" {
			if _, err := os.Stat(kp); err != nil {
				status = "warn"
				notes = append(notes, fmt.Sprintf("ssh_key_path missing: %s", kp))
			}
		}
	case "s3":
		if strings.TrimSpace(sc.S3Bucket) == "" {
			status = "warn"
			notes = append(notes, "s3_bucket not configured")
		}
		if sc.S3AccessKeyEnv != "" && os.Getenv(sc.S3AccessKeyEnv) == "" {
			status = "warn"
			notes = append(notes, fmt.Sprintf("env %s not set", sc.S3AccessKeyEnv))
		}
		if sc.S3SecretKeyEnv != "" && os.Getenv(sc.S3SecretKeyEnv) == "" {
			status = "warn"
			notes = append(notes, fmt.Sprintf("env %s not set", sc.S3SecretKeyEnv))
		}
	case "turso":
		if strings.TrimSpace(sc.TursoURL) == "" {
			status = "warn"
			notes = append(notes, "turso_url not configured")
		}
		if sc.TursoAuthTokenEnv != "" && os.Getenv(sc.TursoAuthTokenEnv) == "" {
			status = "warn"
			notes = append(notes, fmt.Sprintf("env %s not set", sc.TursoAuthTokenEnv))
		}
	}

	if checkRemote && status == "ok" {
		be, err := cortexsync.NewBackend(sc, nil)
		if err != nil {
			status = "warn"
			notes = append(notes, fmt.Sprintf("backend init failed: %v", err))
		} else {
			sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			st, serr := be.Status(sctx)
			if serr != nil {
				status = "warn"
				notes = append(notes, fmt.Sprintf("remote status failed: %v", serr))
			} else {
				notes = append(notes, fmt.Sprintf("has_remote=%t", st.HasRemote))
			}
		}
	}

	return DoctorCheck{Name: "sync", Status: status, Detail: strings.Join(notes, ", ")}
}

func checkDoctorScheduler(ctx context.Context, app *App) DoctorCheck {
	be, err := pipeline.ResolveSchedulerBackend(ctx, app.Cfg.Pipeline.SchedulerBackend, app.CmdRunner, app.HomeDir)
	if err != nil {
		return DoctorCheck{Name: "scheduler", Status: "warn", Detail: err.Error()}
	}
	st, err := be.Status(ctx)
	if err != nil {
		return DoctorCheck{Name: "scheduler", Status: "warn", Detail: fmt.Sprintf("backend=%s: %v", be.Name(), err)}
	}
	return DoctorCheck{
		Name:   "scheduler",
		Status: "ok",
		Detail: fmt.Sprintf("backend=%s installed=%t active=%t", st.Backend, st.Installed, st.Active),
	}
}
