package execproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
)

var (
	secretPlaceholderRe = regexp.MustCompile(`\{\{secret:([^}]+)\}\}`)

	// Built-in sensitive Cortex env vars stripped from inherited child environment.
	defaultStrippedEnvVars = map[string]struct{}{
		"CORTEX_PASSPHRASE":    {},
		"CORTEX_LLM_KEY":       {},
		"CORTEX_S3_ACCESS_KEY": {},
		"CORTEX_S3_SECRET_KEY": {},
		"CORTEX_TURSO_TOKEN":   {},
	}
)

// ExecError represents a pre-execution failure with a specific CLI exit code (1, 2, or 3).
type ExecError struct {
	Code int
	Err  error
}

func (e *ExecError) Error() string {
	return e.Err.Error()
}

func (e *ExecError) Unwrap() error {
	return e.Err
}

// Options configures a brokered child command execution.
type Options struct {
	Cmd               []string
	TargetEntity      string
	EnvBindings       []string
	StdinSecret       string
	ScrubEncodings    []string
	CredentialEnvVars []string

	OpenCortex func() (*store.CortexStore, error)
	OpenVault  func() (*vault.Vault, error)

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

type envBinding struct {
	name string
	val  string
	keys []string
}

// Run executes a child command with brokered secret injection and scrubbed output.
// Returns the child's exact exit code or an *ExecError for pre-execution failures.
func Run(ctx context.Context, opts Options) (int, error) {
	if len(opts.Cmd) == 0 || strings.TrimSpace(opts.Cmd[0]) == "" {
		return 2, &ExecError{Code: 2, Err: errors.New("command is required after --")}
	}

	bindings, referencedKeys, err := parseEnvBindings(opts.EnvBindings)
	if err != nil {
		return 2, &ExecError{Code: 2, Err: err}
	}

	if opts.StdinSecret != "" {
		if err := vault.ValidateKey(opts.StdinSecret); err != nil {
			return 2, &ExecError{Code: 2, Err: fmt.Errorf("invalid --stdin-secret key: %w", err)}
		}
		referencedKeys = appendUnique(referencedKeys, opts.StdinSecret)
	}

	// Optional --target entity lookup (exits 1 if missing).
	extraEnv := make(map[string]string)
	if strings.TrimSpace(opts.TargetEntity) != "" {
		if opts.OpenCortex == nil {
			return 1, &ExecError{Code: 1, Err: errors.New("cortex store opener not configured")}
		}
		cs, err := opts.OpenCortex()
		if err != nil {
			return 1, &ExecError{Code: 1, Err: err}
		}
		detail, err := cs.GetEntity(ctx, opts.TargetEntity)
		_ = cs.Close()
		if errors.Is(err, store.ErrNotFound) {
			return 1, &ExecError{Code: 1, Err: fmt.Errorf("target entity %q not found", opts.TargetEntity)}
		}
		if err != nil {
			return 1, &ExecError{Code: 1, Err: err}
		}
		extraEnv["CORTEX_TARGET_NAME"] = detail.Entity.CanonicalName
		extraEnv["CORTEX_TARGET_SUMMARY"] = detail.Entity.Summary
	}

	// Resolve target binary canonical path before unlocking/spawning.
	resolvedCmd, usedPathSearch, err := ResolveBinary(opts.Cmd[0])
	if err != nil {
		return 1, &ExecError{Code: 1, Err: fmt.Errorf("resolve command %q: %w", opts.Cmd[0], err)}
	}

	var (
		secretValues = make(map[string]vault.VaultEntry)
		scrubSecrets []SecretValue
	)
	if len(referencedKeys) > 0 {
		if opts.OpenVault == nil {
			return 3, &ExecError{Code: 3, Err: vault.ErrAuthDenied}
		}
		v, err := opts.OpenVault()
		if err != nil {
			return 3, &ExecError{Code: 3, Err: err}
		}
		defer v.Close()

		for _, k := range referencedKeys {
			entry, ok := v.Get(k)
			if !ok {
				return 3, &ExecError{Code: 3, Err: fmt.Errorf("secret %q not found in vault", k)}
			}
			if err := CheckAllowedBins(opts.Cmd[0], resolvedCmd, usedPathSearch, entry.AllowedBins); err != nil {
				return 3, &ExecError{Code: 3, Err: fmt.Errorf("secret %q: %w", k, err)}
			}
			secretValues[k] = entry
			scrubSecrets = append(scrubSecrets, SecretValue{
				Key:   k,
				Value: []byte(entry.Value),
			})
		}
	}

	defer func() {
		for _, sv := range scrubSecrets {
			clear(sv.Value)
		}
	}()

	// Build child env with Cortex credentials stripped unless explicitly bound.
	explicitEnv := make(map[string]string, len(bindings))
	for _, b := range bindings {
		resolved := secretPlaceholderRe.ReplaceAllStringFunc(b.val, func(match string) string {
			sub := secretPlaceholderRe.FindStringSubmatch(match)
			if len(sub) != 2 {
				return match
			}
			return secretValues[sub[1]].Value
		})
		explicitEnv[b.name] = resolved
	}

	stripped := make(map[string]struct{}, len(defaultStrippedEnvVars)+len(opts.CredentialEnvVars))
	for k := range defaultStrippedEnvVars {
		stripped[k] = struct{}{}
	}
	for _, k := range opts.CredentialEnvVars {
		if k := strings.TrimSpace(k); k != "" {
			stripped[k] = struct{}{}
		}
	}

	childEnvMap := make(map[string]string)
	var childEnvOrder []string
	setEnv := func(k, v string) {
		if _, exists := childEnvMap[k]; !exists {
			childEnvOrder = append(childEnvOrder, k)
		}
		childEnvMap[k] = v
	}
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, drop := stripped[k]; drop {
			continue
		}
		setEnv(k, v)
	}
	for k, v := range extraEnv {
		setEnv(k, v)
	}
	for k, v := range explicitEnv {
		setEnv(k, v)
	}

	childEnv := make([]string, 0, len(childEnvOrder))
	for _, k := range childEnvOrder {
		childEnv = append(childEnv, k+"="+childEnvMap[k])
	}

	scrubOut := NewScrubWriter(opts.Stdout, scrubSecrets, opts.ScrubEncodings)
	scrubErr := NewScrubWriter(opts.Stderr, scrubSecrets, opts.ScrubEncodings)

	cmd := exec.CommandContext(ctx, resolvedCmd, opts.Cmd[1:]...)
	cmd.Env = childEnv
	cmd.Stdout = scrubOut
	cmd.Stderr = scrubErr

	if opts.StdinSecret != "" {
		cmd.Stdin = strings.NewReader(secretValues[opts.StdinSecret].Value)
	} else if opts.Stdin != nil {
		cmd.Stdin = opts.Stdin
	}

	if err := cmd.Start(); err != nil {
		_ = scrubOut.Flush()
		_ = scrubErr.Flush()
		return 1, &ExecError{Code: 1, Err: fmt.Errorf("start command %q: %w", opts.Cmd[0], err)}
	}

	waitErr := cmd.Wait()
	flushOutErr := scrubOut.Flush()
	flushErrErr := scrubErr.Flush()
	if flushOutErr != nil {
		return 1, &ExecError{Code: 1, Err: flushOutErr}
	}
	if flushErrErr != nil {
		return 1, &ExecError{Code: 1, Err: flushErrErr}
	}
	if waitErr == nil {
		return 0, nil
	}

	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, &ExecError{Code: 1, Err: waitErr}
}

// ResolveBinary resolves cmd into a canonical symlink-resolved absolute path,
// reporting whether cmd was looked up via PATH (bare binary name without path separator).
func ResolveBinary(cmd string) (resolved string, usedPathSearch bool, err error) {
	usedPathSearch = !strings.ContainsRune(cmd, filepath.Separator)
	lp, err := exec.LookPath(cmd)
	if err != nil {
		return "", usedPathSearch, err
	}
	abs, err := filepath.Abs(lp)
	if err != nil {
		return "", usedPathSearch, err
	}
	eval, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", usedPathSearch, err
	}
	return eval, usedPathSearch, nil
}

// CheckAllowedBins enforces canonical binary allowlisting for a secret entry.
// Bare binary names in allowedBins require the executed command to be resolved via PATH
// and resolve to the exact same canonical file (blocking ./curl or /tmp/curl).
func CheckAllowedBins(rawCmd, resolvedCmd string, usedPathSearch bool, allowedBins []string) error {
	if len(allowedBins) == 0 {
		return nil
	}
	for _, allowed := range allowedBins {
		if strings.ContainsRune(allowed, filepath.Separator) {
			abs, err := filepath.Abs(allowed)
			if err != nil {
				continue
			}
			eval, err := filepath.EvalSymlinks(abs)
			if err == nil && eval == resolvedCmd {
				return nil
			}
			continue
		}

		// Bare binary name requires PATH resolution on the target command too.
		if !usedPathSearch {
			continue
		}
		lp, err := exec.LookPath(allowed)
		if err != nil {
			continue
		}
		abs, err := filepath.Abs(lp)
		if err != nil {
			continue
		}
		eval, err := filepath.EvalSymlinks(abs)
		if err == nil && eval == resolvedCmd {
			return nil
		}
	}
	return fmt.Errorf("binary %q (%s) is not in allowed_bins %v", rawCmd, resolvedCmd, allowedBins)
}

func parseEnvBindings(raw []string) ([]envBinding, []string, error) {
	bindings := make([]envBinding, 0, len(raw))
	var keys []string
	for _, item := range raw {
		name, val, ok := strings.Cut(item, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, nil, fmt.Errorf("invalid --env %q: expected VAR=VALUE", item)
		}
		var bKeys []string
		matches := secretPlaceholderRe.FindAllStringSubmatch(val, -1)
		for _, m := range matches {
			if len(m) != 2 {
				continue
			}
			if err := vault.ValidateKey(m[1]); err != nil {
				return nil, nil, fmt.Errorf("invalid secret placeholder in --env %q: %w", name, err)
			}
			bKeys = append(bKeys, m[1])
			keys = appendUnique(keys, m[1])
		}
		bindings = append(bindings, envBinding{name: name, val: val, keys: bKeys})
	}
	return bindings, keys, nil
}

func appendUnique(slice []string, item string) []string {
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}
