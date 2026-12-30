package execproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
)

var (
	secretPlaceholderRe = regexp.MustCompile(`\{\{secret:([^}]+)\}\}`)

	// TrustedSystemPathDirs restricts bare allowed_bins resolution to non-user-writable
	// system directories so caller PATH hijacking cannot satisfy bare allowlist entries.
	TrustedSystemPathDirs = []string{
		"/usr/local/sbin",
		"/usr/local/bin",
		"/usr/sbin",
		"/usr/bin",
		"/sbin",
		"/bin",
	}

	// Built-in sensitive Cortex env vars stripped from inherited child environment.
	defaultStrippedEnvVars = map[string]struct{}{
		"CORTEX_PASSPHRASE":    {},
		"CORTEX_LLM_KEY":       {},
		"CORTEX_S3_ACCESS_KEY": {},
		"CORTEX_S3_SECRET_KEY": {},
		"CORTEX_TURSO_TOKEN":   {},
	}

	// Dynamic-linker and runtime-hook env vars that could inject code into allowlisted binaries.
	defaultDeniedRuntimeEnvVars = map[string]struct{}{
		"LD_PRELOAD":                  {},
		"LD_LIBRARY_PATH":             {},
		"LD_AUDIT":                    {},
		"LD_DEBUG":                    {},
		"LD_DEBUG_OUTPUT":             {},
		"LD_DYNAMIC_WEAK":             {},
		"LD_ORIGIN_PATH":              {},
		"LD_PROFILE":                  {},
		"LD_SHOW_AUXV":                {},
		"LD_USE_LOAD_BIAS":            {},
		"DYLD_INSERT_LIBRARIES":       {},
		"DYLD_LIBRARY_PATH":           {},
		"DYLD_FRAMEWORK_PATH":         {},
		"DYLD_FALLBACK_LIBRARY_PATH":  {},
		"DYLD_FALLBACK_FRAMEWORK_PATH": {},
		"BASH_ENV":                    {},
		"ENV":                         {},
		"CDPATH":                      {},
		"GLOBIGNORE":                  {},
		"PROMPT_COMMAND":              {},
		"PS4":                         {},
		"PYTHONSTARTUP":               {},
		"PYTHONPATH":                  {},
		"PYTHONHOME":                  {},
		"NODE_OPTIONS":                {},
		"NODE_PATH":                   {},
		"PERL5OPT":                    {},
		"PERL5LIB":                    {},
		"RUBYOPT":                     {},
		"RUBYLIB":                     {},
		"GCONV_PATH":                  {},
		"GETCONF_DIR":                 {},
		"HOSTALIASES":                 {},
		"LOCALDOMAIN":                 {},
		"RES_OPTIONS":                 {},
		"SSLKEYLOGFILE":               {},
	}

	// Known multi-call binaries where symlink basenames select distinct applets.
	multiCallBinaries = map[string]struct{}{
		"busybox":       {},
		"toybox":        {},
		"coreutils":     {},
		"kmod":          {},
		"dropbearmulti": {},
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
	AuditLogPath      string

	OpenCortex func() (*store.CortexStore, error)
	OpenVault  func() (*vault.Vault, error)

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// ExecAuditRecord captures metadata-only execution audit information (never secret values).
type ExecAuditRecord struct {
	Timestamp string   `json:"timestamp"`
	Keys      []string `json:"keys"`
	Target    string   `json:"target,omitempty"`
	Binary    string   `json:"binary"`
	ExitCode  int      `json:"exit_code"`
	Redacted  bool     `json:"redacted"`
}

// CheckTargetScope enforces that a secret scoped to something other than "global"
// matches the target entity's canonical name or one of its active aliases (case-insensitive).
func CheckTargetScope(secretScope string, target *store.EntityDetail) error {
	if target == nil {
		return nil
	}
	scope := strings.TrimSpace(secretScope)
	if scope == "" || strings.EqualFold(scope, "global") {
		return nil
	}
	if strings.EqualFold(scope, target.Entity.CanonicalName) {
		return nil
	}
	for _, alias := range target.Aliases {
		if strings.EqualFold(scope, alias) {
			return nil
		}
	}
	return fmt.Errorf("secret scope %q does not match target entity %q", scope, target.Entity.CanonicalName)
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
	var targetDetail *store.EntityDetail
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
		targetDetail = detail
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
			if err := CheckTargetScope(entry.Scope, targetDetail); err != nil {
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

	stripped := make(map[string]struct{}, len(defaultStrippedEnvVars)+len(defaultDeniedRuntimeEnvVars)+len(opts.CredentialEnvVars))
	for k := range defaultStrippedEnvVars {
		stripped[k] = struct{}{}
	}
	for k := range defaultDeniedRuntimeEnvVars {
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

	// Re-resolve and re-verify binary after OpenVault() to close interactive TTY wait TOCTOU.
	if len(referencedKeys) > 0 {
		reResolved, reUsedPath, rerr := ResolveBinary(opts.Cmd[0])
		if rerr != nil {
			return 1, &ExecError{Code: 1, Err: fmt.Errorf("re-resolve command %q: %w", opts.Cmd[0], rerr)}
		}
		if reResolved != resolvedCmd || reUsedPath != usedPathSearch {
			return 3, &ExecError{Code: 3, Err: fmt.Errorf("command %q changed during vault unlock", opts.Cmd[0])}
		}
		for _, k := range referencedKeys {
			entry := secretValues[k]
			if err := CheckAllowedBins(opts.Cmd[0], reResolved, reUsedPath, entry.AllowedBins); err != nil {
				return 3, &ExecError{Code: 3, Err: fmt.Errorf("secret %q: %w", k, err)}
			}
		}
	}

	outDst := opts.Stdout
	if outDst == nil {
		outDst = io.Discard
	}
	errDst := opts.Stderr
	if errDst == nil {
		errDst = io.Discard
	}
	scrubOut := NewScrubWriter(outDst, scrubSecrets, opts.ScrubEncodings)
	scrubErr := NewScrubWriter(errDst, scrubSecrets, opts.ScrubEncodings)
	defer scrubOut.Clear()
	defer scrubErr.Clear()

	cmd := exec.CommandContext(ctx, resolvedCmd, opts.Cmd[1:]...)
	// Preserve applet argv[0] for multi-call binaries (e.g. busybox/toybox).
	if isMultiCallBinary(resolvedCmd) {
		cmd.Args[0] = opts.Cmd[0]
	}
	cmd.Env = childEnv
	cmd.Stdout = scrubOut
	cmd.Stderr = scrubErr
	cmd.WaitDelay = 3 * time.Second
	setupChildProcessGroup(cmd)

	if opts.StdinSecret != "" {
		cmd.Stdin = strings.NewReader(secretValues[opts.StdinSecret].Value)
	} else if opts.Stdin != nil {
		cmd.Stdin = opts.Stdin
	}

	emitAudit := func(exitCode int) {
		if path := strings.TrimSpace(opts.AuditLogPath); path != "" {
			keysCopy := make([]string, len(referencedKeys))
			copy(keysCopy, referencedKeys)
			sort.Strings(keysCopy)
			targetName := ""
			if targetDetail != nil {
				targetName = targetDetail.Entity.CanonicalName
			}
			rec := ExecAuditRecord{
				Timestamp: store.NowUTC(),
				Keys:      keysCopy,
				Target:    targetName,
				Binary:    resolvedCmd,
				ExitCode:  exitCode,
				Redacted:  scrubOut.Redacted() || scrubErr.Redacted(),
			}
			if aerr := appendExecAudit(path, rec); aerr != nil && opts.Stderr != nil {
				_, _ = fmt.Fprintf(opts.Stderr, "warning: failed to write exec audit log: %v\n", aerr)
			}
		}
	}

	if err := cmd.Start(); err != nil {
		_ = scrubOut.Flush()
		_ = scrubErr.Flush()
		emitAudit(1)
		return 1, &ExecError{Code: 1, Err: fmt.Errorf("start command %q: %w", opts.Cmd[0], err)}
	}

	waitErr := cmd.Wait()
	flushOutErr := scrubOut.Flush()
	flushErrErr := scrubErr.Flush()
	exitCode := 0
	var execRetErr error
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if sigCode, ok := exitedSignalCode(exitErr); ok {
				exitCode = sigCode
			} else {
				exitCode = exitErr.ExitCode()
			}
		} else {
			exitCode = 1
			execRetErr = &ExecError{Code: 1, Err: waitErr}
		}
	}
	if flushOutErr != nil {
		emitAudit(1)
		return 1, &ExecError{Code: 1, Err: flushOutErr}
	}
	if flushErrErr != nil {
		emitAudit(1)
		return 1, &ExecError{Code: 1, Err: flushErrErr}
	}
	emitAudit(exitCode)
	return exitCode, execRetErr
}

func appendExecAudit(path string, rec ExecAuditRecord) error {
	dir := filepath.Dir(path)
	dirExisted := false
	if _, err := os.Stat(dir); err == nil {
		dirExisted = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if !dirExisted {
		_ = os.Chmod(dir, 0o700)
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := vault.OpenNoFollowAppend(path, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("audit log %q is not a regular file", path)
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	_, err = f.Write(line)
	return err
}

func isMultiCallBinary(resolvedCmd string) bool {
	_, ok := multiCallBinaries[strings.ToLower(filepath.Base(resolvedCmd))]
	return ok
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

// LookPathInDirs finds an executable regular file named name inside dirs only.
func LookPathInDirs(name string, dirs []string) (string, error) {
	if name == "" || strings.ContainsRune(name, filepath.Separator) {
		return "", fmt.Errorf("invalid bare binary name %q", name)
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("executable %q not found in trusted system directories", name)
}

// ResolveAllowedBin resolves an allowlist entry into a canonical symlink-resolved absolute path.
// Bare binary names are checked in TrustedSystemPathDirs first; if absent there, caller PATH
// is consulted as a fallback with fromTrustedDir=false so the caller can warn the user.
func ResolveAllowedBin(bin string) (canonical string, fromTrustedDir bool, err error) {
	bin = strings.TrimSpace(bin)
	if bin == "" {
		return "", false, errors.New("allowed binary must not be empty")
	}
	if strings.ContainsRune(bin, filepath.Separator) {
		abs, err := filepath.Abs(bin)
		if err != nil {
			return "", false, err
		}
		eval, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return "", false, err
		}
		return eval, isInTrustedDirs(eval), nil
	}

	if tp, err := LookPathInDirs(bin, TrustedSystemPathDirs); err == nil {
		eval, err := filepath.EvalSymlinks(tp)
		if err != nil {
			return "", false, err
		}
		return eval, isInTrustedDirs(eval), nil
	}

	lp, err := exec.LookPath(bin)
	if err != nil {
		return "", false, err
	}
	abs, err := filepath.Abs(lp)
	if err != nil {
		return "", false, err
	}
	eval, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", false, err
	}
	return eval, isInTrustedDirs(eval), nil
}

func isInTrustedDirs(canonPath string) bool {
	for _, dir := range TrustedSystemPathDirs {
		cleanDir := filepath.Clean(dir)
		if filepath.Dir(canonPath) == cleanDir {
			return true
		}
		if evalDir, err := filepath.EvalSymlinks(cleanDir); err == nil && filepath.Dir(canonPath) == evalDir {
			return true
		}
	}
	return false
}

// CheckAllowedBins enforces canonical binary allowlisting for a secret entry.
// Bare binary names in allowedBins require the executed command to be resolved via PATH
// and resolve strictly within TrustedSystemPathDirs to the exact same canonical file,
// blocking ./curl, /tmp/curl, and caller PATH hijacking.
func CheckAllowedBins(rawCmd, resolvedCmd string, usedPathSearch bool, allowedBins []string) error {
	if len(allowedBins) == 0 {
		return nil
	}
	multiCall := isMultiCallBinary(resolvedCmd)
	rawBase := filepath.Base(rawCmd)
	for _, allowed := range allowedBins {
		if strings.ContainsRune(allowed, filepath.Separator) {
			if !filepath.IsAbs(allowed) {
				continue
			}
			eval, err := filepath.EvalSymlinks(allowed)
			if err == nil && eval == resolvedCmd {
				if multiCall && filepath.Base(allowed) != rawBase {
					continue
				}
				return nil
			}
			continue
		}

		// Bare binary name requires PATH resolution on the target command and
		// resolves the allowlist entry strictly from TrustedSystemPathDirs.
		if !usedPathSearch {
			continue
		}
		tp, err := LookPathInDirs(allowed, TrustedSystemPathDirs)
		if err != nil {
			continue
		}
		eval, err := filepath.EvalSymlinks(tp)
		if err == nil && eval == resolvedCmd && isInTrustedDirs(eval) {
			if multiCall && allowed != rawBase {
				continue
			}
			return nil
		}
	}
	return fmt.Errorf("binary %q (%s) is not in allowed_bins %v", rawCmd, resolvedCmd, allowedBins)
}

func parseEnvBindings(raw []string) ([]envBinding, []string, error) {
	byName := make(map[string]envBinding, len(raw))
	var order []string
	for _, item := range raw {
		name, val, ok := strings.Cut(item, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, nil, errors.New("invalid --env binding: expected VAR=VALUE")
		}
		if strings.ContainsAny(name, "\x00 \t\r\n") {
			return nil, nil, fmt.Errorf("invalid --env variable name %q", name)
		}
		if _, denied := defaultDeniedRuntimeEnvVars[name]; denied {
			return nil, nil, fmt.Errorf("refusing dangerous runtime env var %q in --env", name)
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
		}
		if _, exists := byName[name]; !exists {
			order = append(order, name)
		}
		byName[name] = envBinding{name: name, val: val, keys: bKeys}
	}
	bindings := make([]envBinding, 0, len(order))
	var keys []string
	for _, name := range order {
		b := byName[name]
		bindings = append(bindings, b)
		for _, k := range b.keys {
			keys = appendUnique(keys, k)
		}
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
