package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/The-darknova/agent-cortex/internal/store"
)

const MaxVaultFileBytes = 32 * 1024 * 1024

var keyPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// VaultPayload is the decrypted JSON structure inside vault.enc.
type VaultPayload struct {
	Version int                   `json:"version"`
	Entries map[string]VaultEntry `json:"entries"`
}

// VaultEntry stores a single secret value and its metadata.
type VaultEntry struct {
	Value       string   `json:"value"`
	Scope       string   `json:"scope"`
	Description string   `json:"description"`
	AllowedBins []string `json:"allowed_bins,omitempty"`
	UpdatedAt   string   `json:"updated_at"`
	DeviceID    string   `json:"device_id"`
	DeletedAt   string   `json:"deleted_at,omitempty"`
}

// VaultEntrySummary contains non-secret metadata safe for listing.
type VaultEntrySummary struct {
	Key         string   `json:"key"`
	Scope       string   `json:"scope"`
	Description string   `json:"description"`
	AllowedBins []string `json:"allowed_bins,omitempty"`
	UpdatedAt   string   `json:"updated_at"`
}

// DotEnvPair represents a parsed key/value entry from a .env file.
type DotEnvPair struct {
	Key   string
	Value string
}

// Vault holds the unlocked vault.enc state in memory only.
type Vault struct {
	path       string
	deviceID   string
	passphrase []byte
	payload    *VaultPayload
}

// ValidateKey enforces docs/SPEC.md §3.3 key format (`^[A-Za-z0-9_.-]+$`).
func ValidateKey(key string) error {
	if !keyPattern.MatchString(key) {
		if strings.Contains(key, "=") {
			return errors.New("invalid secret key: must match ^[A-Za-z0-9_.-]+$ (do not pass KEY=VALUE as the key name)")
		}
		return errors.New("invalid secret key: must match ^[A-Za-z0-9_.-]+$")
	}
	return nil
}

// Open unlocks an existing vault.enc or initializes an in-memory vault when CreateIfMissing is true.
func Open(path, deviceID string, opts PassphraseOptions) (*Vault, error) {
	warnW := opts.WarnWriter
	if warnW == nil {
		warnW = os.Stderr
	}

	f, openErr := OpenNoFollowRead(path)
	exists := false
	var blob []byte
	if openErr != nil {
		if !errors.Is(openErr, os.ErrNotExist) {
			return nil, fmt.Errorf("open vault %q: %w", path, openErr)
		}
		if !opts.CreateIfMissing {
			return nil, fmt.Errorf("vault %q: %w", path, os.ErrNotExist)
		}
	} else {
		defer func() { _ = f.Close() }()
		info, statErr := f.Stat()
		if statErr != nil {
			return nil, fmt.Errorf("stat vault %q: %w", path, statErr)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("vault %q is not a regular file", path)
		}
		exists = true
		if info.Mode().Perm()&0o077 != 0 {
			_, _ = fmt.Fprintf(warnW, "warning: vault %q has overly permissive mode %04o; run chmod 600 %q\n", path, info.Mode().Perm(), path)
		}
		raw, rerr := io.ReadAll(io.LimitReader(f, MaxVaultFileBytes+1))
		if rerr != nil {
			return nil, fmt.Errorf("read vault %q: %w", path, rerr)
		}
		if len(raw) > MaxVaultFileBytes {
			return nil, fmt.Errorf("vault %q exceeds maximum supported size (%d bytes)", path, MaxVaultFileBytes)
		}
		blob = raw
	}

	if !exists {
		createOpts := opts
		createOpts.Creating = true
		if createOpts.WarnWriter == nil {
			createOpts.WarnWriter = warnW
		}
		pw, _, err := ResolvePassphrase(createOpts)
		if err != nil {
			return nil, err
		}
		return &Vault{
			path:       path,
			deviceID:   deviceID,
			passphrase: pw,
			payload: &VaultPayload{
				Version: 1,
				Entries: make(map[string]VaultEntry),
			},
		}, nil
	}

	if opts.WarnWriter == nil {
		opts.WarnWriter = warnW
	}
	pw, fromTTY, err := ResolvePassphrase(opts)
	if err != nil {
		return nil, err
	}

	plaintext, err := EnvelopeDecrypt(blob, pw)
	if err != nil {
		clear(pw)
		if errors.Is(err, ErrDecryptFailed) {
			return nil, fmt.Errorf("%w: %w", ErrAuthDenied, err)
		}
		return nil, err
	}
	defer clear(plaintext)

	var payload VaultPayload
	dec := json.NewDecoder(bytes.NewReader(plaintext))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		clear(pw)
		return nil, fmt.Errorf("decode vault payload: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		clear(pw)
		return nil, errors.New("decode vault payload: unexpected trailing data")
	}
	if payload.Version == 0 {
		payload.Version = 1
	} else if payload.Version > 1 {
		clear(pw)
		return nil, fmt.Errorf("unsupported vault payload version %d (upgrade cortex)", payload.Version)
	}
	if payload.Entries == nil {
		payload.Entries = make(map[string]VaultEntry)
	}

	if fromTTY && opts.UnlockMethod == "os_keyring" && opts.Keyring != nil {
		if kerr := opts.Keyring.Set(KeyringService, KeyringAccount, string(pw)); kerr != nil {
			_, _ = fmt.Fprintf(warnW, "warning: failed to cache vault passphrase in OS keyring: %v\n", kerr)
		}
	}

	return &Vault{
		path:       path,
		deviceID:   deviceID,
		passphrase: pw,
		payload:    &payload,
	}, nil
}

// Close zeroes all sensitive secret buffers in memory.
func (v *Vault) Close() {
	if v == nil {
		return
	}
	if v.passphrase != nil {
		clear(v.passphrase)
		v.passphrase = nil
	}
	if v.payload != nil && v.payload.Entries != nil {
		for k := range v.payload.Entries {
			v.payload.Entries[k] = VaultEntry{}
		}
		clear(v.payload.Entries)
		v.payload.Entries = nil
	}
}

// Set creates or updates a secret entry in memory.
func (v *Vault) Set(key, value, scope, desc string, allowedBins []string, hasScope, hasDesc, hasBins bool) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	existing, exists := v.payload.Entries[key]
	entry := VaultEntry{
		Value:     value,
		UpdatedAt: store.NowUTC(),
		DeviceID:  v.deviceID,
		DeletedAt: "",
	}
	if exists && existing.DeletedAt == "" {
		entry.Scope = existing.Scope
		entry.Description = existing.Description
		entry.AllowedBins = append([]string(nil), existing.AllowedBins...)
	} else {
		entry.Scope = "global"
	}
	if hasScope {
		if strings.TrimSpace(scope) == "" {
			entry.Scope = "global"
		} else {
			entry.Scope = strings.TrimSpace(scope)
		}
	}
	if hasDesc {
		entry.Description = desc
	}
	if hasBins {
		entry.AllowedBins = normalizeAllowedBins(allowedBins)
	}
	v.payload.Entries[key] = entry
	return nil
}

// ImportPairs upserts parsed .env entries cleanly without discarding existing descriptions.
func (v *Vault) ImportPairs(pairs []DotEnvPair, scope string, allowedBins []string, hasScope, hasBins bool) error {
	for _, p := range pairs {
		if err := v.Set(p.Key, p.Value, scope, "", allowedBins, hasScope, false, hasBins); err != nil {
			return err
		}
	}
	return nil
}

// Get returns an active (non-deleted) entry for execution brokering.
func (v *Vault) Get(key string) (VaultEntry, bool) {
	if v == nil || v.payload == nil {
		return VaultEntry{}, false
	}
	entry, ok := v.payload.Entries[key]
	if !ok || entry.DeletedAt != "" {
		return VaultEntry{}, false
	}
	return entry, true
}

// List returns non-deleted secret metadata sorted by key (never values).
func (v *Vault) List(scopeFilter string) []VaultEntrySummary {
	out := make([]VaultEntrySummary, 0, len(v.payload.Entries))
	scopeFilter = strings.TrimSpace(scopeFilter)
	for k, e := range v.payload.Entries {
		if e.DeletedAt != "" {
			continue
		}
		if scopeFilter != "" && e.Scope != scopeFilter {
			continue
		}
		out = append(out, VaultEntrySummary{
			Key:         k,
			Scope:       e.Scope,
			Description: e.Description,
			AllowedBins: append([]string(nil), e.AllowedBins...),
			UpdatedAt:   e.UpdatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out
}

// Delete soft-deletes a secret entry by writing a tombstone and clearing its value.
func (v *Vault) Delete(key string) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	entry, ok := v.payload.Entries[key]
	if !ok || entry.DeletedAt != "" {
		return store.ErrNotFound
	}
	now := store.NowUTC()
	entry.Value = ""
	entry.DeletedAt = now
	entry.UpdatedAt = now
	entry.DeviceID = v.deviceID
	v.payload.Entries[key] = entry
	return nil
}

// ActiveCount returns the number of non-deleted secret entries in the vault.
func (v *Vault) ActiveCount() int {
	if v == nil || v.payload == nil {
		return 0
	}
	count := 0
	for _, e := range v.payload.Entries {
		if e.DeletedAt == "" {
			count++
		}
	}
	return count
}

// Save encrypts the vault payload and writes it atomically with 0600 permissions.
func (v *Vault) Save() error {
	return v.saveWithPassphrase(v.passphrase)
}

// RotatePassphrase atomically re-encrypts vault.enc with newPassphrase (generating a
// fresh Argon2id salt and AES-256-GCM nonce) while preserving all entries and tombstones.
// On success, the previous in-memory passphrase buffer is zeroed.
func (v *Vault) RotatePassphrase(newPassphrase []byte) error {
	if v == nil || v.payload == nil {
		return errors.New("vault is not open")
	}
	if len(newPassphrase) == 0 {
		return errors.New("new passphrase must not be empty")
	}
	nextPW := append([]byte(nil), newPassphrase...)
	if err := v.saveWithPassphrase(nextPW); err != nil {
		clear(nextPW)
		return err
	}
	clear(v.passphrase)
	v.passphrase = nextPW
	return nil
}

func (v *Vault) saveWithPassphrase(pw []byte) error {
	dir := filepath.Dir(v.path)
	dirExisted := false
	if _, err := os.Stat(dir); err == nil {
		dirExisted = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create vault dir %q: %w", dir, err)
	}
	if !dirExisted {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("chmod vault dir %q: %w", dir, err)
		}
	}

	plaintext, err := json.Marshal(v.payload)
	if err != nil {
		return fmt.Errorf("marshal vault payload: %w", err)
	}
	defer clear(plaintext)

	ciphertext, err := EnvelopeEncrypt(plaintext, pw)
	if err != nil {
		return err
	}

	return WriteFileAtomic(v.path, ciphertext, 0o600)
}

// WriteFileAtomic writes data to a temporary file in the same directory, fsyncs it,
// sets mode, atomically renames it over dst, and fsyncs the parent directory.
func WriteFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmpFile, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	if err := tmpFile.Chmod(mode); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %q -> %q: %w", tmpPath, dst, err)
	}
	if df, derr := os.Open(dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// ParseDotEnv parses a .env file strictly, rejecting ANY malformed line, unclosed quote,
// trailing non-comment garbage, or empty secret value before returning.
func ParseDotEnv(raw []byte) ([]DotEnvPair, error) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	pairs := make([]DotEnvPair, 0, len(lines))

	for idx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
			line = strings.TrimSpace(line[len("export"):])
		}
		k, rawVal, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: missing '='", idx+1)
		}
		k = strings.TrimSpace(k)
		if err := ValidateKey(k); err != nil {
			return nil, fmt.Errorf("line %d: %w", idx+1, err)
		}
		val, err := parseDotEnvValue(rawVal)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", idx+1, err)
		}
		if val == "" {
			return nil, fmt.Errorf("line %d: secret value for %q must not be empty", idx+1, k)
		}
		pairs = append(pairs, DotEnvPair{Key: k, Value: val})
	}
	return pairs, nil
}

func parseDotEnvValue(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if v[0] == '"' || v[0] == '\'' {
		quote := v[0]
		var b strings.Builder
		closed := false
		closeIdx := -1
		for i := 1; i < len(v); i++ {
			if quote == '"' && v[i] == '\\' && i+1 < len(v) {
				next := v[i+1]
				switch next {
				case '"', '\\':
					b.WriteByte(next)
					i++
					continue
				case 'n':
					b.WriteByte('\n')
					i++
					continue
				case 'r':
					b.WriteByte('\r')
					i++
					continue
				case 't':
					b.WriteByte('\t')
					i++
					continue
				}
			}
			if v[i] == quote {
				closed = true
				closeIdx = i
				break
			}
			b.WriteByte(v[i])
		}
		if !closed {
			return "", fmt.Errorf("unclosed %c quote", quote)
		}
		rest := strings.TrimSpace(v[closeIdx+1:])
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return "", errors.New("unexpected trailing characters after closing quote")
		}
		return b.String(), nil
	}

	// Unquoted value: strip inline comment (# preceded by whitespace or at start).
	for i := 0; i < len(v); i++ {
		if v[i] == '#' {
			if i == 0 {
				v = v[:i]
				break
			}
			r, _ := utf8.DecodeLastRuneInString(v[:i])
			if unicode.IsSpace(r) {
				v = v[:i]
				break
			}
		}
	}
	return strings.TrimSpace(v), nil
}

func normalizeAllowedBins(bins []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(bins))
	for _, b := range bins {
		b = strings.TrimSpace(b)
		if b == "" {
			continue
		}
		if _, dup := seen[b]; dup {
			continue
		}
		seen[b] = struct{}{}
		out = append(out, b)
	}
	return out
}
