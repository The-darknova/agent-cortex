package harness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

// WatchTarget identifies a file or directory to watch alongside its harness label.
type WatchTarget struct {
	Harness string `json:"harness"`
	Path    string `json:"path"`
}

// WatchOptions configures Watch polling, parsing, and cursor persistence.
type WatchOptions struct {
	Targets      []WatchTarget
	PollInterval time.Duration
	Once         bool
	FlushEOF     bool
	DefaultRole  string
	Workspace    string
	StatePath    string
	OnCycle      func(WatchCycleReport)
}

// WatchCycleReport summarizes a single scan cycle across all targets.
type WatchCycleReport struct {
	FilesScanned   int      `json:"files_scanned"`
	ChunksIngested int      `json:"chunks_ingested"`
	Errors         []string `json:"errors,omitempty"`
}

// WatchSummary aggregates metrics across all executed scan cycles.
type WatchSummary struct {
	Cycles         int      `json:"cycles"`
	FilesScanned   int      `json:"files_scanned"`
	ChunksIngested int      `json:"chunks_ingested"`
	Errors         []string `json:"errors,omitempty"`
}

type fileCursor struct {
	Offset     int64  `json:"offset"`
	SessionID  string `json:"session_id"`
	Dev        uint64 `json:"dev,omitempty"`
	Ino        uint64 `json:"ino,omitempty"`
	PrefixHash string `json:"prefix_hash,omitempty"`
	UpdatedAt  string `json:"updated_at"`
}

type watcherState struct {
	Version int                   `json:"version"`
	Files   map[string]fileCursor `json:"files"`
}

var allowedWatchExts = map[string]bool{
	".jsonl":  true,
	".ndjson": true,
	".log":    true,
	".txt":    true,
}

func isWatchHarnessName(s string) bool {
	if len(s) < 2 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

// ParseWatchTarget parses "<harness>:<path>" or "<path>" specs into a WatchTarget.
func ParseWatchTarget(spec, defaultHarness string) (WatchTarget, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return WatchTarget{}, errors.New("watch target must not be empty")
	}
	h := strings.TrimSpace(defaultHarness)
	if h == "" {
		h = "generic"
	}
	pathPart := trimmed

	if idx := strings.IndexByte(trimmed, ':'); idx > 1 {
		prefix := trimmed[:idx]
		rest := strings.TrimSpace(trimmed[idx+1:])
		if isWatchHarnessName(prefix) && rest != "" {
			h = strings.ToLower(prefix)
			pathPart = rest
		}
	}

	expanded, err := config.ExpandPath(pathPart)
	if err != nil {
		return WatchTarget{}, fmt.Errorf("expand watch path %q: %w", pathPart, err)
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return WatchTarget{}, fmt.Errorf("resolve watch path %q: %w", pathPart, err)
	}
	return WatchTarget{Harness: h, Path: abs}, nil
}

// Watch polls configured files and directories for new JSONL or plain-text log lines
// and ingests them incrementally into staging.db using persistent byte-offset cursors.
func Watch(ctx context.Context, ss *store.StagingStore, opts WatchOptions) (*WatchSummary, error) {
	if ss == nil {
		return nil, errors.New("staging store must not be nil")
	}
	if len(opts.Targets) == 0 {
		return nil, errors.New("at least one watch target is required")
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 2 * time.Second
	}
	role := strings.TrimSpace(opts.DefaultRole)
	if role == "" {
		role = "assistant"
	}
	switch role {
	case "user", "assistant", "tool":
	default:
		return nil, fmt.Errorf("invalid default role %q (expected user|assistant|tool)", role)
	}

	statePath := strings.TrimSpace(opts.StatePath)
	if statePath == "" {
		statePath = filepath.Join(filepath.Dir(ss.Path()), "watcher_state.json")
	}

	state, err := loadWatcherState(statePath)
	if err != nil {
		return nil, err
	}

	summary := &WatchSummary{}
	runCycle := func() error {
		report, dirty, err := scanWatchTargets(ctx, ss, state, opts, role)
		summary.Cycles++
		summary.FilesScanned += report.FilesScanned
		summary.ChunksIngested += report.ChunksIngested
		summary.Errors = append(summary.Errors, report.Errors...)
		if dirty {
			if saveErr := saveWatcherState(statePath, state); saveErr != nil {
				return saveErr
			}
		}
		if opts.OnCycle != nil {
			opts.OnCycle(report)
		}
		return err
	}

	if err := runCycle(); err != nil && opts.Once {
		return summary, err
	}
	if opts.Once {
		return summary, nil
	}

	ticker := time.NewTicker(opts.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return summary, nil
		case <-ticker.C:
			if err := runCycle(); err != nil {
				const maxWatchErrors = 200
				if len(summary.Errors) >= maxWatchErrors {
					copy(summary.Errors, summary.Errors[1:])
					summary.Errors[maxWatchErrors-1] = err.Error()
				} else {
					summary.Errors = append(summary.Errors, err.Error())
				}
			}
		}
	}
}

func scanWatchTargets(ctx context.Context, ss *store.StagingStore, state *watcherState, opts WatchOptions, defaultRole string) (WatchCycleReport, bool, error) {
	var report WatchCycleReport
	dirty := false
	seen := make(map[string]struct{})

	for _, target := range opts.Targets {
		files, err := discoverWatchFiles(target.Path, opts.Once)
		if err != nil {
			if opts.Once {
				return report, dirty, err
			}
			report.Errors = append(report.Errors, err.Error())
			continue
		}
		for _, filePath := range files {
			canon := canonicalWatchPath(filePath)
			if _, dup := seen[canon]; dup {
				continue
			}
			seen[canon] = struct{}{}

			report.FilesScanned++
			ingested, changed, err := ingestFileDelta(ctx, ss, state, canon, target.Harness, opts.Workspace, defaultRole, opts.FlushEOF)
			if changed {
				dirty = true
			}
			report.ChunksIngested += ingested
			if err != nil {
				if opts.Once {
					return report, dirty, err
				}
				report.Errors = append(report.Errors, err.Error())
			}
		}
	}
	return report, dirty, nil
}

func discoverWatchFiles(root string, strict bool) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !strict {
			return nil, nil
		}
		return nil, fmt.Errorf("stat watch target %q: %w", root, err)
	}
	if info.Mode().IsRegular() {
		return []string{root}, nil
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("watch target %q is not a regular file or directory", root)
	}

	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		depth := strings.Count(filepath.ToSlash(rel), "/")
		if d.IsDir() {
			if depth >= 6 {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if isIgnoredWatchFile(name) {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		if !allowedWatchExts[ext] {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk watch dir %q: %w", root, err)
	}
	sort.Strings(files)
	return files, nil
}

func isIgnoredWatchFile(name string) bool {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".tmp", ".db", ".db-wal", ".db-shm", ".enc"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func canonicalWatchPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	return abs
}

func deriveWatchSessionID(canonPath string) string {
	sum := sha256.Sum256([]byte(canonPath))
	return "watch_" + hex.EncodeToString(sum[:])[:12]
}

func ingestFileDelta(ctx context.Context, ss *store.StagingStore, state *watcherState, canonPath, harnessName, workspace, defaultRole string, consumeTrailing bool) (ingested int, changed bool, err error) {
	cur, ok := state.Files[canonPath]
	if !ok || cur.SessionID == "" {
		cur.SessionID = deriveWatchSessionID(canonPath)
	}
	if cur.Offset < 0 {
		cur.Offset = 0
		changed = true
	}

	f, err := os.Open(canonPath)
	if err != nil {
		return 0, changed, fmt.Errorf("open %q: %w", canonPath, err)
	}
	defer func() { _ = f.Close() }()

	fInfo, err := f.Stat()
	if err != nil {
		return 0, changed, fmt.Errorf("stat %q: %w", canonPath, err)
	}
	if !fInfo.Mode().IsRegular() {
		return 0, changed, nil
	}

	dev, ino, hasDevIno := fileDevIno(fInfo)
	var prefixHash string
	if fInfo.Size() > 0 {
		pLen := int64(512)
		if fInfo.Size() < pLen {
			pLen = fInfo.Size()
		}
		pBuf := make([]byte, pLen)
		n, _ := io.ReadFull(f, pBuf)
		if n > 0 {
			sum := sha256.Sum256(pBuf[:n])
			prefixHash = hex.EncodeToString(sum[:])
		}
	}

	rotated := false
	if hasDevIno && cur.Ino != 0 && (cur.Dev != dev || cur.Ino != ino) {
		rotated = true
	}
	if cur.Offset >= 512 && cur.PrefixHash != "" && prefixHash != "" && cur.PrefixHash != prefixHash {
		rotated = true
	}
	if rotated || fInfo.Size() < cur.Offset {
		cur.Offset = 0
		cur.Dev = dev
		cur.Ino = ino
		cur.PrefixHash = prefixHash
		cur.UpdatedAt = store.NowUTC()
		state.Files[canonPath] = cur
		changed = true
	} else {
		if hasDevIno {
			cur.Dev = dev
			cur.Ino = ino
		}
		if prefixHash != "" {
			cur.PrefixHash = prefixHash
		}
	}
	if fInfo.Size() == cur.Offset {
		state.Files[canonPath] = cur
		return 0, changed, nil
	}

	if _, err := f.Seek(cur.Offset, io.SeekStart); err != nil {
		return 0, changed, fmt.Errorf("seek %q: %w", canonPath, err)
	}
	const maxWatchReadBytes = 2 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(f, maxWatchReadBytes))
	if err != nil {
		return 0, changed, fmt.Errorf("read %q: %w", canonPath, err)
	}
	if len(raw) == 0 {
		state.Files[canonPath] = cur
		return 0, changed, nil
	}

	var consumable []byte
	var advance int64
	if consumeTrailing && len(raw) < maxWatchReadBytes {
		consumable = raw
		advance = int64(len(raw))
	} else {
		idx := bytes.LastIndexByte(raw, '\n')
		if idx < 0 {
			state.Files[canonPath] = cur
			return 0, changed, nil
		}
		consumable = raw[:idx+1]
		advance = int64(idx + 1)
	}

	inputs, meta := parseWatchLines(consumable, defaultRole)
	sessionID := cur.SessionID
	if meta.SessionID != "" {
		sessionID = meta.SessionID
		cur.SessionID = meta.SessionID
	}
	ws := workspace
	if ws == "" && meta.Workspace != "" {
		ws = meta.Workspace
	}
	if len(inputs) > 0 {
		chunks, err := ss.IngestChunksWithOptions(ctx, sessionID, harnessName, ws, inputs, true)
		if err != nil {
			return 0, changed, fmt.Errorf("ingest %q: %w", canonPath, err)
		}
		ingested = len(chunks)
	}

	cur.Offset += advance
	cur.UpdatedAt = store.NowUTC()
	state.Files[canonPath] = cur
	return ingested, true, nil
}

func parseWatchLines(data []byte, defaultRole string) ([]store.ChunkInput, ParsedMeta) {
	lines := bytes.Split(data, []byte{'\n'})
	inputs := make([]store.ChunkInput, 0, len(lines))
	var firstMeta ParsedMeta
	for _, rawLine := range lines {
		line := strings.TrimSpace(string(rawLine))
		if line == "" {
			continue
		}
		if parsed, meta, ok := ParseHarnessJSONLine(line, defaultRole, "", nil); ok {
			if firstMeta.SessionID == "" && meta.SessionID != "" {
				firstMeta.SessionID = meta.SessionID
			}
			if firstMeta.Workspace == "" && meta.Workspace != "" {
				firstMeta.Workspace = meta.Workspace
			}
			inputs = append(inputs, parsed...)
			continue
		}
		inputs = append(inputs, store.ChunkInput{
			Role:    defaultRole,
			Content: line,
		})
	}
	return inputs, firstMeta
}

func loadWatcherState(path string) (*watcherState, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &watcherState{Version: 1, Files: map[string]fileCursor{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read watcher state %q: %w", path, err)
	}
	var st watcherState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse watcher state %q: %w", path, err)
	}
	if st.Version == 0 {
		st.Version = 1
	}
	if st.Files == nil {
		st.Files = map[string]fileCursor{}
	}
	return &st, nil
}

func saveWatcherState(path string, st *watcherState) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create watcher state dir %q: %w", dir, err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode watcher state: %w", err)
	}
	tmpFile, err := os.CreateTemp(dir, ".watcher-state-*")
	if err != nil {
		return fmt.Errorf("create temp watcher state in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod watcher state %q: %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write watcher state %q: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync watcher state %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close watcher state %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename watcher state %q: %w", path, err)
	}
	return nil
}
