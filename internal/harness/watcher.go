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
	Offset    int64  `json:"offset"`
	SessionID string `json:"session_id"`
	UpdatedAt string `json:"updated_at"`
}

type watcherState struct {
	Version int                   `json:"version"`
	Files   map[string]fileCursor `json:"files"`
}

type watchJSONLine struct {
	TurnIndex *int    `json:"turn_index"`
	Role      string  `json:"role"`
	Content   *string `json:"content"`
	ToolName  string  `json:"tool_name"`
	ExitCode  *int    `json:"exit_code"`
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
				summary.Errors = append(summary.Errors, err.Error())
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
			ingested, changed, err := ingestFileDelta(ctx, ss, state, canon, target.Harness, opts.Workspace, defaultRole, opts.Once)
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
			if depth >= 2 {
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
	info, err := os.Stat(canonPath)
	if err != nil {
		return 0, false, fmt.Errorf("stat %q: %w", canonPath, err)
	}

	cur, ok := state.Files[canonPath]
	if !ok || cur.SessionID == "" {
		cur.SessionID = deriveWatchSessionID(canonPath)
	}
	if info.Size() < cur.Offset {
		// File truncated or rotated: reset cursor to start from byte 0.
		cur.Offset = 0
		changed = true
	}
	if info.Size() == cur.Offset {
		return 0, changed, nil
	}

	f, err := os.Open(canonPath)
	if err != nil {
		return 0, changed, fmt.Errorf("open %q: %w", canonPath, err)
	}
	defer func() { _ = f.Close() }()

	if _, err := f.Seek(cur.Offset, io.SeekStart); err != nil {
		return 0, changed, fmt.Errorf("seek %q: %w", canonPath, err)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return 0, changed, fmt.Errorf("read %q: %w", canonPath, err)
	}
	if len(raw) == 0 {
		return 0, changed, nil
	}

	var consumable []byte
	var advance int64
	if consumeTrailing {
		consumable = raw
		advance = int64(len(raw))
	} else {
		idx := bytes.LastIndexByte(raw, '\n')
		if idx < 0 {
			return 0, changed, nil
		}
		consumable = raw[:idx+1]
		advance = int64(idx + 1)
	}

	inputs := parseWatchLines(consumable, defaultRole)
	if len(inputs) > 0 {
		chunks, err := ss.IngestChunks(ctx, cur.SessionID, harnessName, workspace, inputs)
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

func parseWatchLines(data []byte, defaultRole string) []store.ChunkInput {
	lines := bytes.Split(data, []byte{'\n'})
	inputs := make([]store.ChunkInput, 0, len(lines))
	for _, rawLine := range lines {
		line := strings.TrimSpace(string(rawLine))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var obj watchJSONLine
			if err := json.Unmarshal([]byte(line), &obj); err == nil && obj.Content != nil {
				content := *obj.Content
				if strings.TrimSpace(content) == "" {
					continue
				}
				role := strings.TrimSpace(obj.Role)
				if role == "" {
					role = defaultRole
				}
				turnIdx := 0
				if obj.TurnIndex != nil {
					turnIdx = *obj.TurnIndex
				}
				inputs = append(inputs, store.ChunkInput{
					TurnIndex: turnIdx,
					Role:      role,
					Content:   content,
					ToolName:  strings.TrimSpace(obj.ToolName),
					ExitCode:  obj.ExitCode,
				})
				continue
			}
		}
		inputs = append(inputs, store.ChunkInput{
			Role:    defaultRole,
			Content: line,
		})
	}
	return inputs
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
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("write watcher state %q: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod watcher state %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename watcher state %q: %w", path, err)
	}
	return nil
}
