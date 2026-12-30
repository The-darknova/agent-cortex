package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

var stagingANSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)

// StripANSI removes ANSI CSI and OSC escape sequences from log text.
func StripANSI(s string) string {
	return stagingANSIRe.ReplaceAllString(s, "")
}

// StagingStore wraps local-only staging.db for raw conversation turns and FTS5 log search.
type StagingStore struct {
	db   *sql.DB
	path string
}

// OpenStaging opens or initializes <dataDir>/staging.db and runs schema migrations.
func OpenStaging(dataDir string) (*StagingStore, error) {
	if err := EnsureDataDir(dataDir); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dataDir, "staging.db")
	if err := precreateDBFile(dbPath); err != nil {
		return nil, fmt.Errorf("prepare staging.db: %w", err)
	}
	dsn, err := sqliteDSN(dbPath)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open staging.db: %w", err)
	}
	db.SetMaxOpenConns(1)

	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping staging.db: %w", err)
	}
	if err := runMigrations(ctx, db, stagingMigrations); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate staging.db: %w", err)
	}
	if err := chmodDBSidecars(dbPath); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("chmod staging.db sidecars: %w", err)
	}

	return &StagingStore{db: db, path: dbPath}, nil
}

func (s *StagingStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *StagingStore) DB() *sql.DB { return s.db }
func (s *StagingStore) Path() string { return s.path }

// IngestChunks upserts the session and inserts chunks + chunks_fts transactionally.
// When input.TurnIndex <= 0, turn_index auto-increments from the session's current max.
// When input.ExitCode is nil, SQL NULL is stored.
// IngestChunks persists conversation turns append-only by default (preserving Stage 1
// digest deduplication metrics) after stripping ANSI escape codes.
// Use IngestChunksWithOptions(..., true) to skip duplicate (session_id, content_hash) rows on ingest.
func (s *StagingStore) IngestChunks(ctx context.Context, sessionID, harness, workspace string, inputs []ChunkInput) ([]Chunk, error) {
	return s.IngestChunksWithOptions(ctx, sessionID, harness, workspace, inputs, false)
}

// IngestChunksWithOptions persists conversation turns, stripping ANSI escape codes.
// When deduplicate is true, chunks matching an existing (session_id, content_hash) are skipped.
func (s *StagingStore) IngestChunksWithOptions(ctx context.Context, sessionID, harness, workspace string, inputs []ChunkInput, deduplicate bool) ([]Chunk, error) {
	sessionID = strings.TrimSpace(sessionID)
	harness = strings.TrimSpace(harness)
	if sessionID == "" {
		return nil, errors.New("session_id must not be empty")
	}
	if harness == "" {
		return nil, errors.New("harness must not be empty")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := NowUTC()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO sessions(id, harness, workspace, started_at, updated_at)
VALUES(?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    harness = excluded.harness,
    workspace = CASE WHEN excluded.workspace != '' THEN excluded.workspace ELSE sessions.workspace END,
    updated_at = excluded.updated_at`,
		sessionID, harness, strings.TrimSpace(workspace), now, now); err != nil {
		return nil, fmt.Errorf("upsert session: %w", err)
	}

	var maxTurn int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(turn_index), 0) FROM chunks WHERE session_id = ?`, sessionID).Scan(&maxTurn); err != nil {
		return nil, err
	}

	seenHashes := make(map[string]struct{})
	if deduplicate {
		rows, qerr := tx.QueryContext(ctx, `SELECT content_hash FROM chunks WHERE session_id = ?`, sessionID)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var h string
			if serr := rows.Scan(&h); serr != nil {
				_ = rows.Close()
				return nil, serr
			}
			seenHashes[h] = struct{}{}
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			return nil, rerr
		}
		_ = rows.Close()
	}

	out := make([]Chunk, 0, len(inputs))
	for _, in := range inputs {
		cleanedContent := StripANSI(in.Content)
		role := strings.TrimSpace(in.Role)
		if role == "" {
			role = "user"
		}
		toolName := strings.TrimSpace(in.ToolName)
		hash := ContentHash(role, toolName, cleanedContent)
		if deduplicate {
			if _, dup := seenHashes[hash]; dup {
				continue
			}
			seenHashes[hash] = struct{}{}
		}

		turn := in.TurnIndex
		if turn <= 0 {
			maxTurn++
			turn = maxTurn
		} else if turn > maxTurn {
			maxTurn = turn
		}

		id := NewULID()
		createdAt := NowUTC()

		var exitArg any
		var exitCopy *int
		if in.ExitCode != nil {
			exitArg = *in.ExitCode
			v := *in.ExitCode
			exitCopy = &v
		}

		if _, err := tx.ExecContext(ctx, `
INSERT INTO chunks(id, session_id, turn_index, role, content, tool_name, exit_code, content_hash, processed, created_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
			id, sessionID, turn, role, cleanedContent, toolName, exitArg, hash, createdAt); err != nil {
			return nil, fmt.Errorf("insert chunk: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO chunks_fts(chunk_id, session_id, harness, content)
VALUES(?, ?, ?, ?)`,
			id, sessionID, harness, cleanedContent); err != nil {
			return nil, fmt.Errorf("insert chunks_fts: %w", err)
		}

		out = append(out, Chunk{
			ID:          id,
			SessionID:   sessionID,
			TurnIndex:   turn,
			Role:        role,
			Content:     cleanedContent,
			ToolName:    toolName,
			ExitCode:    exitCopy,
			ContentHash: hash,
			Processed:   0,
			CreatedAt:   createdAt,
		})
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// SearchLog searches chunks_fts and returns pointer metadata with a <= 20-word snippet
// using AND-first matching with OR fallback.
func (s *StagingStore) SearchLog(ctx context.Context, query, harness string, limit int) ([]LogSearchResult, error) {
	return s.SearchLogWithMatch(ctx, query, harness, limit, "auto")
}

// SearchLogWithMatch searches chunks_fts using the specified match mode:
// "auto" (AND-first with OR fallback), "all" (strict AND), or "any" (OR).
func (s *StagingStore) SearchLogWithMatch(ctx context.Context, query, harness string, limit int, matchMode string) ([]LogSearchResult, error) {
	if limit <= 0 {
		limit = 5
	}
	mode, err := ValidateMatchMode(matchMode)
	if err != nil {
		return nil, err
	}
	rawTokens, quotedTokens := FilterFTSQueryTokens(query)
	if len(quotedTokens) == 0 {
		return []LogSearchResult{}, nil
	}

	runQuery := func(matchExpr string) ([]LogSearchResult, error) {
		q := `
SELECT c.id, c.session_id, f.harness, c.turn_index, c.role, c.exit_code, c.created_at, c.content, c.content_hash
FROM chunks_fts f
JOIN chunks c ON c.id = f.chunk_id
WHERE chunks_fts MATCH ?`
		args := []any{matchExpr}
		if h := strings.TrimSpace(harness); h != "" {
			q += ` AND f.harness = ?`
			args = append(args, h)
		}
		if limit > 1000 {
			limit = 1000
		}
		fetchLimit := limit * 4
		if fetchLimit < 20 {
			fetchLimit = 20
		}
		if fetchLimit > 4000 {
			fetchLimit = 4000
		}
		q += ` ORDER BY bm25(chunks_fts) ASC, c.created_at DESC LIMIT ?`
		args = append(args, fetchLimit)

		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("search chunks_fts: %w", err)
		}
		defer func() { _ = rows.Close() }()

		results := []LogSearchResult{}
		seenHits := make(map[string]struct{}, limit)
		for rows.Next() {
			var (
				r       LogSearchResult
				exitVal sql.NullInt64
				content string
				hash    string
			)
			if err := rows.Scan(&r.ChunkID, &r.SessionID, &r.Harness, &r.TurnIndex, &r.Role, &exitVal, &r.CreatedAt, &content, &hash); err != nil {
				return nil, err
			}
			dedupeKey := r.SessionID + "\x00" + hash
			if _, dup := seenHits[dedupeKey]; dup {
				continue
			}
			seenHits[dedupeKey] = struct{}{}
			if exitVal.Valid {
				v := int(exitVal.Int64)
				r.ExitCode = &v
			}
			r.Snippet = makeSnippet(StripANSI(content), rawTokens, 20)
			results = append(results, r)
			if len(results) >= limit {
				break
			}
		}
		return results, rows.Err()
	}

	switch mode {
	case "all":
		return runQuery(strings.Join(quotedTokens, " AND "))
	case "any":
		return runQuery(strings.Join(quotedTokens, " OR "))
	default: // "auto": AND-first with OR fallback when 0 rows match all tokens.
		res, err := runQuery(strings.Join(quotedTokens, " AND "))
		if err != nil || len(res) > 0 || len(quotedTokens) == 1 {
			return res, err
		}
		return runQuery(strings.Join(quotedTokens, " OR "))
	}
}

// SliceLog returns chunks in the same session within [target-window, target+window] ordered by turn_index ASC.
func (s *StagingStore) SliceLog(ctx context.Context, chunkID string, window int) ([]Chunk, error) {
	if window < 0 {
		window = 0
	}
	if window > 100000 {
		window = 100000
	}
	var sessionID string
	var targetTurn int
	err := s.db.QueryRowContext(ctx, `SELECT session_id, turn_index FROM chunks WHERE id = ?`, strings.TrimSpace(chunkID)).Scan(&sessionID, &targetTurn)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	low := targetTurn - window
	if low > targetTurn {
		low = 0
	}
	high := targetTurn + window
	if high < targetTurn {
		high = targetTurn
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, session_id, turn_index, role, content, tool_name, exit_code, content_hash, processed, created_at
FROM chunks
WHERE session_id = ? AND turn_index BETWEEN ? AND ?
ORDER BY turn_index ASC, created_at ASC, id ASC`, sessionID, low, high)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []Chunk{}
	for rows.Next() {
		var (
			c       Chunk
			exitVal sql.NullInt64
		)
		if err := rows.Scan(&c.ID, &c.SessionID, &c.TurnIndex, &c.Role, &c.Content, &c.ToolName, &exitVal, &c.ContentHash, &c.Processed, &c.CreatedAt); err != nil {
			return nil, err
		}
		if exitVal.Valid {
			v := int(exitVal.Int64)
			c.ExitCode = &v
		}
		c.Content = StripANSI(c.Content)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Stats returns total and unprocessed chunk counts.
func (s *StagingStore) Stats(ctx context.Context) (total int, unprocessed int, err error) {
	err = s.db.QueryRowContext(ctx, `
SELECT COUNT(*), COALESCE(SUM(CASE WHEN processed = 0 THEN 1 ELSE 0 END), 0)
FROM chunks`).Scan(&total, &unprocessed)
	return total, unprocessed, err
}

func makeSnippet(content string, tokens []string, maxWords int) string {
	if maxWords <= 0 {
		return ""
	}
	words := strings.Fields(content)
	if len(words) == 0 {
		return ""
	}

	matchIdx := 0
	found := false
	lowerTokens := make([]string, 0, len(tokens))
	for _, t := range tokens {
		lowerTokens = append(lowerTokens, strings.ToLower(t))
	}
	for i, w := range words {
		lw := strings.ToLower(w)
		for _, tok := range lowerTokens {
			if strings.Contains(lw, tok) {
				matchIdx = i
				found = true
				break
			}
		}
		if found {
			break
		}
	}

	start := 0
	if found && len(words) > maxWords {
		start = matchIdx - maxWords/4
		if start < 0 {
			start = 0
		}
		if start+maxWords > len(words) {
			start = len(words) - maxWords
		}
	}
	end := start + maxWords
	if end > len(words) {
		end = len(words)
	}

	slice := make([]string, end-start)
	copy(slice, words[start:end])
	if start > 0 {
		slice[0] = "..." + slice[0]
	}
	if end < len(words) {
		slice[len(slice)-1] = slice[len(slice)-1] + "..."
	}
	return strings.Join(slice, " ")
}

// UnprocessedChunk holds a staging chunk alongside its session harness and workspace.
type UnprocessedChunk struct {
	Chunk
	Harness   string `json:"harness"`
	Workspace string `json:"workspace"`
}

// ListUnprocessedChunks selects up to limit oldest unprocessed chunks FIFO by (created_at, id),
// then sorts the selected batch by (session_id, turn_index, created_at, id) so intra-session
// error-to-recovery pairing remains intact.
func (s *StagingStore) ListUnprocessedChunks(ctx context.Context, limit int) ([]UnprocessedChunk, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT c.id, c.session_id, c.turn_index, c.role, c.content, c.tool_name, c.exit_code, c.content_hash, c.processed, c.created_at,
       s.harness, s.workspace
FROM chunks c
JOIN sessions s ON s.id = c.session_id
WHERE c.processed = 0
ORDER BY c.created_at ASC, c.id ASC
LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []UnprocessedChunk{}
	for rows.Next() {
		var (
			uc      UnprocessedChunk
			exitVal sql.NullInt64
		)
		if err := rows.Scan(
			&uc.ID, &uc.SessionID, &uc.TurnIndex, &uc.Role, &uc.Content, &uc.ToolName,
			&exitVal, &uc.ContentHash, &uc.Processed, &uc.CreatedAt, &uc.Harness, &uc.Workspace,
		); err != nil {
			return nil, err
		}
		if exitVal.Valid {
			v := int(exitVal.Int64)
			uc.ExitCode = &v
		}
		out = append(out, uc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SessionID != out[j].SessionID {
			return out[i].SessionID < out[j].SessionID
		}
		if out[i].TurnIndex != out[j].TurnIndex {
			return out[i].TurnIndex < out[j].TurnIndex
		}
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// MarkChunksProcessed marks the specified chunk IDs as processed = 1.
func (s *StagingStore) MarkChunksProcessed(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `UPDATE chunks SET processed = 1 WHERE id = ?`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	for _, id := range ids {
		if _, err := stmt.ExecContext(ctx, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PurgeExpiredChunks deletes chunks older than cutoffUTC along with their chunks_fts rows
// and any sessions left with zero remaining chunks.
func (s *StagingStore) PurgeExpiredChunks(ctx context.Context, cutoffUTC string) (int, error) {
	return s.PurgeExpiredChunksWithOptions(ctx, cutoffUTC, false)
}

// PurgeExpiredChunksWithOptions deletes chunks older than cutoffUTC. When onlyProcessed
// is true, unprocessed chunks are preserved even past the TTL cutoff.
func (s *StagingStore) PurgeExpiredChunksWithOptions(ctx context.Context, cutoffUTC string, onlyProcessed bool) (int, error) {
	normCutoff, err := NormalizeTimestamp(cutoffUTC)
	if err != nil {
		return 0, fmt.Errorf("invalid cutoff timestamp: %w", err)
	}
	cutoffUTC = normCutoff

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	if onlyProcessed {
		if _, err := tx.ExecContext(ctx, `
DELETE FROM chunks_fts
WHERE chunk_id IN (SELECT id FROM chunks WHERE created_at < ? AND processed = 1)`, cutoffUTC); err != nil {
			return 0, err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM chunks WHERE created_at < ? AND processed = 1`, cutoffUTC)
		if err != nil {
			return 0, err
		}
		deleted, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `
DELETE FROM sessions
WHERE id NOT IN (SELECT DISTINCT session_id FROM chunks)`); err != nil {
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		return int(deleted), nil
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM chunks_fts
WHERE chunk_id IN (SELECT id FROM chunks WHERE created_at < ?)`, cutoffUTC); err != nil {
		return 0, err
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM chunks WHERE created_at < ?`, cutoffUTC)
	if err != nil {
		return 0, err
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM sessions
WHERE id NOT IN (SELECT DISTINCT session_id FROM chunks)`); err != nil {
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(deleted), nil
}

// OptimizeFTS optimizes the chunks_fts index.
func (s *StagingStore) OptimizeFTS(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO chunks_fts(chunks_fts) VALUES('optimize')`)
	return err
}
