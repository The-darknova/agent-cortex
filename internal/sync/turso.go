package sync

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

// TursoBackend implements SyncBackend speaking the libSQL Hrana HTTP pipeline (/v2/pipeline).
type TursoBackend struct {
	cfg    config.SyncConfig
	passFn PassphraseProvider
	HTTP   *http.Client
}

func NewTursoBackend(cfg config.SyncConfig, passFn PassphraseProvider) *TursoBackend {
	return &TursoBackend{
		cfg:    cfg,
		passFn: passFn,
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (b *TursoBackend) Name() string { return "turso" }

type hranaValue struct {
	Type  string `json:"type"`
	Value any    `json:"value,omitempty"`
}

type hranaStmt struct {
	SQL  string       `json:"sql"`
	Args []hranaValue `json:"args,omitempty"`
}

type hranaRequest struct {
	Type string     `json:"type"`
	Stmt *hranaStmt `json:"stmt,omitempty"`
}

type hranaPipelineReq struct {
	Baton    string         `json:"baton,omitempty"`
	Requests []hranaRequest `json:"requests"`
}

type hranaCol struct {
	Name string `json:"name"`
}

type hranaRespItem struct {
	Type     string `json:"type"`
	Response *struct {
		Type   string `json:"type"`
		Result *struct {
			Cols             []hranaCol     `json:"cols"`
			Rows             [][]hranaValue `json:"rows"`
			AffectedRowCount int            `json:"affected_row_count"`
		} `json:"result"`
	} `json:"response"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type hranaPipelineResp struct {
	Baton   string          `json:"baton,omitempty"`
	BaseURL string          `json:"base_url,omitempty"`
	Results []hranaRespItem `json:"results"`
}

func (b *TursoBackend) endpoint() (string, string, error) {
	raw := strings.TrimSpace(b.cfg.TursoURL)
	if raw == "" {
		return "", "", errors.New("sync.turso_url is not configured")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", "", fmt.Errorf("invalid sync.turso_url %q", b.cfg.TursoURL)
	}
	if strings.EqualFold(parsed.Scheme, "libsql") {
		parsed.Scheme = "https"
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", "", fmt.Errorf("unsupported sync.turso_url scheme %q", parsed.Scheme)
	}
	if parsed.User != nil {
		return "", "", errors.New("sync.turso_url must not contain userinfo")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", errors.New("sync.turso_url must not contain query or fragment")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/v2/pipeline"

	token := ""
	if b.cfg.TursoAuthTokenEnv != "" {
		token = strings.TrimSpace(os.Getenv(b.cfg.TursoAuthTokenEnv))
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return "", "", fmt.Errorf("refusing plaintext HTTP Turso URL %q (use https:// or libsql://)", parsed.Host)
	}
	if token == "" && parsed.Scheme == "https" {
		return "", "", fmt.Errorf("missing Turso auth token in env %s", b.cfg.TursoAuthTokenEnv)
	}
	return parsed.String(), token, nil
}

func validateTursoBaseURL(origEndpoint, baseURL string) (string, error) {
	origU, err := url.Parse(origEndpoint)
	if err != nil {
		return "", err
	}
	baseU, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || baseU.Host == "" {
		return "", fmt.Errorf("turso returned invalid base_url %q", baseURL)
	}
	if baseU.User != nil || baseU.RawQuery != "" || baseU.Fragment != "" {
		return "", fmt.Errorf("turso returned unsafe base_url %q", baseURL)
	}
	if baseU.Scheme != origU.Scheme || !strings.EqualFold(baseU.Host, origU.Host) {
		return "", fmt.Errorf("turso base_url origin %s://%s does not match configured origin %s://%s",
			baseU.Scheme, baseU.Host, origU.Scheme, origU.Host)
	}
	if baseU.Scheme == "http" && !isLoopbackHost(baseU.Hostname()) {
		return "", fmt.Errorf("turso base_url refused non-loopback HTTP %q", baseURL)
	}
	baseU.Path = strings.TrimRight(baseU.Path, "/") + "/v2/pipeline"
	return baseU.String(), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (b *TursoBackend) execPipeline(ctx context.Context, stmts []hranaStmt) (*hranaPipelineResp, error) {
	endpoint, token, err := b.endpoint()
	if err != nil {
		return nil, err
	}
	return b.execStream(ctx, endpoint, token, "", stmts, true)
}

func (b *TursoBackend) execStream(ctx context.Context, endpoint, token, baton string, stmts []hranaStmt, closeStream bool) (*hranaPipelineResp, error) {
	capLen := len(stmts)
	if closeStream {
		capLen++
	}
	reqs := make([]hranaRequest, 0, capLen)
	for i := range stmts {
		s := stmts[i]
		reqs = append(reqs, hranaRequest{Type: "execute", Stmt: &s})
	}
	if closeStream {
		reqs = append(reqs, hranaRequest{Type: "close"})
	}

	body, err := json.Marshal(hranaPipelineReq{Baton: baton, Requests: reqs})
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}

	client := b.HTTP
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteBlobBytes+1))
	if err != nil {
		return nil, err
	}
	if len(respBytes) > maxRemoteBlobBytes {
		return nil, fmt.Errorf("turso response exceeds maximum supported size (%d bytes)", maxRemoteBlobBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("turso HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed hranaPipelineResp
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("decode turso response: %w", err)
	}
	for i, item := range parsed.Results {
		if item.Type == "error" && item.Error != nil {
			return &parsed, fmt.Errorf("turso statement %d error: %s", i, item.Error.Message)
		}
	}
	return &parsed, nil
}

func (b *TursoBackend) ensureSchema(ctx context.Context) error {
	stmts := []hranaStmt{
		{SQL: `CREATE TABLE IF NOT EXISTS cortex_sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`},
		{SQL: `CREATE TABLE IF NOT EXISTS cortex_vault_blobs (id TEXT PRIMARY KEY, data_b64 TEXT NOT NULL, sha256 TEXT NOT NULL, updated_at TEXT NOT NULL, device_id TEXT NOT NULL)`},
	}
	if b.cfg.EncryptRemoteDB {
		stmts = append(stmts, hranaStmt{
			SQL: `CREATE TABLE IF NOT EXISTS cortex_sync_blobs (id TEXT PRIMARY KEY, payload_b64 TEXT NOT NULL, updated_at TEXT NOT NULL, device_id TEXT NOT NULL)`,
		})
	} else {
		stmts = append(stmts,
			hranaStmt{SQL: `CREATE TABLE IF NOT EXISTS entities (id TEXT PRIMARY KEY, canonical_name TEXT NOT NULL UNIQUE, type TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '', attributes TEXT NOT NULL DEFAULT '{}', confidence REAL NOT NULL DEFAULT 1.0, source TEXT NOT NULL DEFAULT 'user_direct', device_id TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, deleted_at TEXT)`},
			hranaStmt{SQL: `CREATE TABLE IF NOT EXISTS entity_aliases (alias TEXT PRIMARY KEY, entity_id TEXT NOT NULL, updated_at TEXT NOT NULL, device_id TEXT NOT NULL, deleted_at TEXT)`},
			hranaStmt{SQL: `CREATE TABLE IF NOT EXISTS relations (id TEXT PRIMARY KEY, from_entity_id TEXT NOT NULL, relation_type TEXT NOT NULL, to_entity_id TEXT NOT NULL, metadata TEXT NOT NULL DEFAULT '{}', device_id TEXT NOT NULL, updated_at TEXT NOT NULL, deleted_at TEXT)`},
			hranaStmt{SQL: `CREATE TABLE IF NOT EXISTS rules (id TEXT PRIMARY KEY, category TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'global', confidence REAL NOT NULL DEFAULT 1.0, source TEXT NOT NULL DEFAULT 'user_direct', status TEXT NOT NULL DEFAULT 'active', device_id TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, deleted_at TEXT)`},
		)
	}
	_, err := b.execPipeline(ctx, stmts)
	return err
}

func (b *TursoBackend) Push(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte) error {
	return b.pushConditional(ctx, snapshot, vaultBytes, nil, false)
}

func (b *TursoBackend) ConditionalPush(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, expected *RemoteState) error {
	return b.pushConditional(ctx, snapshot, vaultBytes, expected, true)
}

func (b *TursoBackend) pushConditional(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, expected *RemoteState, checkExpected bool) error {
	if err := b.ensureSchema(ctx); err != nil {
		return err
	}
	endpoint, token, err := b.endpoint()
	if err != nil {
		return err
	}

	now := store.NowUTC()
	manifest := Manifest{
		SchemaVersion: SnapshotSchemaVersion,
		DeviceID:      snapshot.DeviceID,
		UpdatedAt:     now,
		Encrypted:     b.cfg.EncryptRemoteDB,
	}

	var encBlob []byte
	if b.cfg.EncryptRemoteDB {
		encBlob, err = encodeSnapshot(snapshot, true, b.passFn)
		if err != nil {
			return err
		}
		manifest.SnapshotSHA256 = SHA256Hex(encBlob)
	}
	var vaultSHA string
	if len(vaultBytes) > 0 {
		vaultSHA = SHA256Hex(vaultBytes)
		manifest.VaultSHA256 = vaultSHA
	}

	mBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}

	// Step 1: open BEGIN IMMEDIATE transaction and perform manifest CAS before writing any rows/blobs.
	var manifestStmt hranaStmt
	if checkExpected && expected != nil && expected.ManifestJSON != "" {
		manifestStmt = hranaStmt{
			SQL:  `UPDATE cortex_sync_meta SET value = ? WHERE key = 'manifest' AND value = ?`,
			Args: []hranaValue{textVal(string(mBytes)), textVal(expected.ManifestJSON)},
		}
	} else if checkExpected {
		manifestStmt = hranaStmt{
			SQL:  `INSERT OR IGNORE INTO cortex_sync_meta(key, value) VALUES('manifest', ?)`,
			Args: []hranaValue{textVal(string(mBytes))},
		}
	} else {
		manifestStmt = hranaStmt{
			SQL:  `INSERT INTO cortex_sync_meta(key, value) VALUES('manifest', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
			Args: []hranaValue{textVal(string(mBytes))},
		}
	}

	if expected != nil && expected.ManifestJSON != "" && !b.cfg.EncryptRemoteDB {
		var prev Manifest
		if jerr := json.Unmarshal([]byte(expected.ManifestJSON), &prev); jerr == nil && prev.Encrypted {
			return errors.New("refusing plaintext downgrade: remote manifest is encrypted while local sync.encrypt_remote_db is false")
		}
	}

	step1 := []hranaStmt{
		{SQL: `BEGIN IMMEDIATE`},
		manifestStmt,
	}
	if !b.cfg.EncryptRemoteDB {
		// Read existing entity IDs/names inside the locked transaction to avoid TOCTOU races.
		step1 = append(step1, hranaStmt{SQL: `SELECT id, canonical_name FROM entities`})
	} else {
		// Check whether legacy plaintext tables exist so we can purge them on false->true transition.
		step1 = append(step1, hranaStmt{SQL: `SELECT name FROM sqlite_master WHERE type='table' AND name IN ('entities','entity_aliases','relations','rules')`})
	}

	resp1, err := b.execStream(ctx, endpoint, token, "", step1, false)
	if resp1 != nil && resp1.BaseURL != "" {
		validatedBase, verr := validateTursoBaseURL(endpoint, resp1.BaseURL)
		if verr != nil {
			if resp1.Baton != "" {
				rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				_, _ = b.execStream(rbCtx, endpoint, token, resp1.Baton, []hranaStmt{{SQL: `ROLLBACK`}}, true)
				cancel()
			}
			return verr
		}
		endpoint = validatedBase
	}
	baton := ""
	if resp1 != nil {
		baton = resp1.Baton
	}
	rollback := func() {
		if baton != "" {
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, _ = b.execStream(rbCtx, endpoint, token, baton, []hranaStmt{{SQL: `ROLLBACK`}}, true)
			baton = ""
		}
	}
	if err != nil {
		rollback()
		return err
	}

	if checkExpected {
		affected := 0
		if len(resp1.Results) > 1 && resp1.Results[1].Response != nil && resp1.Results[1].Response.Result != nil {
			affected = resp1.Results[1].Response.Result.AffectedRowCount
		}
		if affected == 0 {
			rollback()
			return ErrSyncConflict
		}
	}

	// Step 2: apply all blob/row writes on the same interactive Hrana stream, then COMMIT + close separately.
	var writeStmts []hranaStmt
	if b.cfg.EncryptRemoteDB {
		for _, r := range getRows(resp1, 2) {
			if len(r) == 0 {
				continue
			}
			switch tbl := valStr(r[0]); tbl {
			case "relations":
				writeStmts = append(writeStmts, hranaStmt{SQL: `DELETE FROM relations`})
			case "entity_aliases":
				writeStmts = append(writeStmts, hranaStmt{SQL: `DELETE FROM entity_aliases`})
			case "entities":
				writeStmts = append(writeStmts, hranaStmt{SQL: `DELETE FROM entities`})
			case "rules":
				writeStmts = append(writeStmts, hranaStmt{SQL: `DELETE FROM rules`})
			}
		}
		writeStmts = append(writeStmts, hranaStmt{
			SQL: `INSERT INTO cortex_sync_blobs(id, payload_b64, updated_at, device_id) VALUES('primary', ?, ?, ?) ON CONFLICT(id) DO UPDATE SET payload_b64=excluded.payload_b64, updated_at=excluded.updated_at, device_id=excluded.device_id`,
			Args: []hranaValue{
				textVal(base64.StdEncoding.EncodeToString(encBlob)),
				textVal(now),
				textVal(snapshot.DeviceID),
			},
		})
	} else {
		desiredByID := make(map[string]string, len(snapshot.Entities))
		desiredByNameFold := make(map[string]string, len(snapshot.Entities))
		for _, e := range snapshot.Entities {
			desiredByID[e.ID] = e.CanonicalName
			desiredByNameFold[strings.ToLower(strings.TrimSpace(e.CanonicalName))] = e.ID
		}
		var staleIDs []string
		for _, r := range getRows(resp1, 2) {
			if len(r) < 2 {
				continue
			}
			rid, rname := valStr(r[0]), valStr(r[1])
			if newName, sameID := desiredByID[rid]; sameID && newName == rname {
				continue
			}
			if _, nameConflict := desiredByNameFold[strings.ToLower(strings.TrimSpace(rname))]; nameConflict {
				staleIDs = append(staleIDs, rid)
			} else if _, stillExists := desiredByID[rid]; !stillExists {
				staleIDs = append(staleIDs, rid)
			}
		}

		for _, sid := range staleIDs {
			writeStmts = append(writeStmts,
				hranaStmt{SQL: `DELETE FROM relations WHERE from_entity_id = ? OR to_entity_id = ?`, Args: []hranaValue{textVal(sid), textVal(sid)}},
				hranaStmt{SQL: `DELETE FROM entity_aliases WHERE entity_id = ?`, Args: []hranaValue{textVal(sid)}},
				hranaStmt{SQL: `DELETE FROM entities WHERE id = ?`, Args: []hranaValue{textVal(sid)}},
			)
		}
		for _, e := range snapshot.Entities {
			attrs := e.Attributes
			if attrs == nil {
				attrs = map[string]string{}
			}
			attrJSON, _ := json.Marshal(attrs)
			writeStmts = append(writeStmts, hranaStmt{
				SQL: `INSERT INTO entities(id, canonical_name, type, summary, attributes, confidence, source, device_id, created_at, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET canonical_name=excluded.canonical_name, type=excluded.type, summary=excluded.summary, attributes=excluded.attributes, confidence=excluded.confidence, source=excluded.source, device_id=excluded.device_id, created_at=excluded.created_at, updated_at=excluded.updated_at, deleted_at=excluded.deleted_at`,
				Args: []hranaValue{
					textVal(e.ID), textVal(e.CanonicalName), textVal(e.Type), textVal(e.Summary),
					textVal(string(attrJSON)), floatVal(e.Confidence), textVal(e.Source),
					textVal(e.DeviceID), textVal(e.CreatedAt), textVal(e.UpdatedAt), nullTextVal(e.DeletedAt),
				},
			})
		}
		for _, a := range snapshot.Aliases {
			writeStmts = append(writeStmts, hranaStmt{
				SQL: `INSERT INTO entity_aliases(alias, entity_id, updated_at, device_id, deleted_at)
VALUES(?, ?, ?, ?, ?)
ON CONFLICT(alias) DO UPDATE SET entity_id=excluded.entity_id, updated_at=excluded.updated_at, device_id=excluded.device_id, deleted_at=excluded.deleted_at`,
				Args: []hranaValue{
					textVal(a.Alias), textVal(a.EntityID), textVal(a.UpdatedAt), textVal(a.DeviceID), nullTextVal(a.DeletedAt),
				},
			})
		}
		for _, r := range snapshot.Relations {
			meta := r.Metadata
			if meta == nil {
				meta = map[string]any{}
			}
			metaJSON, _ := json.Marshal(meta)
			writeStmts = append(writeStmts, hranaStmt{
				SQL: `INSERT INTO relations(id, from_entity_id, relation_type, to_entity_id, metadata, device_id, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET from_entity_id=excluded.from_entity_id, relation_type=excluded.relation_type, to_entity_id=excluded.to_entity_id, metadata=excluded.metadata, device_id=excluded.device_id, updated_at=excluded.updated_at, deleted_at=excluded.deleted_at`,
				Args: []hranaValue{
					textVal(r.ID), textVal(r.FromEntityID), textVal(r.RelationType), textVal(r.ToEntityID),
					textVal(string(metaJSON)), textVal(r.DeviceID), textVal(r.UpdatedAt), nullTextVal(r.DeletedAt),
				},
			})
		}
		for _, r := range snapshot.Rules {
			writeStmts = append(writeStmts, hranaStmt{
				SQL: `INSERT INTO rules(id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET category=excluded.category, title=excluded.title, content=excluded.content, scope=excluded.scope, confidence=excluded.confidence, source=excluded.source, status=excluded.status, device_id=excluded.device_id, created_at=excluded.created_at, updated_at=excluded.updated_at, deleted_at=excluded.deleted_at`,
				Args: []hranaValue{
					textVal(r.ID), textVal(r.Category), textVal(r.Title), textVal(r.Content), textVal(r.Scope),
					floatVal(r.Confidence), textVal(r.Source), textVal(r.Status), textVal(r.DeviceID),
					textVal(r.CreatedAt), textVal(r.UpdatedAt), nullTextVal(r.DeletedAt),
				},
			})
		}
	}

	if len(vaultBytes) > 0 {
		writeStmts = append(writeStmts, hranaStmt{
			SQL: `INSERT INTO cortex_vault_blobs(id, data_b64, sha256, updated_at, device_id) VALUES('primary', ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET data_b64=excluded.data_b64, sha256=excluded.sha256, updated_at=excluded.updated_at, device_id=excluded.device_id`,
			Args: []hranaValue{
				textVal(base64.StdEncoding.EncodeToString(vaultBytes)),
				textVal(vaultSHA),
				textVal(now),
				textVal(snapshot.DeviceID),
			},
		})
	} else {
		writeStmts = append(writeStmts, hranaStmt{
			SQL: `DELETE FROM cortex_vault_blobs WHERE id = 'primary'`,
		})
	}

	resp2, err := b.execStream(ctx, endpoint, token, baton, writeStmts, false)
	if resp2 != nil && resp2.Baton != "" {
		baton = resp2.Baton
	}
	if err != nil {
		rollback()
		return err
	}
	resp3, err := b.execStream(ctx, endpoint, token, baton, []hranaStmt{{SQL: `COMMIT`}}, true)
	if err != nil {
		if resp3 != nil && resp3.Baton != "" {
			baton = resp3.Baton
		}
		rollback()
		return err
	}
	baton = ""
	return nil
}

func (b *TursoBackend) Pull(ctx context.Context) (*RemoteState, error) {
	if err := b.ensureSchema(ctx); err != nil {
		return nil, err
	}

	state := &RemoteState{}
	stmts := []hranaStmt{
		{SQL: `SELECT value FROM cortex_sync_meta WHERE key = 'manifest'`},
		{SQL: `SELECT data_b64, sha256 FROM cortex_vault_blobs WHERE id = 'primary'`},
	}
	if b.cfg.EncryptRemoteDB {
		stmts = append(stmts, hranaStmt{SQL: `SELECT payload_b64 FROM cortex_sync_blobs WHERE id = 'primary'`})
	} else {
		stmts = append(stmts,
			hranaStmt{SQL: `SELECT id, canonical_name, type, summary, attributes, confidence, source, device_id, created_at, updated_at, deleted_at FROM entities`},
			hranaStmt{SQL: `SELECT alias, entity_id, updated_at, device_id, deleted_at FROM entity_aliases`},
			hranaStmt{SQL: `SELECT id, from_entity_id, relation_type, to_entity_id, metadata, device_id, updated_at, deleted_at FROM relations`},
			hranaStmt{SQL: `SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at, deleted_at FROM rules`},
		)
	}

	resp, err := b.execPipeline(ctx, stmts)
	if err != nil {
		return nil, err
	}

	var (
		manifest    Manifest
		hasManifest bool
	)
	if rows := getRows(resp, 0); len(rows) > 0 && len(rows[0]) > 0 {
		rawManifest := valStr(rows[0][0])
		state.ManifestJSON = rawManifest
		if err := json.Unmarshal([]byte(rawManifest), &manifest); err != nil {
			return nil, fmt.Errorf("turso decode manifest: %w", err)
		}
		hasManifest = true
		state.UpdatedAt = manifest.UpdatedAt
	}

	if b.cfg.EncryptRemoteDB && hasManifest && !manifest.Encrypted {
		return nil, errors.New("refusing unencrypted remote snapshot: sync.encrypt_remote_db is enabled but manifest.encrypted is false")
	}
	if !b.cfg.EncryptRemoteDB && hasManifest && manifest.Encrypted {
		return nil, errors.New("remote Turso database is encrypted (manifest.encrypted is true); set sync.encrypt_remote_db = true to pull")
	}

	if rows := getRows(resp, 1); len(rows) > 0 && len(rows[0]) >= 2 {
		if b64 := valStr(rows[0][0]); b64 != "" {
			vb, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return nil, fmt.Errorf("decode remote vault base64: %w", err)
			}
			actualHash := SHA256Hex(vb)
			storedHash := strings.TrimSpace(valStr(rows[0][1]))
			if b.cfg.EncryptRemoteDB {
				if !hasManifest {
					return nil, errors.New("refusing remote vault.enc: sync.encrypt_remote_db is enabled but manifest.json is missing")
				}
				if strings.TrimSpace(manifest.VaultSHA256) == "" {
					return nil, errors.New("refusing remote vault.enc: sync.encrypt_remote_db is enabled but manifest vault_sha256 is empty")
				}
				if storedHash == "" {
					return nil, errors.New("refusing remote vault.enc: sync.encrypt_remote_db is enabled but stored sha256 is empty")
				}
			}
			if storedHash != "" && actualHash != storedHash {
				return nil, fmt.Errorf("turso vault.enc SHA-256 mismatch against stored sha256: got %s, stored %s", actualHash, storedHash)
			}
			if hasManifest && strings.TrimSpace(manifest.VaultSHA256) != "" && actualHash != manifest.VaultSHA256 {
				return nil, fmt.Errorf("turso vault.enc SHA-256 mismatch against manifest: got %s, manifest expects %s", actualHash, manifest.VaultSHA256)
			}
			state.VaultBytes = vb
			state.VaultHash = actualHash
		}
	}

	if b.cfg.EncryptRemoteDB {
		if rows := getRows(resp, 2); len(rows) > 0 && len(rows[0]) > 0 {
			blob, err := base64.StdEncoding.DecodeString(valStr(rows[0][0]))
			if err != nil {
				return nil, fmt.Errorf("decode remote encrypted snapshot: %w", err)
			}
			if !hasManifest {
				return nil, errors.New("refusing remote snapshot: sync.encrypt_remote_db is enabled but manifest.json is missing")
			}
			if strings.TrimSpace(manifest.SnapshotSHA256) == "" {
				return nil, errors.New("refusing remote snapshot: sync.encrypt_remote_db is enabled but manifest snapshot_sha256 is empty")
			}
			if got := SHA256Hex(blob); got != manifest.SnapshotSHA256 {
				return nil, fmt.Errorf("turso snapshot SHA-256 mismatch: got %s, manifest expects %s", got, manifest.SnapshotSHA256)
			}
			snap, err := decodeSnapshot(blob, true, b.passFn)
			if err != nil {
				return nil, err
			}
			state.Snapshot = snap
		}
		return state, nil
	}

	entRows := getRows(resp, 2)
	aliasRows := getRows(resp, 3)
	relRows := getRows(resp, 4)
	ruleRows := getRows(resp, 5)
	if len(entRows) == 0 && len(aliasRows) == 0 && len(relRows) == 0 && len(ruleRows) == 0 {
		return state, nil
	}

	snap := &SyncSnapshot{SchemaVersion: SnapshotSchemaVersion}
	for _, r := range entRows {
		if len(r) < 11 {
			continue
		}
		attrs := map[string]string{}
		if s := valStr(r[4]); s != "" {
			_ = json.Unmarshal([]byte(s), &attrs)
		}
		snap.Entities = append(snap.Entities, store.Entity{
			ID:            valStr(r[0]),
			CanonicalName: valStr(r[1]),
			Type:          valStr(r[2]),
			Summary:       valStr(r[3]),
			Attributes:    attrs,
			Confidence:    valFloat(r[5]),
			Source:        valStr(r[6]),
			DeviceID:      valStr(r[7]),
			CreatedAt:     valStr(r[8]),
			UpdatedAt:     valStr(r[9]),
			DeletedAt:     valOptStr(r[10]),
		})
	}
	for _, r := range aliasRows {
		if len(r) < 5 {
			continue
		}
		snap.Aliases = append(snap.Aliases, store.EntityAlias{
			Alias:     valStr(r[0]),
			EntityID:  valStr(r[1]),
			UpdatedAt: valStr(r[2]),
			DeviceID:  valStr(r[3]),
			DeletedAt: valOptStr(r[4]),
		})
	}
	for _, r := range relRows {
		if len(r) < 8 {
			continue
		}
		meta := map[string]any{}
		if s := valStr(r[4]); s != "" {
			_ = json.Unmarshal([]byte(s), &meta)
		}
		snap.Relations = append(snap.Relations, store.Relation{
			ID:           valStr(r[0]),
			FromEntityID: valStr(r[1]),
			RelationType: valStr(r[2]),
			ToEntityID:   valStr(r[3]),
			Metadata:     meta,
			DeviceID:     valStr(r[5]),
			UpdatedAt:    valStr(r[6]),
			DeletedAt:    valOptStr(r[7]),
		})
	}
	for _, r := range ruleRows {
		if len(r) < 12 {
			continue
		}
		snap.Rules = append(snap.Rules, store.Rule{
			ID:         valStr(r[0]),
			Category:   valStr(r[1]),
			Title:      valStr(r[2]),
			Content:    valStr(r[3]),
			Scope:      valStr(r[4]),
			Confidence: valFloat(r[5]),
			Source:     valStr(r[6]),
			Status:     valStr(r[7]),
			DeviceID:   valStr(r[8]),
			CreatedAt:  valStr(r[9]),
			UpdatedAt:  valStr(r[10]),
			DeletedAt:  valOptStr(r[11]),
		})
	}
	state.Snapshot = snap
	return state, nil
}

func (b *TursoBackend) Status(ctx context.Context) (*BackendStatus, error) {
	st := &BackendStatus{Backend: "turso", Detail: b.cfg.TursoURL}
	resp, err := b.execPipeline(ctx, []hranaStmt{{SQL: `SELECT value FROM cortex_sync_meta WHERE key = 'manifest'`}})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			st.Reachable = true
			st.HasRemote = false
			return st, nil
		}
		st.Detail = err.Error()
		return st, err
	}
	st.Reachable = true
	if rows := getRows(resp, 0); len(rows) > 0 && len(rows[0]) > 0 {
		var m Manifest
		if err := json.Unmarshal([]byte(valStr(rows[0][0])), &m); err == nil {
			st.HasRemote = true
			st.UpdatedAt = m.UpdatedAt
		}
	}
	return st, nil
}

func textVal(s string) hranaValue {
	return hranaValue{Type: "text", Value: s}
}

func nullTextVal(s *string) hranaValue {
	if s == nil {
		return hranaValue{Type: "null"}
	}
	return hranaValue{Type: "text", Value: *s}
}

func floatVal(f float64) hranaValue {
	return hranaValue{Type: "float", Value: f}
}

func getRows(resp *hranaPipelineResp, idx int) [][]hranaValue {
	if resp == nil || idx >= len(resp.Results) {
		return nil
	}
	item := resp.Results[idx]
	if item.Response == nil || item.Response.Result == nil {
		return nil
	}
	return item.Response.Result.Rows
}

func valStr(v hranaValue) string {
	if v.Type == "null" || v.Value == nil {
		return ""
	}
	switch t := v.Value.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(t)
	}
}

func valOptStr(v hranaValue) *string {
	if v.Type == "null" || v.Value == nil {
		return nil
	}
	s := valStr(v)
	return &s
}

func valFloat(v hranaValue) float64 {
	if v.Type == "null" || v.Value == nil {
		return 0
	}
	switch t := v.Value.(type) {
	case float64:
		return t
	case string:
		f, _ := strconv.ParseFloat(t, 64)
		return f
	default:
		return 0
	}
}
