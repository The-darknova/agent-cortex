package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

// CortexStore wraps cortex.db with WAL mode, foreign keys, FTS5, and soft-delete tombstones.
type CortexStore struct {
	db       *sql.DB
	path     string
	deviceID string
}

// OpenCortex opens or initializes <dataDir>/cortex.db and runs schema migrations.
func OpenCortex(dataDir string) (*CortexStore, error) {
	deviceID, err := EnsureDeviceID(dataDir)
	if err != nil {
		return nil, err
	}

	dbPath := filepath.Join(dataDir, "cortex.db")
	if err := precreateDBFile(dbPath); err != nil {
		return nil, fmt.Errorf("prepare cortex.db: %w", err)
	}
	dsn, err := sqliteDSN(dbPath)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open cortex.db: %w", err)
	}
	db.SetMaxOpenConns(1)

	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping cortex.db: %w", err)
	}
	if err := runMigrations(ctx, db, cortexMigrations); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate cortex.db: %w", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO sync_meta(key, value) VALUES('device_id', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, deviceID); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("cache device_id in sync_meta: %w", err)
	}
	if err := chmodDBSidecars(dbPath); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("chmod cortex.db sidecars: %w", err)
	}

	return &CortexStore{
		db:       db,
		path:     dbPath,
		deviceID: deviceID,
	}, nil
}

func (s *CortexStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *CortexStore) DB() *sql.DB { return s.db }
func (s *CortexStore) Path() string { return s.path }
func (s *CortexStore) DeviceID() string { return s.deviceID }

func (s *CortexStore) SetSyncMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sync_meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *CortexStore) GetSyncMeta(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM sync_meta WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

// SetEntity creates, updates, or resurrects an entity by canonical_name, merges attributes,
// upserts aliases, and updates cortex_fts within a single transaction.
func (s *CortexStore) SetEntity(ctx context.Context, in SetEntityInput) (*EntityDetail, error) {
	name := strings.TrimSpace(in.CanonicalName)
	if name == "" {
		return nil, errors.New("canonical_name must not be empty")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := NowUTC()
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = "user_direct"
	}

	var (
		entityID    string
		existingTyp string
		existingSum string
		existingRaw string
		existingCnf float64
		createdAt   string
		found       bool
	)
	err = tx.QueryRowContext(ctx, `
SELECT id, type, summary, attributes, confidence, created_at
FROM entities
WHERE LOWER(canonical_name) = LOWER(?)
LIMIT 1`, name).Scan(&entityID, &existingTyp, &existingSum, &existingRaw, &existingCnf, &createdAt)
	if err == nil {
		found = true
	} else if errors.Is(err, sql.ErrNoRows) {
		// SQLite LOWER() only folds ASCII; fall back to Unicode case-folding via Go strings.ToLower.
		targetFold := strings.ToLower(name)
		rows, qerr := tx.QueryContext(ctx, `SELECT id, canonical_name, type, summary, attributes, confidence, created_at FROM entities`)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var rid, rname, rtyp, rsum, rraw, rcat string
			var rcnf float64
			if serr := rows.Scan(&rid, &rname, &rtyp, &rsum, &rraw, &rcnf, &rcat); serr != nil {
				_ = rows.Close()
				return nil, serr
			}
			if strings.ToLower(rname) == targetFold {
				entityID, existingTyp, existingSum, existingRaw, existingCnf, createdAt = rid, rtyp, rsum, rraw, rcnf, rcat
				found = true
				break
			}
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			return nil, rerr
		}
		_ = rows.Close()
	} else {
		return nil, err
	}

	attrs := make(map[string]string)
	if found && existingRaw != "" {
		_ = json.Unmarshal([]byte(existingRaw), &attrs)
	}
	for k, v := range in.Attributes {
		attrs[k] = v
	}
	for _, k := range in.UnsetAttributes {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			delete(attrs, trimmed)
		}
	}
	attrsJSON, err := json.Marshal(attrs)
	if err != nil {
		return nil, fmt.Errorf("marshal entity attributes: %w", err)
	}

	typ := strings.TrimSpace(in.Type)
	if typ == "" {
		if found && existingTyp != "" {
			typ = existingTyp
		} else {
			typ = "concept"
		}
	}

	summary := existingSum
	if in.Summary != nil {
		summary = *in.Summary
	}

	conf := 1.0
	if in.Confidence != nil {
		conf = *in.Confidence
	} else if found && source != "user_direct" {
		conf = existingCnf
	}

	if !found {
		entityID = NewULID()
		createdAt = now
		if _, err := tx.ExecContext(ctx, `
INSERT INTO entities(id, canonical_name, type, summary, attributes, confidence, source, device_id, created_at, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
			entityID, name, typ, summary, string(attrsJSON), conf, source, s.deviceID, createdAt, now); err != nil {
			return nil, fmt.Errorf("insert entity: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
UPDATE entities
SET canonical_name = ?, type = ?, summary = ?, attributes = ?, confidence = ?, source = ?, device_id = ?, updated_at = ?, deleted_at = NULL
WHERE id = ?`,
			name, typ, summary, string(attrsJSON), conf, source, s.deviceID, now, entityID); err != nil {
			return nil, fmt.Errorf("update entity: %w", err)
		}
	}

	for _, rawAlias := range in.Aliases {
		alias := strings.TrimSpace(rawAlias)
		if alias == "" {
			continue
		}
		targetFold := strings.ToLower(alias)
		type aliasMatch struct {
			alias     string
			ownerID   string
			ownerName string
		}
		var matches []aliasMatch
		arows, aerr := tx.QueryContext(ctx, `
SELECT a.alias, e.id, e.canonical_name
FROM entity_aliases a
JOIN entities e ON e.id = a.entity_id
WHERE a.deleted_at IS NULL AND e.deleted_at IS NULL`)
		if aerr != nil {
			return nil, fmt.Errorf("check existing alias %q: %w", alias, aerr)
		}
		for arows.Next() {
			var ra, oid, oname string
			if serr := arows.Scan(&ra, &oid, &oname); serr != nil {
				_ = arows.Close()
				return nil, fmt.Errorf("scan existing alias %q: %w", alias, serr)
			}
			if strings.ToLower(ra) == targetFold {
				matches = append(matches, aliasMatch{alias: ra, ownerID: oid, ownerName: oname})
			}
		}
		if rerr := arows.Err(); rerr != nil {
			_ = arows.Close()
			return nil, fmt.Errorf("iterate existing alias %q: %w", alias, rerr)
		}
		_ = arows.Close()

		reassignedOwners := make(map[string]struct{})
		for _, m := range matches {
			if m.ownerID != entityID && !in.ForceAliases {
				return nil, fmt.Errorf("alias %q is already assigned to entity %q (pass --force to reassign)", alias, m.ownerName)
			}
			if m.ownerID != entityID {
				reassignedOwners[m.ownerID] = struct{}{}
			}
		}
		for _, m := range matches {
			if m.alias != alias {
				if _, err := tx.ExecContext(ctx, `
UPDATE entity_aliases
SET deleted_at = ?, updated_at = ?, device_id = ?
WHERE alias = ?`, now, now, s.deviceID, m.alias); err != nil {
					return nil, fmt.Errorf("soft-delete conflicting alias %q: %w", m.alias, err)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO entity_aliases(alias, entity_id, updated_at, device_id, deleted_at)
VALUES(?, ?, ?, ?, NULL)
ON CONFLICT(alias) DO UPDATE SET
    entity_id = excluded.entity_id,
    updated_at = excluded.updated_at,
    device_id = excluded.device_id,
    deleted_at = NULL`,
			alias, entityID, now, s.deviceID); err != nil {
			return nil, fmt.Errorf("upsert entity alias %q: %w", alias, err)
		}
		for ownerID := range reassignedOwners {
			if err := syncEntityFTSTx(ctx, tx, ownerID); err != nil {
				return nil, err
			}
		}
	}
	for _, rawAlias := range in.RemoveAliases {
		alias := strings.TrimSpace(rawAlias)
		if alias == "" {
			continue
		}
		targetFold := strings.ToLower(alias)
		arows, aerr := tx.QueryContext(ctx, `SELECT alias FROM entity_aliases WHERE entity_id = ? AND deleted_at IS NULL`, entityID)
		if aerr != nil {
			return nil, fmt.Errorf("query aliases for removal: %w", aerr)
		}
		var toRemove []string
		for arows.Next() {
			var ra string
			if serr := arows.Scan(&ra); serr != nil {
				_ = arows.Close()
				return nil, serr
			}
			if strings.ToLower(ra) == targetFold {
				toRemove = append(toRemove, ra)
			}
		}
		if rerr := arows.Err(); rerr != nil {
			_ = arows.Close()
			return nil, rerr
		}
		_ = arows.Close()
		for _, ra := range toRemove {
			if _, err := tx.ExecContext(ctx, `
UPDATE entity_aliases
SET deleted_at = ?, updated_at = ?, device_id = ?
WHERE alias = ? AND entity_id = ? AND deleted_at IS NULL`,
				now, now, s.deviceID, ra, entityID); err != nil {
				return nil, fmt.Errorf("remove entity alias %q: %w", alias, err)
			}
		}
	}

	if err := syncEntityFTSTx(ctx, tx, entityID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetEntityByID(ctx, entityID)
}

// GetEntity resolves an active entity by canonical_name or alias (case-insensitive).
func (s *CortexStore) GetEntity(ctx context.Context, nameOrAlias string) (*EntityDetail, error) {
	q := strings.TrimSpace(nameOrAlias)
	if q == "" {
		return nil, ErrNotFound
	}
	var id string
	err := s.db.QueryRowContext(ctx, `
SELECT id FROM entities
WHERE LOWER(canonical_name) = LOWER(?) AND deleted_at IS NULL
LIMIT 1`, q).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = s.db.QueryRowContext(ctx, `
SELECT e.id
FROM entities e
JOIN entity_aliases a ON a.entity_id = e.id
WHERE LOWER(a.alias) = LOWER(?) AND a.deleted_at IS NULL AND e.deleted_at IS NULL
LIMIT 1`, q).Scan(&id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		// Fallback Unicode case-folding for non-ASCII canonical names and aliases.
		targetFold := strings.ToLower(q)
		rows, qerr := s.db.QueryContext(ctx, `SELECT id, canonical_name FROM entities WHERE deleted_at IS NULL`)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var rid, rname string
			if serr := rows.Scan(&rid, &rname); serr != nil {
				_ = rows.Close()
				return nil, serr
			}
			if strings.ToLower(rname) == targetFold {
				id = rid
				err = nil
				break
			}
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			return nil, rerr
		}
		_ = rows.Close()

		if errors.Is(err, sql.ErrNoRows) {
			arows, aerr := s.db.QueryContext(ctx, `
SELECT e.id, a.alias
FROM entities e
JOIN entity_aliases a ON a.entity_id = e.id
WHERE a.deleted_at IS NULL AND e.deleted_at IS NULL`)
			if aerr != nil {
				return nil, aerr
			}
			for arows.Next() {
				var rid, ralias string
				if serr := arows.Scan(&rid, &ralias); serr != nil {
					_ = arows.Close()
					return nil, serr
				}
				if strings.ToLower(ralias) == targetFold {
					id = rid
					err = nil
					break
				}
			}
			if rerr := arows.Err(); rerr != nil {
				_ = arows.Close()
				return nil, rerr
			}
			_ = arows.Close()
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.GetEntityByID(ctx, id)
}

// GetEntityByID returns an active entity and its active aliases and relations.
func (s *CortexStore) GetEntityByID(ctx context.Context, id string) (*EntityDetail, error) {
	var (
		e       Entity
		attrRaw string
		delAt   sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `
SELECT id, canonical_name, type, summary, attributes, confidence, source, device_id, created_at, updated_at, deleted_at
FROM entities
WHERE id = ? AND deleted_at IS NULL`, id).Scan(
		&e.ID, &e.CanonicalName, &e.Type, &e.Summary, &attrRaw, &e.Confidence,
		&e.Source, &e.DeviceID, &e.CreatedAt, &e.UpdatedAt, &delAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if delAt.Valid {
		e.DeletedAt = &delAt.String
	}
	e.Attributes = make(map[string]string)
	if attrRaw != "" {
		_ = json.Unmarshal([]byte(attrRaw), &e.Attributes)
	}

	aliasRows, err := s.db.QueryContext(ctx, `
SELECT alias FROM entity_aliases
WHERE entity_id = ? AND deleted_at IS NULL
ORDER BY alias ASC`, e.ID)
	if err != nil {
		return nil, err
	}
	aliases := []string{}
	for aliasRows.Next() {
		var a string
		if err := aliasRows.Scan(&a); err != nil {
			_ = aliasRows.Close()
			return nil, err
		}
		aliases = append(aliases, a)
	}
	if err := aliasRows.Err(); err != nil {
		_ = aliasRows.Close()
		return nil, err
	}
	_ = aliasRows.Close()

	relRows, err := s.db.QueryContext(ctx, `
SELECT r.id, r.from_entity_id, r.relation_type, r.to_entity_id, r.metadata, r.device_id, r.updated_at, r.deleted_at
FROM relations r
JOIN entities fe ON fe.id = r.from_entity_id AND fe.deleted_at IS NULL
JOIN entities te ON te.id = r.to_entity_id AND te.deleted_at IS NULL
WHERE (r.from_entity_id = ? OR r.to_entity_id = ?) AND r.deleted_at IS NULL
ORDER BY r.updated_at DESC`, e.ID, e.ID)
	if err != nil {
		return nil, err
	}
	relations := []Relation{}
	for relRows.Next() {
		var (
			r       Relation
			metaRaw string
			rDel    sql.NullString
		)
		if err := relRows.Scan(&r.ID, &r.FromEntityID, &r.RelationType, &r.ToEntityID, &metaRaw, &r.DeviceID, &r.UpdatedAt, &rDel); err != nil {
			_ = relRows.Close()
			return nil, err
		}
		if rDel.Valid {
			r.DeletedAt = &rDel.String
		}
		r.Metadata = make(map[string]any)
		if metaRaw != "" {
			_ = json.Unmarshal([]byte(metaRaw), &r.Metadata)
		}
		relations = append(relations, r)
	}
	if err := relRows.Err(); err != nil {
		_ = relRows.Close()
		return nil, err
	}
	_ = relRows.Close()

	return &EntityDetail{
		Entity:    e,
		Aliases:   aliases,
		Relations: relations,
	}, nil
}

// ListEntities returns all active entities optionally filtered by type.
func (s *CortexStore) ListEntities(ctx context.Context, entityType string) ([]Entity, error) {
	query := `
SELECT id, canonical_name, type, summary, attributes, confidence, source, device_id, created_at, updated_at
FROM entities
WHERE deleted_at IS NULL`
	var args []any
	if strings.TrimSpace(entityType) != "" {
		query += ` AND type = ?`
		args = append(args, strings.TrimSpace(entityType))
	}
	query += ` ORDER BY canonical_name ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []Entity{}
	for rows.Next() {
		var (
			e       Entity
			attrRaw string
		)
		if err := rows.Scan(&e.ID, &e.CanonicalName, &e.Type, &e.Summary, &attrRaw, &e.Confidence, &e.Source, &e.DeviceID, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		e.Attributes = make(map[string]string)
		if attrRaw != "" {
			_ = json.Unmarshal([]byte(attrRaw), &e.Attributes)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteEntity soft-deletes an entity, its aliases, and its relations, and removes it from cortex_fts.
func (s *CortexStore) DeleteEntity(ctx context.Context, name string) error {
	q := strings.TrimSpace(name)
	if q == "" {
		return ErrNotFound
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var entityID string
	err = tx.QueryRowContext(ctx, `
SELECT id FROM entities
WHERE LOWER(canonical_name) = LOWER(?) AND deleted_at IS NULL
LIMIT 1`, q).Scan(&entityID)
	if errors.Is(err, sql.ErrNoRows) {
		// Unicode case-insensitive fallback for entity canonical_name.
		targetFold := strings.ToLower(q)
		erows, qerr := tx.QueryContext(ctx, `SELECT id, canonical_name FROM entities WHERE deleted_at IS NULL`)
		if qerr != nil {
			return qerr
		}
		for erows.Next() {
			var rid, rname string
			if serr := erows.Scan(&rid, &rname); serr != nil {
				_ = erows.Close()
				return serr
			}
			if strings.ToLower(rname) == targetFold {
				entityID = rid
				err = nil
				break
			}
		}
		if rerr := erows.Err(); rerr != nil {
			_ = erows.Close()
			return rerr
		}
		_ = erows.Close()
	}
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
SELECT e.id
FROM entities e
JOIN entity_aliases a ON a.entity_id = e.id
WHERE LOWER(a.alias) = LOWER(?) AND a.deleted_at IS NULL AND e.deleted_at IS NULL
LIMIT 1`, q).Scan(&entityID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		targetFold := strings.ToLower(q)
		arows, qerr := tx.QueryContext(ctx, `
SELECT e.id, a.alias
FROM entities e
JOIN entity_aliases a ON a.entity_id = e.id
WHERE a.deleted_at IS NULL AND e.deleted_at IS NULL`)
		if qerr != nil {
			return qerr
		}
		for arows.Next() {
			var rid, ra string
			if serr := arows.Scan(&rid, &ra); serr != nil {
				_ = arows.Close()
				return serr
			}
			if strings.ToLower(ra) == targetFold {
				entityID = rid
				err = nil
				break
			}
		}
		if rerr := arows.Err(); rerr != nil {
			_ = arows.Close()
			return rerr
		}
		_ = arows.Close()
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	now := NowUTC()
	if _, err := tx.ExecContext(ctx, `UPDATE entities SET deleted_at = ?, updated_at = ?, device_id = ? WHERE id = ?`, now, now, s.deviceID, entityID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE entity_aliases SET deleted_at = ?, updated_at = ?, device_id = ? WHERE entity_id = ? AND deleted_at IS NULL`, now, now, s.deviceID, entityID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE relations SET deleted_at = ?, updated_at = ?, device_id = ? WHERE (from_entity_id = ? OR to_entity_id = ?) AND deleted_at IS NULL`, now, now, s.deviceID, entityID, entityID); err != nil {
		return err
	}
	if err := syncEntityFTSTx(ctx, tx, entityID); err != nil {
		return err
	}
	return tx.Commit()
}

func resolveEntityIDAndNameTx(ctx context.Context, tx *sql.Tx, nameOrAlias string) (string, string, error) {
	q := strings.TrimSpace(nameOrAlias)
	if q == "" {
		return "", "", ErrNotFound
	}
	var id, name string
	err := tx.QueryRowContext(ctx, `SELECT id, canonical_name FROM entities WHERE LOWER(canonical_name) = LOWER(?) AND deleted_at IS NULL LIMIT 1`, q).Scan(&id, &name)
	if err == nil {
		return id, name, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	targetFold := strings.ToLower(q)
	rows, qerr := tx.QueryContext(ctx, `SELECT id, canonical_name FROM entities WHERE deleted_at IS NULL`)
	if qerr != nil {
		return "", "", qerr
	}
	for rows.Next() {
		var rid, rname string
		if serr := rows.Scan(&rid, &rname); serr != nil {
			_ = rows.Close()
			return "", "", serr
		}
		if strings.ToLower(rname) == targetFold {
			_ = rows.Close()
			return rid, rname, nil
		}
	}
	if rerr := rows.Err(); rerr != nil {
		_ = rows.Close()
		return "", "", rerr
	}
	_ = rows.Close()

	arows, qerr := tx.QueryContext(ctx, `
SELECT e.id, e.canonical_name, a.alias
FROM entities e
JOIN entity_aliases a ON a.entity_id = e.id
WHERE a.deleted_at IS NULL AND e.deleted_at IS NULL`)
	if qerr != nil {
		return "", "", qerr
	}
	defer func() { _ = arows.Close() }()
	for arows.Next() {
		var rid, rname, ra string
		if serr := arows.Scan(&rid, &rname, &ra); serr != nil {
			return "", "", serr
		}
		if strings.ToLower(ra) == targetFold {
			return rid, rname, nil
		}
	}
	if rerr := arows.Err(); rerr != nil {
		return "", "", rerr
	}
	return "", "", ErrNotFound
}

// AddRelation creates or updates a directed relation between two active entities
// (resolved by canonical name or alias) inside a single transaction, rejecting self-loops and empty relation types.
func (s *CortexStore) AddRelation(ctx context.Context, in AddRelationInput) (*RelationView, error) {
	relType := strings.TrimSpace(in.RelationType)
	if relType == "" {
		return nil, errors.New("relation type must not be empty")
	}
	meta := in.Metadata
	if meta == nil {
		meta = map[string]any{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal relation metadata: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	fromID, fromName, err := resolveEntityIDAndNameTx(ctx, tx, in.From)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("from entity %q: %w", in.From, ErrNotFound)
		}
		return nil, err
	}
	toID, toName, err := resolveEntityIDAndNameTx(ctx, tx, in.To)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("to entity %q: %w", in.To, ErrNotFound)
		}
		return nil, err
	}
	if fromID == toID {
		return nil, errors.New("self-loop relations are not allowed")
	}

	now := NowUTC()
	var existingID string
	targetTypeFold := strings.ToLower(relType)
	rrows, qerr := tx.QueryContext(ctx, `
SELECT id, relation_type FROM relations
WHERE from_entity_id = ? AND to_entity_id = ? AND deleted_at IS NULL`, fromID, toID)
	if qerr != nil {
		return nil, qerr
	}
	for rrows.Next() {
		var rid, rt string
		if serr := rrows.Scan(&rid, &rt); serr != nil {
			_ = rrows.Close()
			return nil, serr
		}
		if strings.ToLower(rt) == targetTypeFold {
			existingID = rid
			break
		}
	}
	if rerr := rrows.Err(); rerr != nil {
		_ = rrows.Close()
		return nil, rerr
	}
	_ = rrows.Close()

	if existingID != "" {
		if _, uerr := tx.ExecContext(ctx, `
UPDATE relations
SET relation_type = ?, metadata = ?, device_id = ?, updated_at = ?
WHERE id = ?`, relType, string(metaJSON), s.deviceID, now, existingID); uerr != nil {
			return nil, fmt.Errorf("update relation: %w", uerr)
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &RelationView{
			ID:             existingID,
			FromEntityID:   fromID,
			FromEntityName: fromName,
			RelationType:   relType,
			ToEntityID:     toID,
			ToEntityName:   toName,
			Metadata:       meta,
			DeviceID:       s.deviceID,
			UpdatedAt:      now,
		}, nil
	}

	id := NewULID()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO relations(id, from_entity_id, relation_type, to_entity_id, metadata, device_id, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, NULL)`,
		id, fromID, relType, toID, string(metaJSON), s.deviceID, now); err != nil {
		return nil, fmt.Errorf("insert relation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &RelationView{
		ID:             id,
		FromEntityID:   fromID,
		FromEntityName: fromName,
		RelationType:   relType,
		ToEntityID:     toID,
		ToEntityName:   toName,
		Metadata:       meta,
		DeviceID:       s.deviceID,
		UpdatedAt:      now,
	}, nil
}

// ListRelations returns active relations joined with canonical entity names,
// optionally filtered by entity (canonical name or alias) and/or relation_type.
func (s *CortexStore) ListRelations(ctx context.Context, entityFilter, typeFilter string) ([]RelationView, error) {
	query := `
SELECT r.id, r.from_entity_id, fe.canonical_name, r.relation_type, r.to_entity_id, te.canonical_name, r.metadata, r.device_id, r.updated_at
FROM relations r
JOIN entities fe ON fe.id = r.from_entity_id AND fe.deleted_at IS NULL
JOIN entities te ON te.id = r.to_entity_id AND te.deleted_at IS NULL
WHERE r.deleted_at IS NULL`
	var args []any

	if ef := strings.TrimSpace(entityFilter); ef != "" {
		detail, err := s.GetEntity(ctx, ef)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, fmt.Errorf("entity %q: %w", ef, ErrNotFound)
			}
			return nil, err
		}
		query += ` AND (r.from_entity_id = ? OR r.to_entity_id = ?)`
		args = append(args, detail.Entity.ID, detail.Entity.ID)
	}
	if tf := strings.TrimSpace(typeFilter); tf != "" {
		query += ` AND LOWER(r.relation_type) = LOWER(?)`
		args = append(args, tf)
	}
	query += ` ORDER BY r.updated_at DESC, r.id DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []RelationView{}
	for rows.Next() {
		var (
			rv      RelationView
			metaRaw string
		)
		if err := rows.Scan(
			&rv.ID, &rv.FromEntityID, &rv.FromEntityName, &rv.RelationType,
			&rv.ToEntityID, &rv.ToEntityName, &metaRaw, &rv.DeviceID, &rv.UpdatedAt,
		); err != nil {
			return nil, err
		}
		rv.Metadata = map[string]any{}
		if metaRaw != "" {
			_ = json.Unmarshal([]byte(metaRaw), &rv.Metadata)
		}
		out = append(out, rv)
	}
	return out, rows.Err()
}

// DeleteRelation soft-deletes (tombstones) a relation by ID.
func (s *CortexStore) DeleteRelation(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}
	now := NowUTC()
	res, err := s.db.ExecContext(ctx, `
UPDATE relations
SET deleted_at = ?, updated_at = ?, device_id = ?
WHERE id = ? AND deleted_at IS NULL`, now, now, s.deviceID, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// AddRule inserts a rule and indexes it into cortex_fts if active and non-internal.
func (s *CortexStore) AddRule(ctx context.Context, in AddRuleInput) (*Rule, error) {
	content := strings.TrimSpace(in.Content)
	if content == "" {
		return nil, errors.New("rule content must not be empty")
	}
	category := strings.TrimSpace(in.Category)
	if category == "" {
		category = "general"
	}
	scope := strings.TrimSpace(in.Scope)
	if scope == "" {
		scope = "global"
	}
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = "user_direct"
	}
	status := strings.TrimSpace(in.Status)
	if status == "" {
		status = "active"
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = truncateTitle(content, 60)
	}
	conf := 1.0
	if in.Confidence != nil {
		conf = *in.Confidence
	}

	now := NowUTC()
	id := NewULID()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if !in.AllowDuplicate && status == "active" && !IsInternalReviewCategory(category) {
		var existing Rule
		qerr := tx.QueryRowContext(ctx, `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at
FROM rules
WHERE deleted_at IS NULL
  AND status = 'active'
  AND category = ?
  AND scope = ?
  AND LOWER(title) = LOWER(?)
  AND content = ?
ORDER BY created_at ASC
LIMIT 1`, category, scope, title, content).Scan(
			&existing.ID, &existing.Category, &existing.Title, &existing.Content, &existing.Scope,
			&existing.Confidence, &existing.Source, &existing.Status, &existing.DeviceID, &existing.CreatedAt, &existing.UpdatedAt,
		)
		if qerr == nil {
			return &existing, nil
		}
		if !errors.Is(qerr, sql.ErrNoRows) {
			return nil, fmt.Errorf("check duplicate rule: %w", qerr)
		}
	}

	if _, err := tx.ExecContext(ctx, `
INSERT INTO rules(id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
		id, category, title, content, scope, conf, source, status, s.deviceID, now, now); err != nil {
		return nil, fmt.Errorf("insert rule: %w", err)
	}
	if err := syncRuleFTSTx(ctx, tx, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &Rule{
		ID:         id,
		Category:   category,
		Title:      title,
		Content:    content,
		Scope:      scope,
		Confidence: conf,
		Source:     source,
		Status:     status,
		DeviceID:   s.deviceID,
		CreatedAt:  now,
		UpdatedAt:  now,
	}, nil
}

// ListRules returns active (non-deleted) rules, excluding internal review categories.
func (s *CortexStore) ListRules(ctx context.Context, scope, status string) ([]Rule, error) {
	query := `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at
FROM rules
WHERE deleted_at IS NULL
  AND category NOT IN ('entity_review', 'refinement_review')`
	var args []any
	if strings.TrimSpace(scope) != "" {
		query += ` AND scope = ?`
		args = append(args, strings.TrimSpace(scope))
	}
	st := strings.TrimSpace(status)
	if st != "" && st != "all" {
		query += ` AND status = ?`
		args = append(args, st)
	}
	query += ` ORDER BY updated_at DESC, id DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Category, &r.Title, &r.Content, &r.Scope, &r.Confidence, &r.Source, &r.Status, &r.DeviceID, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRule soft-deletes a rule by ID or case-insensitive title and removes it from cortex_fts.
func (s *CortexStore) DeleteRule(ctx context.Context, idOrTitle string) error {
	q := strings.TrimSpace(idOrTitle)
	if q == "" {
		return ErrNotFound
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var ruleID string
	err = tx.QueryRowContext(ctx, `SELECT id FROM rules WHERE id = ? AND deleted_at IS NULL LIMIT 1`, q).Scan(&ruleID)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
SELECT id FROM rules
WHERE LOWER(title) = LOWER(?) AND deleted_at IS NULL AND category NOT IN ('entity_review', 'refinement_review')
ORDER BY updated_at DESC
LIMIT 1`, q).Scan(&ruleID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		targetFold := strings.ToLower(q)
		rrows, qerr := tx.QueryContext(ctx, `
SELECT id, title FROM rules
WHERE deleted_at IS NULL AND category NOT IN ('entity_review', 'refinement_review')
ORDER BY updated_at DESC`)
		if qerr != nil {
			return qerr
		}
		for rrows.Next() {
			var rid, rtitle string
			if serr := rrows.Scan(&rid, &rtitle); serr != nil {
				_ = rrows.Close()
				return serr
			}
			if strings.ToLower(rtitle) == targetFold {
				ruleID = rid
				err = nil
				break
			}
		}
		if rerr := rrows.Err(); rerr != nil {
			_ = rrows.Close()
			return rerr
		}
		_ = rrows.Close()
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	now := NowUTC()
	if _, err := tx.ExecContext(ctx, `UPDATE rules SET deleted_at = ?, updated_at = ?, device_id = ? WHERE id = ?`, now, now, s.deviceID, ruleID); err != nil {
		return err
	}
	if err := syncRuleFTSTx(ctx, tx, ruleID); err != nil {
		return err
	}
	return tx.Commit()
}

// Recall searches active entities and rules using exact canonical_name/alias boost (score=1000)
// combined with sanitized FTS5 BM25 matching (AND-first with OR fallback).
func (s *CortexStore) Recall(ctx context.Context, query, recordType string, limit int) ([]RecallResult, error) {
	return s.RecallWithMatch(ctx, query, recordType, limit, "auto")
}

// RecallWithMatch searches active entities and rules using the specified match mode:
// "auto" (AND-first with OR fallback), "all" (strict AND), or "any" (OR).
func (s *CortexStore) RecallWithMatch(ctx context.Context, query, recordType string, limit int, matchMode string) ([]RecallResult, error) {
	if limit <= 0 {
		limit = 5
	}
	rt := strings.TrimSpace(recordType)
	if rt == "" {
		rt = "all"
	}
	if rt != "all" && rt != "entity" && rt != "rule" {
		return nil, fmt.Errorf("invalid recall type %q", rt)
	}
	mode, err := ValidateMatchMode(matchMode)
	if err != nil {
		return nil, err
	}

	type key struct {
		rt string
		id string
	}
	best := make(map[key]RecallResult)
	put := func(r RecallResult) {
		k := key{rt: r.RecordType, id: r.RecordID}
		if prev, ok := best[k]; !ok || r.Score > prev.Score {
			best[k] = r
		}
	}

	trimmed := strings.TrimSpace(query)
	if trimmed != "" && (rt == "all" || rt == "entity") {
		targetFold := strings.ToLower(trimmed)
		rows, err := s.db.QueryContext(ctx, `
SELECT DISTINCT e.id, e.canonical_name, e.type, e.summary, e.attributes, e.source, COALESCE(a.alias, '')
FROM entities e
LEFT JOIN entity_aliases a ON a.entity_id = e.id AND a.deleted_at IS NULL
WHERE e.deleted_at IS NULL`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var (
				id, name, typ, sum, attrRaw, src, alias string
			)
			if err := rows.Scan(&id, &name, &typ, &sum, &attrRaw, &src, &alias); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if strings.ToLower(name) != targetFold && strings.ToLower(alias) != targetFold {
				continue
			}
			attrs := map[string]string{}
			if attrRaw != "" {
				_ = json.Unmarshal([]byte(attrRaw), &attrs)
			}
			put(RecallResult{
				RecordType: "entity",
				RecordID:   id,
				Title:      name,
				Subtitle:   typ,
				Snippet:    sum,
				Score:      1000.0,
				Source:     src,
				Attributes: attrs,
			})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	sqlLimit := limit * 4
	if sqlLimit < 20 {
		sqlLimit = 20
	}
	if sqlLimit > 1000 {
		sqlLimit = 1000
	}
	_, quotedTokens := FilterFTSQueryTokens(query)
	if len(quotedTokens) > 0 {
		runFTS := func(matchExpr string) (int, error) {
			hits := 0
			if rt == "all" || rt == "entity" {
				rows, err := s.db.QueryContext(ctx, `
SELECT e.id, e.canonical_name, e.type, e.summary, e.attributes, e.source, (-bm25(cortex_fts)) AS score
FROM cortex_fts
JOIN entities e ON e.id = cortex_fts.record_id
WHERE cortex_fts MATCH ?
  AND cortex_fts.record_type = 'entity'
  AND e.deleted_at IS NULL
ORDER BY bm25(cortex_fts) ASC
LIMIT ?`, matchExpr, sqlLimit)
				if err != nil {
					return 0, fmt.Errorf("fts entity recall: %w", err)
				}
				for rows.Next() {
					var (
						id, name, typ, sum, attrRaw, src string
						score                            float64
					)
					if err := rows.Scan(&id, &name, &typ, &sum, &attrRaw, &src, &score); err != nil {
						_ = rows.Close()
						return 0, err
					}
					attrs := map[string]string{}
					if attrRaw != "" {
						_ = json.Unmarshal([]byte(attrRaw), &attrs)
					}
					put(RecallResult{
						RecordType: "entity",
						RecordID:   id,
						Title:      name,
						Subtitle:   typ,
						Snippet:    sum,
						Score:      score,
						Source:     src,
						Attributes: attrs,
					})
					hits++
				}
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return 0, err
				}
				_ = rows.Close()
			}

			if rt == "all" || rt == "rule" {
				rows, err := s.db.QueryContext(ctx, `
SELECT r.id, r.title, r.category || '/' || r.scope, r.content, r.source, (-bm25(cortex_fts)) AS score
FROM cortex_fts
JOIN rules r ON r.id = cortex_fts.record_id
WHERE cortex_fts MATCH ?
  AND cortex_fts.record_type = 'rule'
  AND r.deleted_at IS NULL
  AND r.status = 'active'
  AND r.category NOT IN ('entity_review', 'refinement_review')`, matchExpr)
				if err != nil {
					return 0, fmt.Errorf("fts rule recall: %w", err)
				}
				for rows.Next() {
					var (
						id, title, sub, content, src string
						score                        float64
					)
					if err := rows.Scan(&id, &title, &sub, &content, &src, &score); err != nil {
						_ = rows.Close()
						return 0, err
					}
					put(RecallResult{
						RecordType: "rule",
						RecordID:   id,
						Title:      title,
						Subtitle:   sub,
						Snippet:    content,
						Score:      score,
						Source:     src,
					})
					hits++
				}
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return 0, err
				}
				_ = rows.Close()
			}
			return hits, nil
		}

		switch mode {
		case "all":
			if _, err := runFTS(strings.Join(quotedTokens, " AND ")); err != nil {
				return nil, err
			}
		case "any":
			if _, err := runFTS(strings.Join(quotedTokens, " OR ")); err != nil {
				return nil, err
			}
		default: // "auto": AND-first with OR fallback when 0 FTS hits match all tokens.
			hits, err := runFTS(strings.Join(quotedTokens, " AND "))
			if err != nil {
				return nil, err
			}
			if hits == 0 && len(quotedTokens) > 1 {
				if _, err := runFTS(strings.Join(quotedTokens, " OR ")); err != nil {
					return nil, err
				}
			}
		}
	}

	results := make([]RecallResult, 0, len(best))
	for _, r := range best {
		results = append(results, r)
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		if results[i].Title != results[j].Title {
			return results[i].Title < results[j].Title
		}
		return results[i].RecordID < results[j].RecordID
	})
	if len(results) > limit {
		results = results[:limit]
	}
	return results, nil
}

// IndexStats returns compact manifest counts and summaries for cortex index.
func (s *CortexStore) IndexStats(ctx context.Context, staging *StagingStore, vaultPath string) (*IndexStats, error) {
	stats := &IndexStats{
		EntityTypes: make(map[string]int),
		TopRules:    []string{},
		DeviceID:    s.deviceID,
	}

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entities WHERE deleted_at IS NULL`).Scan(&stats.EntitiesActive); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM rules
WHERE deleted_at IS NULL AND status = 'active' AND category NOT IN ('entity_review', 'refinement_review')`).Scan(&stats.RulesActive); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM rules
WHERE deleted_at IS NULL AND status = 'pending_review'`).Scan(&stats.PendingReview); err != nil {
		return nil, err
	}

	typeRows, err := s.db.QueryContext(ctx, `SELECT type, COUNT(*) FROM entities WHERE deleted_at IS NULL GROUP BY type ORDER BY COUNT(*) DESC, type ASC`)
	if err != nil {
		return nil, err
	}
	for typeRows.Next() {
		var t string
		var cnt int
		if err := typeRows.Scan(&t, &cnt); err != nil {
			_ = typeRows.Close()
			return nil, err
		}
		stats.EntityTypes[t] = cnt
	}
	if err := typeRows.Err(); err != nil {
		_ = typeRows.Close()
		return nil, err
	}
	_ = typeRows.Close()

	ruleRows, err := s.db.QueryContext(ctx, `
SELECT title FROM rules
WHERE deleted_at IS NULL AND status = 'active' AND category NOT IN ('entity_review', 'refinement_review')
ORDER BY confidence DESC, updated_at DESC
LIMIT 3`)
	if err != nil {
		return nil, err
	}
	for ruleRows.Next() {
		var title string
		if err := ruleRows.Scan(&title); err != nil {
			_ = ruleRows.Close()
			return nil, err
		}
		stats.TopRules = append(stats.TopRules, title)
	}
	if err := ruleRows.Err(); err != nil {
		_ = ruleRows.Close()
		return nil, err
	}
	_ = ruleRows.Close()

	if v, ok, err := s.GetSyncMeta(ctx, "last_digest_at"); err == nil && ok {
		stats.LastDigestAt = v
	}
	if v, ok, err := s.GetSyncMeta(ctx, "last_pull_at"); err == nil && ok {
		stats.LastPullAt = v
	}

	if staging != nil {
		tot, unproc, err := staging.Stats(ctx)
		if err != nil {
			return nil, err
		}
		stats.StagingTotal = tot
		stats.StagingUnprocessed = unproc
	}

	if vaultPath != "" {
		if _, err := os.Stat(vaultPath); err == nil {
			stats.VaultExists = true
		}
	}

	return stats, nil
}

// RebuildCortexFTS truncates cortex_fts and rebuilds it from active entities and active non-internal rules.
func (s *CortexStore) RebuildCortexFTS(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := rebuildCortexFTSTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func rebuildCortexFTSE(ctx context.Context, tx sqlExecQueryer) error {
	return rebuildCortexFTSTx(ctx, tx)
}

func rebuildCortexFTSTx(ctx context.Context, tx sqlExecQueryer) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM cortex_fts`); err != nil {
		return err
	}

	entRows, err := tx.QueryContext(ctx, `SELECT id FROM entities WHERE deleted_at IS NULL`)
	if err != nil {
		return err
	}
	var entIDs []string
	for entRows.Next() {
		var id string
		if err := entRows.Scan(&id); err != nil {
			_ = entRows.Close()
			return err
		}
		entIDs = append(entIDs, id)
	}
	if err := entRows.Err(); err != nil {
		_ = entRows.Close()
		return err
	}
	_ = entRows.Close()

	for _, id := range entIDs {
		if err := syncEntityFTSTx(ctx, tx, id); err != nil {
			return err
		}
	}

	ruleRows, err := tx.QueryContext(ctx, `
SELECT id FROM rules
WHERE deleted_at IS NULL AND status = 'active' AND category NOT IN ('entity_review', 'refinement_review')`)
	if err != nil {
		return err
	}
	var ruleIDs []string
	for ruleRows.Next() {
		var id string
		if err := ruleRows.Scan(&id); err != nil {
			_ = ruleRows.Close()
			return err
		}
		ruleIDs = append(ruleIDs, id)
	}
	if err := ruleRows.Err(); err != nil {
		_ = ruleRows.Close()
		return err
	}
	_ = ruleRows.Close()

	for _, id := range ruleIDs {
		if err := syncRuleFTSTx(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

func syncEntityFTSTx(ctx context.Context, tx sqlExecQueryer, entityID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM cortex_fts WHERE record_id = ? AND record_type = 'entity'`, entityID); err != nil {
		return err
	}
	var (
		name, typ, sum, attrRaw string
		delAt                   sql.NullString
	)
	err := tx.QueryRowContext(ctx, `
SELECT canonical_name, type, summary, attributes, deleted_at
FROM entities WHERE id = ?`, entityID).Scan(&name, &typ, &sum, &attrRaw, &delAt)
	if errors.Is(err, sql.ErrNoRows) || delAt.Valid {
		return nil
	}
	if err != nil {
		return err
	}

	attrs := map[string]string{}
	if attrRaw != "" {
		_ = json.Unmarshal([]byte(attrRaw), &attrs)
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var attrParts []string
	for _, k := range keys {
		attrParts = append(attrParts, k+"="+attrs[k])
	}
	body := strings.TrimSpace(sum + " " + strings.Join(attrParts, " "))

	aliasRows, err := tx.QueryContext(ctx, `SELECT alias FROM entity_aliases WHERE entity_id = ? AND deleted_at IS NULL ORDER BY alias ASC`, entityID)
	if err != nil {
		return err
	}
	tags := []string{typ}
	for aliasRows.Next() {
		var a string
		if err := aliasRows.Scan(&a); err != nil {
			_ = aliasRows.Close()
			return err
		}
		tags = append(tags, a)
	}
	if err := aliasRows.Err(); err != nil {
		_ = aliasRows.Close()
		return err
	}
	_ = aliasRows.Close()

	_, err = tx.ExecContext(ctx, `
INSERT INTO cortex_fts(record_id, record_type, title, body, tags)
VALUES(?, 'entity', ?, ?, ?)`, entityID, name, body, strings.Join(tags, " "))
	return err
}

func syncRuleFTSTx(ctx context.Context, tx sqlExecQueryer, ruleID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM cortex_fts WHERE record_id = ? AND record_type = 'rule'`, ruleID); err != nil {
		return err
	}
	var (
		cat, title, content, scope, status string
		delAt                              sql.NullString
	)
	err := tx.QueryRowContext(ctx, `
SELECT category, title, content, scope, status, deleted_at
FROM rules WHERE id = ?`, ruleID).Scan(&cat, &title, &content, &scope, &status, &delAt)
	if errors.Is(err, sql.ErrNoRows) || delAt.Valid {
		return nil
	}
	if err != nil {
		return err
	}
	if status != "active" || IsInternalReviewCategory(cat) {
		return nil
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO cortex_fts(record_id, record_type, title, body, tags)
VALUES(?, 'rule', ?, ?, ?)`, ruleID, title, content, cat+" "+scope)
	return err
}

func truncateTitle(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen-3]) + "..."
}

// FindActiveRuleByKey looks up an active (non-deleted) rule matching (category, LOWER(title), scope).
func (s *CortexStore) FindActiveRuleByKey(ctx context.Context, category, title, scope string) (*Rule, error) {
	var r Rule
	err := s.db.QueryRowContext(ctx, `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at
FROM rules
WHERE deleted_at IS NULL
  AND status = 'active'
  AND category = ?
  AND LOWER(title) = LOWER(?)
  AND scope = ?
ORDER BY updated_at DESC
LIMIT 1`, category, strings.TrimSpace(title), strings.TrimSpace(scope)).Scan(
		&r.ID, &r.Category, &r.Title, &r.Content, &r.Scope, &r.Confidence, &r.Source, &r.Status, &r.DeviceID, &r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// FindRuleByIDOrTitle looks up an active non-internal rule by ID or Unicode case-insensitive title.
func (s *CortexStore) FindRuleByIDOrTitle(ctx context.Context, idOrTitle string) (*Rule, error) {
	q := strings.TrimSpace(idOrTitle)
	if q == "" {
		return nil, ErrNotFound
	}
	var r Rule
	err := s.db.QueryRowContext(ctx, `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at
FROM rules
WHERE deleted_at IS NULL
  AND status = 'active'
  AND category NOT IN ('entity_review', 'refinement_review')
  AND id = ?
LIMIT 1`, q).Scan(
		&r.ID, &r.Category, &r.Title, &r.Content, &r.Scope, &r.Confidence, &r.Source, &r.Status, &r.DeviceID, &r.CreatedAt, &r.UpdatedAt,
	)
	if err == nil {
		return &r, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	targetFold := strings.ToLower(q)
	rows, err := s.db.QueryContext(ctx, `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at
FROM rules
WHERE deleted_at IS NULL
  AND status = 'active'
  AND category NOT IN ('entity_review', 'refinement_review')
ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cand Rule
		if serr := rows.Scan(&cand.ID, &cand.Category, &cand.Title, &cand.Content, &cand.Scope, &cand.Confidence, &cand.Source, &cand.Status, &cand.DeviceID, &cand.CreatedAt, &cand.UpdatedAt); serr != nil {
			return nil, serr
		}
		if strings.ToLower(cand.Title) == targetFold {
			return &cand, nil
		}
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, rerr
	}
	return nil, ErrNotFound
}

// GetRuleByID returns any non-deleted rule by ID (including internal review rows).
func (s *CortexStore) GetRuleByID(ctx context.Context, id string) (*Rule, error) {
	var r Rule
	err := s.db.QueryRowContext(ctx, `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at
FROM rules
WHERE id = ? AND deleted_at IS NULL`, strings.TrimSpace(id)).Scan(
		&r.ID, &r.Category, &r.Title, &r.Content, &r.Scope, &r.Confidence, &r.Source, &r.Status, &r.DeviceID, &r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListPendingReview returns all non-deleted pending_review rows including entity_review and refinement_review.
func (s *CortexStore) ListPendingReview(ctx context.Context) ([]Rule, error) {
	return s.listRulesByStatus(ctx, "pending_review")
}

// ListRejectedReview returns all non-deleted rejected rows including entity_review and refinement_review.
func (s *CortexStore) ListRejectedReview(ctx context.Context) ([]Rule, error) {
	return s.listRulesByStatus(ctx, "rejected")
}

func (s *CortexStore) listRulesByStatus(ctx context.Context, status string) ([]Rule, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at
FROM rules
WHERE deleted_at IS NULL AND status = ?
ORDER BY created_at ASC, id ASC`, status)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Category, &r.Title, &r.Content, &r.Scope, &r.Confidence, &r.Source, &r.Status, &r.DeviceID, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReopenRejectedReview moves a rejected review item back to pending_review.
func (s *CortexStore) ReopenRejectedReview(ctx context.Context, id string) (*Rule, error) {
	item, err := s.GetRuleByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if item.Status != "rejected" {
		return nil, fmt.Errorf("item %q is not rejected (status=%s)", id, item.Status)
	}
	return s.UpdateRule(ctx, item.ID, "", "", "", "pending_review", "", nil)
}

// HasRejectedRuleProposal reports whether an identical proposal already exists with status='rejected'.
func (s *CortexStore) HasRejectedRuleProposal(ctx context.Context, category, scope, title, content string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM rules
WHERE deleted_at IS NULL
  AND status = 'rejected'
  AND category = ?
  AND scope = ?
  AND LOWER(title) = LOWER(?)
  AND content = ?`,
		strings.TrimSpace(category), strings.TrimSpace(scope), strings.TrimSpace(title), strings.TrimSpace(content)).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// UpdateRule updates a rule's fields and refreshes cortex_fts transactionally.
func (s *CortexStore) UpdateRule(ctx context.Context, id, title, content, scope, status, source string, confidence *float64) (*Rule, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var cur Rule
	err = tx.QueryRowContext(ctx, `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at
FROM rules WHERE id = ? AND deleted_at IS NULL`, id).Scan(
		&cur.ID, &cur.Category, &cur.Title, &cur.Content, &cur.Scope, &cur.Confidence, &cur.Source, &cur.Status, &cur.DeviceID, &cur.CreatedAt, &cur.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(title) != "" {
		cur.Title = strings.TrimSpace(title)
	}
	if strings.TrimSpace(content) != "" {
		cur.Content = strings.TrimSpace(content)
	}
	if strings.TrimSpace(scope) != "" {
		cur.Scope = strings.TrimSpace(scope)
	}
	if strings.TrimSpace(status) != "" {
		cur.Status = strings.TrimSpace(status)
	}
	if strings.TrimSpace(source) != "" {
		cur.Source = strings.TrimSpace(source)
	}
	if confidence != nil {
		cur.Confidence = *confidence
	}
	cur.UpdatedAt = NowUTC()
	cur.DeviceID = s.deviceID

	if _, err := tx.ExecContext(ctx, `
UPDATE rules
SET title = ?, content = ?, scope = ?, confidence = ?, source = ?, status = ?, device_id = ?, updated_at = ?
WHERE id = ?`,
		cur.Title, cur.Content, cur.Scope, cur.Confidence, cur.Source, cur.Status, cur.DeviceID, cur.UpdatedAt, cur.ID); err != nil {
		return nil, err
	}
	if err := syncRuleFTSTx(ctx, tx, cur.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &cur, nil
}

// SoftDeleteRuleByID soft-deletes any rule (including internal review rows) by exact ID.
func (s *CortexStore) SoftDeleteRuleByID(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := NowUTC()
	res, err := tx.ExecContext(ctx, `
UPDATE rules SET deleted_at = ?, updated_at = ?, device_id = ?
WHERE id = ? AND deleted_at IS NULL`, now, now, s.deviceID, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	if err := syncRuleFTSTx(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// OptimizeFTS optimizes the cortex_fts index.
func (s *CortexStore) OptimizeFTS(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO cortex_fts(cortex_fts) VALUES('optimize')`)
	return err
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func exportSnapshotQ(ctx context.Context, q queryer) (*SyncSnapshotData, error) {
	out := &SyncSnapshotData{
		Entities:  []Entity{},
		Aliases:   []EntityAlias{},
		Relations: []Relation{},
		Rules:     []Rule{},
	}

	entRows, err := q.QueryContext(ctx, `
SELECT id, canonical_name, type, summary, attributes, confidence, source, device_id, created_at, updated_at, deleted_at
FROM entities
ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	for entRows.Next() {
		var (
			e       Entity
			attrRaw string
			delAt   sql.NullString
		)
		if err := entRows.Scan(&e.ID, &e.CanonicalName, &e.Type, &e.Summary, &attrRaw, &e.Confidence, &e.Source, &e.DeviceID, &e.CreatedAt, &e.UpdatedAt, &delAt); err != nil {
			_ = entRows.Close()
			return nil, err
		}
		if delAt.Valid {
			v := delAt.String
			e.DeletedAt = &v
		}
		e.Attributes = map[string]string{}
		if attrRaw != "" {
			_ = json.Unmarshal([]byte(attrRaw), &e.Attributes)
		}
		out.Entities = append(out.Entities, e)
	}
	if err := entRows.Err(); err != nil {
		_ = entRows.Close()
		return nil, err
	}
	_ = entRows.Close()

	aliasRows, err := q.QueryContext(ctx, `
SELECT alias, entity_id, updated_at, device_id, deleted_at
FROM entity_aliases
ORDER BY alias ASC`)
	if err != nil {
		return nil, err
	}
	for aliasRows.Next() {
		var (
			a     EntityAlias
			delAt sql.NullString
		)
		if err := aliasRows.Scan(&a.Alias, &a.EntityID, &a.UpdatedAt, &a.DeviceID, &delAt); err != nil {
			_ = aliasRows.Close()
			return nil, err
		}
		if delAt.Valid {
			v := delAt.String
			a.DeletedAt = &v
		}
		out.Aliases = append(out.Aliases, a)
	}
	if err := aliasRows.Err(); err != nil {
		_ = aliasRows.Close()
		return nil, err
	}
	_ = aliasRows.Close()

	relRows, err := q.QueryContext(ctx, `
SELECT id, from_entity_id, relation_type, to_entity_id, metadata, device_id, updated_at, deleted_at
FROM relations
ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	for relRows.Next() {
		var (
			r       Relation
			metaRaw string
			delAt   sql.NullString
		)
		if err := relRows.Scan(&r.ID, &r.FromEntityID, &r.RelationType, &r.ToEntityID, &metaRaw, &r.DeviceID, &r.UpdatedAt, &delAt); err != nil {
			_ = relRows.Close()
			return nil, err
		}
		if delAt.Valid {
			v := delAt.String
			r.DeletedAt = &v
		}
		r.Metadata = map[string]any{}
		if metaRaw != "" {
			_ = json.Unmarshal([]byte(metaRaw), &r.Metadata)
		}
		out.Relations = append(out.Relations, r)
	}
	if err := relRows.Err(); err != nil {
		_ = relRows.Close()
		return nil, err
	}
	_ = relRows.Close()

	ruleRows, err := q.QueryContext(ctx, `
SELECT id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at, deleted_at
FROM rules
ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	for ruleRows.Next() {
		var (
			r     Rule
			delAt sql.NullString
		)
		if err := ruleRows.Scan(&r.ID, &r.Category, &r.Title, &r.Content, &r.Scope, &r.Confidence, &r.Source, &r.Status, &r.DeviceID, &r.CreatedAt, &r.UpdatedAt, &delAt); err != nil {
			_ = ruleRows.Close()
			return nil, err
		}
		if delAt.Valid {
			v := delAt.String
			r.DeletedAt = &v
		}
		out.Rules = append(out.Rules, r)
	}
	if err := ruleRows.Err(); err != nil {
		_ = ruleRows.Close()
		return nil, err
	}
	_ = ruleRows.Close()

	return out, nil
}

// ExportSnapshot exports all entities, entity_aliases, relations, and rules including tombstones
// from a consistent read-only transaction.
func (s *CortexStore) ExportSnapshot(ctx context.Context) (*SyncSnapshotData, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	return exportSnapshotQ(ctx, tx)
}

// MergeAndApplySnapshot exports local state, executes mergeFn, and applies the merged snapshot
// inside a single write transaction so concurrent local writes cannot be corrupted or reverted.
func (s *CortexStore) MergeAndApplySnapshot(ctx context.Context, mergeFn func(local *SyncSnapshotData) (*MergedSnapshotData, error), metaKey string) error {
	if metaKey == "device_id" {
		return errors.New("refusing to overwrite local device_id via sync_meta")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	local, err := exportSnapshotQ(ctx, conn)
	if err != nil {
		return err
	}
	merged, err := mergeFn(local)
	if err != nil {
		return err
	}
	if merged == nil {
		if metaKey != "" {
			if _, err := conn.ExecContext(ctx, `
INSERT INTO sync_meta(key, value) VALUES(?, ?)
ON CONFLICT(key) DO UPDATE SET value=excluded.value`, metaKey, NowUTC()); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
			return err
		}
		committed = true
		return nil
	}

	if err := applyMergedSnapshotExec(ctx, conn, merged, metaKey); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

// ApplyMergedSnapshot writes a merged snapshot in an FK-safe 5-step transaction
// while preserving PRAGMA foreign_keys=ON and never overwriting local device_id.
func (s *CortexStore) ApplyMergedSnapshot(ctx context.Context, merged *MergedSnapshotData, metaKey string) error {
	if merged == nil {
		return nil
	}
	if metaKey == "device_id" {
		return errors.New("refusing to overwrite local device_id via sync_meta")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := applyMergedSnapshotTx(ctx, tx, merged, metaKey); err != nil {
		return err
	}
	return tx.Commit()
}

type sqlExecQueryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func applyMergedSnapshotExec(ctx context.Context, tx sqlExecQueryer, merged *MergedSnapshotData, metaKey string) error {
	return applyMergedSnapshotCore(ctx, tx, merged, metaKey)
}

func applyMergedSnapshotTx(ctx context.Context, tx *sql.Tx, merged *MergedSnapshotData, metaKey string) error {
	return applyMergedSnapshotCore(ctx, tx, merged, metaKey)
}

func applyMergedSnapshotCore(ctx context.Context, tx sqlExecQueryer, merged *MergedSnapshotData, metaKey string) error {
	remapPrefix := "__remap_" + NewULID() + "_"

	// Step 1: Temporarily rename ALL existing entity rows using a unique per-tx prefix so
	// mutual swaps, cycles, and literal "__remap_*" names cannot collide.
	if _, err := tx.ExecContext(ctx, `UPDATE entities SET canonical_name = ? || id`, remapPrefix); err != nil {
		return fmt.Errorf("step 1 rename entities: %w", err)
	}

	// Step 2: Upsert all winning entities.
	for _, e := range merged.Entities {
		attrs := e.Attributes
		if attrs == nil {
			attrs = map[string]string{}
		}
		attrJSON, err := json.Marshal(attrs)
		if err != nil {
			return err
		}
		var delArg any
		if e.DeletedAt != nil {
			delArg = *e.DeletedAt
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO entities(id, canonical_name, type, summary, attributes, confidence, source, device_id, created_at, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    canonical_name = excluded.canonical_name,
    type = excluded.type,
    summary = excluded.summary,
    attributes = excluded.attributes,
    confidence = excluded.confidence,
    source = excluded.source,
    device_id = excluded.device_id,
    created_at = excluded.created_at,
    updated_at = excluded.updated_at,
    deleted_at = excluded.deleted_at`,
			e.ID, e.CanonicalName, e.Type, e.Summary, string(attrJSON), e.Confidence, e.Source, e.DeviceID, e.CreatedAt, e.UpdatedAt, delArg); err != nil {
			return fmt.Errorf("step 2 upsert entity %s: %w", e.ID, err)
		}
	}

	// Step 3: Upsert remapped aliases and relations, and remove any dangling child rows referencing loser IDs.
	for _, a := range merged.Aliases {
		var delArg any
		if a.DeletedAt != nil {
			delArg = *a.DeletedAt
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO entity_aliases(alias, entity_id, updated_at, device_id, deleted_at)
VALUES(?, ?, ?, ?, ?)
ON CONFLICT(alias) DO UPDATE SET
    entity_id = excluded.entity_id,
    updated_at = excluded.updated_at,
    device_id = excluded.device_id,
    deleted_at = excluded.deleted_at`,
			a.Alias, a.EntityID, a.UpdatedAt, a.DeviceID, delArg); err != nil {
			return fmt.Errorf("step 3 upsert alias %s: %w", a.Alias, err)
		}
	}
	for _, r := range merged.Relations {
		meta := r.Metadata
		if meta == nil {
			meta = map[string]any{}
		}
		metaJSON, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		var delArg any
		if r.DeletedAt != nil {
			delArg = *r.DeletedAt
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO relations(id, from_entity_id, relation_type, to_entity_id, metadata, device_id, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    from_entity_id = excluded.from_entity_id,
    relation_type = excluded.relation_type,
    to_entity_id = excluded.to_entity_id,
    metadata = excluded.metadata,
    device_id = excluded.device_id,
    updated_at = excluded.updated_at,
    deleted_at = excluded.deleted_at`,
			r.ID, r.FromEntityID, r.RelationType, r.ToEntityID, string(metaJSON), r.DeviceID, r.UpdatedAt, delArg); err != nil {
			return fmt.Errorf("step 3 upsert relation %s: %w", r.ID, err)
		}
	}
	for _, loserID := range merged.LoserEntityIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM entity_aliases WHERE entity_id = ?`, loserID); err != nil {
			return fmt.Errorf("step 3 clean aliases for loser %s: %w", loserID, err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM relations WHERE from_entity_id = ? OR to_entity_id = ?`, loserID, loserID); err != nil {
			return fmt.Errorf("step 3 clean relations for loser %s: %w", loserID, err)
		}
	}

	// Step 4: Delete loser entity rows now that zero child rows reference them.
	for _, loserID := range merged.LoserEntityIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM entities WHERE id = ?`, loserID); err != nil {
			return fmt.Errorf("step 4 delete loser %s: %w", loserID, err)
		}
	}

	// Step 5: Upsert merged rules, rebuild cortex_fts, and update sync_meta (never touching device_id).
	for _, r := range merged.Rules {
		var delArg any
		if r.DeletedAt != nil {
			delArg = *r.DeletedAt
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO rules(id, category, title, content, scope, confidence, source, status, device_id, created_at, updated_at, deleted_at)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    category = excluded.category,
    title = excluded.title,
    content = excluded.content,
    scope = excluded.scope,
    confidence = excluded.confidence,
    source = excluded.source,
    status = excluded.status,
    device_id = excluded.device_id,
    created_at = excluded.created_at,
    updated_at = excluded.updated_at,
    deleted_at = excluded.deleted_at`,
			r.ID, r.Category, r.Title, r.Content, r.Scope, r.Confidence, r.Source, r.Status, r.DeviceID, r.CreatedAt, r.UpdatedAt, delArg); err != nil {
			return fmt.Errorf("step 5 upsert rule %s: %w", r.ID, err)
		}
	}

	var orphanedRemap int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM entities WHERE canonical_name LIKE ?`, remapPrefix+"%").Scan(&orphanedRemap); err != nil {
		return fmt.Errorf("step 4 verify remap cleanup: %w", err)
	}
	if orphanedRemap > 0 {
		return fmt.Errorf("step 4 invariant failed: %d entity row(s) remained unmapped", orphanedRemap)
	}

	if err := rebuildCortexFTSE(ctx, tx); err != nil {
		return fmt.Errorf("step 5 rebuild cortex_fts: %w", err)
	}
	if metaKey != "" {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO sync_meta(key, value) VALUES(?, ?)
ON CONFLICT(key) DO UPDATE SET value=excluded.value`, metaKey, NowUTC()); err != nil {
			return fmt.Errorf("step 5 update sync_meta: %w", err)
		}
	}

	return nil
}
