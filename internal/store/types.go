package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/oklog/ulid/v2"
)

// TimestampFormat is fixed-width UTC RFC3339 with 6 fractional digits so
// SQLite TEXT lexicographical ordering matches chronological ordering.
const TimestampFormat = "2006-01-02T15:04:05.000000Z"

var (
	// ErrNotFound is returned when a requested entity, rule, or chunk does not exist.
	ErrNotFound = errors.New("not found")

	ulidMu      sync.Mutex
	ulidEntropy = ulid.Monotonic(rand.Reader, 0)
)

// NowUTC returns the current UTC timestamp formatted with TimestampFormat.
func NowUTC() string {
	return time.Now().UTC().Format(TimestampFormat)
}

// NormalizeTimestamp parses RFC3339 / RFC3339Nano / TimestampFormat strings and returns
// a fixed-width UTC TimestampFormat string.
func NormalizeTimestamp(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty timestamp")
	}
	for _, layout := range []string{TimestampFormat, time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(TimestampFormat), nil
		}
	}
	return "", fmt.Errorf("invalid timestamp %q", s)
}

// NewULID generates a monotonic, collision-free ULID string.
func NewULID() string {
	ulidMu.Lock()
	defer ulidMu.Unlock()
	return ulid.MustNew(ulid.Timestamp(time.Now().UTC()), ulidEntropy).String()
}

// EnsureDataDir ensures dataDir exists with 0700 permissions.
func EnsureDataDir(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("data_dir must not be empty")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create data_dir %q: %w", dataDir, err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		return fmt.Errorf("chmod data_dir %q: %w", dataDir, err)
	}
	return nil
}

// EnsureDeviceID reads <dataDir>/device_id or creates it with 0600 permissions.
func EnsureDeviceID(dataDir string) (string, error) {
	if err := EnsureDataDir(dataDir); err != nil {
		return "", err
	}
	path := filepath.Join(dataDir, "device_id")
	if raw, err := os.ReadFile(path); err == nil {
		id := strings.TrimSpace(string(raw))
		if id != "" {
			_ = os.Chmod(path, 0o600)
			return id, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read device_id %q: %w", path, err)
	}

	id := NewULID()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(id+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write device_id %q: %w", tmp, err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("chmod device_id %q: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("rename device_id %q: %w", path, err)
	}
	return id, nil
}

func sqliteDSN(dbPath string) (string, error) {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return "", fmt.Errorf("abs path %q: %w", dbPath, err)
	}
	return fmt.Sprintf(
		"file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)",
		abs,
	), nil
}

// ContentHash computes the deterministic SHA-256 hex hash for a staging chunk.
func ContentHash(role, toolName, content string) string {
	sum := sha256.Sum256([]byte(role + "\x00" + toolName + "\x00" + strings.TrimSpace(content)))
	return hex.EncodeToString(sum[:])
}

// SanitizeFTSTokens splits a user query into safe FTS5 tokens containing at least one
// Unicode letter or digit, escaping any embedded quotes.
func SanitizeFTSTokens(query string) (rawTokens []string, quotedTokens []string) {
	for _, field := range strings.Fields(query) {
		hasAlphaNum := false
		for _, r := range field {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				hasAlphaNum = true
				break
			}
		}
		if !hasAlphaNum {
			continue
		}
		rawTokens = append(rawTokens, field)
		escaped := strings.ReplaceAll(field, `"`, `""`)
		quotedTokens = append(quotedTokens, `"`+escaped+`"`)
	}
	return rawTokens, quotedTokens
}

// ValidateMatchMode validates and normalizes FTS match mode ("auto", "all", "any").
func ValidateMatchMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return "auto", nil
	}
	switch m {
	case "auto", "all", "any":
		return m, nil
	default:
		return "", fmt.Errorf("invalid match mode %q (expected auto|all|any)", mode)
	}
}

// FilterFTSQueryTokens sanitizes a query into FTS5 tokens and drops pure boolean
// filler words (and, or, not) so queries like "NOT AND OR" do not match prose words.
func FilterFTSQueryTokens(query string) (rawTokens []string, quotedTokens []string) {
	raw, quoted := SanitizeFTSTokens(query)
	for i, tok := range raw {
		switch strings.ToLower(strings.Trim(tok, `"'()[]{}.,;:!?`)) {
		case "and", "or", "not":
			continue
		}
		rawTokens = append(rawTokens, tok)
		quotedTokens = append(quotedTokens, quoted[i])
	}
	return rawTokens, quotedTokens
}

// IsInternalReviewCategory reports whether a rule category belongs to internal review queues
// rather than active user-visible rules.
func IsInternalReviewCategory(category string) bool {
	return category == "entity_review" || category == "refinement_review"
}

type Entity struct {
	ID            string            `json:"id"`
	CanonicalName string            `json:"canonical_name"`
	Type          string            `json:"type"`
	Summary       string            `json:"summary"`
	Attributes    map[string]string `json:"attributes"`
	Confidence    float64           `json:"confidence"`
	Source        string            `json:"source"`
	DeviceID      string            `json:"device_id"`
	CreatedAt     string            `json:"created_at"`
	UpdatedAt     string            `json:"updated_at"`
	DeletedAt     *string           `json:"deleted_at,omitempty"`
}

type EntityAlias struct {
	Alias     string  `json:"alias"`
	EntityID  string  `json:"entity_id"`
	UpdatedAt string  `json:"updated_at"`
	DeviceID  string  `json:"device_id"`
	DeletedAt *string `json:"deleted_at,omitempty"`
}

type Relation struct {
	ID           string         `json:"id"`
	FromEntityID string         `json:"from_entity_id"`
	RelationType string         `json:"relation_type"`
	ToEntityID   string         `json:"to_entity_id"`
	Metadata     map[string]any `json:"metadata"`
	DeviceID     string         `json:"device_id"`
	UpdatedAt    string         `json:"updated_at"`
	DeletedAt    *string        `json:"deleted_at,omitempty"`
}

// AddRelationInput configures creating or updating a directed relation edge.
type AddRelationInput struct {
	From         string
	RelationType string
	To           string
	Metadata     map[string]any
}

// RelationView enriches a Relation with resolved canonical entity names for display.
type RelationView struct {
	ID             string         `json:"id"`
	FromEntityID   string         `json:"from_entity_id"`
	FromEntityName string         `json:"from_entity_name"`
	RelationType   string         `json:"relation_type"`
	ToEntityID     string         `json:"to_entity_id"`
	ToEntityName   string         `json:"to_entity_name"`
	Metadata       map[string]any `json:"metadata"`
	DeviceID       string         `json:"device_id"`
	UpdatedAt      string         `json:"updated_at"`
}

type EntityDetail struct {
	Entity    Entity     `json:"entity"`
	Aliases   []string   `json:"aliases"`
	Relations []Relation `json:"relations"`
}

type SetEntityInput struct {
	CanonicalName   string
	Type            string
	Summary         *string
	Attributes      map[string]string
	UnsetAttributes []string
	Aliases         []string
	RemoveAliases   []string
	ForceAliases    bool
	Confidence      *float64
	Source          string
}

type Rule struct {
	ID         string  `json:"id"`
	Category   string  `json:"category"`
	Title      string  `json:"title"`
	Content    string  `json:"content"`
	Scope      string  `json:"scope"`
	Confidence float64 `json:"confidence"`
	Source     string  `json:"source"`
	Status     string  `json:"status"`
	DeviceID   string  `json:"device_id"`
	CreatedAt  string  `json:"created_at"`
	UpdatedAt  string  `json:"updated_at"`
	DeletedAt  *string `json:"deleted_at,omitempty"`
}

type AddRuleInput struct {
	Category       string
	Title          string
	Content        string
	Scope          string
	Confidence     *float64
	Source         string
	Status         string
	AllowDuplicate bool
}

type RecallResult struct {
	RecordType string            `json:"record_type"`
	RecordID   string            `json:"record_id"`
	Title      string            `json:"title"`
	Subtitle   string            `json:"subtitle"`
	Snippet    string            `json:"snippet"`
	Score      float64           `json:"score"`
	Source     string            `json:"source"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

type IndexStats struct {
	EntitiesActive     int            `json:"entities_active"`
	RulesActive        int            `json:"rules_active"`
	PendingReview      int            `json:"pending_review"`
	EntityTypes        map[string]int `json:"entity_types"`
	TopRules           []string       `json:"top_rules"`
	StagingTotal       int            `json:"staging_total"`
	StagingUnprocessed int            `json:"staging_unprocessed"`
	VaultExists        bool           `json:"vault_exists"`
	VaultEntries       *int           `json:"vault_entries,omitempty"`
	LastDigestAt       string         `json:"last_digest_at,omitempty"`
	LastPullAt         string         `json:"last_pull_at,omitempty"`
	DeviceID           string         `json:"device_id"`
}

type Session struct {
	ID        string `json:"id"`
	Harness   string `json:"harness"`
	Workspace string `json:"workspace"`
	StartedAt string `json:"started_at"`
	UpdatedAt string `json:"updated_at"`
}

type Chunk struct {
	ID          string `json:"id"`
	SessionID   string `json:"session_id"`
	TurnIndex   int    `json:"turn_index"`
	Role        string `json:"role"`
	Content     string `json:"content"`
	ToolName    string `json:"tool_name"`
	ExitCode    *int   `json:"exit_code"`
	ContentHash string `json:"content_hash"`
	Processed   int    `json:"processed"`
	CreatedAt   string `json:"created_at"`
}

type ChunkInput struct {
	TurnIndex int
	Role      string
	Content   string
	ToolName  string
	ExitCode  *int
}

type LogSearchResult struct {
	ChunkID   string `json:"chunk_id"`
	SessionID string `json:"session_id"`
	Harness   string `json:"harness"`
	TurnIndex int    `json:"turn_index"`
	Role      string `json:"role"`
	ExitCode  *int   `json:"exit_code"`
	CreatedAt string `json:"created_at"`
	Snippet   string `json:"snippet"`
}

// SyncSnapshotData holds all cortex.db rows (including soft-deleted tombstones) for LWW sync.
type SyncSnapshotData struct {
	Entities  []Entity      `json:"entities"`
	Aliases   []EntityAlias `json:"entity_aliases"`
	Relations []Relation    `json:"relations"`
	Rules     []Rule        `json:"rules"`
}

// MergedSnapshotData holds the LWW-merged rows and colliding loser entity IDs to clean up safely.
type MergedSnapshotData struct {
	Entities       []Entity
	Aliases        []EntityAlias
	Relations      []Relation
	Rules          []Rule
	LoserEntityIDs []string
}
