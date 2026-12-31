package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
)

const (
	SnapshotSchemaVersion = 1
	maxRemoteBlobBytes    = 32 * 1024 * 1024
)

// ErrSyncConflict indicates the remote manifest changed between pre-push Pull and Push.
var ErrSyncConflict = errors.New("sync conflict: remote state changed concurrently")

// SyncSnapshot is the portable knowledge snapshot exchanged with remote backends.
type SyncSnapshot struct {
	SchemaVersion int                 `json:"schema_version"`
	ExportedAt    string              `json:"exported_at"`
	DeviceID      string              `json:"device_id"`
	Entities      []store.Entity      `json:"entities"`
	Aliases       []store.EntityAlias `json:"entity_aliases"`
	Relations     []store.Relation    `json:"relations"`
	Rules         []store.Rule        `json:"rules"`
}

// RemoteState represents pulled remote knowledge snapshot and ciphertext vault bytes.
type RemoteState struct {
	Snapshot     *SyncSnapshot
	VaultBytes   []byte
	VaultHash    string
	UpdatedAt    string
	ETag         string
	ManifestJSON string
}

// BackendStatus describes remote sync connectivity and state.
type BackendStatus struct {
	Backend   string `json:"backend"`
	Reachable bool   `json:"reachable"`
	HasRemote bool   `json:"has_remote"`
	UpdatedAt string `json:"updated_at,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Manifest tracks metadata about the last pushed remote snapshot and vault blob.
type Manifest struct {
	SchemaVersion  int    `json:"schema_version"`
	DeviceID       string `json:"device_id"`
	UpdatedAt      string `json:"updated_at"`
	Encrypted      bool   `json:"encrypted"`
	SnapshotKey    string `json:"snapshot_key,omitempty"`
	SnapshotSHA256 string `json:"snapshot_sha256,omitempty"`
	VaultKey       string `json:"vault_key,omitempty"`
	VaultSHA256    string `json:"vault_sha256,omitempty"`
}

// PassphraseProvider supplies the shared passphrase for remote DB encryption and vault LWW merge.
type PassphraseProvider func() ([]byte, error)

// SyncBackend defines the pluggable remote persistence contract (local, ssh, s3, turso).
type SyncBackend interface {
	Name() string
	Push(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte) error
	Pull(ctx context.Context) (*RemoteState, error)
	Status(ctx context.Context) (*BackendStatus, error)
}

// OptimisticSyncBackend is implemented by backends supporting compare-and-swap Push.
type OptimisticSyncBackend interface {
	ConditionalPush(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, expected *RemoteState) error
}

// NewBackend constructs the configured SyncBackend.
func NewBackend(cfg config.SyncConfig, passFn PassphraseProvider) (SyncBackend, error) {
	switch cfg.Backend {
	case "local":
		return NewLocalBackend(cfg, passFn), nil
	case "ssh":
		return NewSSHBackend(cfg, passFn), nil
	case "s3":
		return NewS3Backend(cfg, passFn), nil
	case "turso":
		return NewTursoBackend(cfg, passFn), nil
	case "none":
		return nil, errors.New("sync.backend is set to \"none\"")
	default:
		return nil, fmt.Errorf("unsupported sync.backend %q", cfg.Backend)
	}
}

func encodeSnapshot(snap *SyncSnapshot, encrypt bool, passFn PassphraseProvider) ([]byte, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("marshal snapshot: %w", err)
	}
	if !encrypt {
		return raw, nil
	}
	defer clear(raw)
	if passFn == nil {
		return nil, errors.New("encrypt_remote_db enabled but no passphrase provider available")
	}
	pw, err := passFn()
	if err != nil {
		return nil, fmt.Errorf("resolve passphrase for remote encryption: %w", err)
	}
	defer clear(pw)
	return vault.EnvelopeEncrypt(raw, pw)
}

func decodeSnapshot(blob []byte, requireEncrypted bool, passFn PassphraseProvider) (*SyncSnapshot, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	raw := blob
	isEncrypted := bytes.HasPrefix(blob, []byte(vault.MagicHeader))
	if requireEncrypted && !isEncrypted {
		return nil, errors.New("refusing unencrypted remote snapshot payload: sync.encrypt_remote_db is enabled but payload lacks CRTXV1 envelope")
	}
	if isEncrypted {
		if passFn == nil {
			return nil, errors.New("remote snapshot is encrypted but no passphrase provider available")
		}
		pw, err := passFn()
		if err != nil {
			return nil, fmt.Errorf("resolve passphrase to decrypt remote snapshot: %w", err)
		}
		defer clear(pw)
		dec, err := vault.EnvelopeDecrypt(blob, pw)
		if err != nil {
			if errors.Is(err, vault.ErrDecryptFailed) {
				return nil, fmt.Errorf("%w: decrypt remote snapshot: %w", vault.ErrAuthDenied, err)
			}
			return nil, fmt.Errorf("decrypt remote snapshot: %w", err)
		}
		defer clear(dec)
		raw = dec
	}
	var snap SyncSnapshot
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("decode remote snapshot: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("decode remote snapshot: unexpected trailing data")
	}
	if snap.SchemaVersion <= 0 || snap.SchemaVersion > SnapshotSchemaVersion {
		return nil, fmt.Errorf("unsupported remote snapshot schema_version %d (supported: 1..%d; upgrade cortex)", snap.SchemaVersion, SnapshotSchemaVersion)
	}
	return &snap, nil
}
