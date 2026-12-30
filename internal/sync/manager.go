package sync

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

// SyncSummary describes the outcome of a Push or Pull operation.
type SyncSummary struct {
	Backend      string `json:"backend"`
	Action       string `json:"action"`
	Entities     int    `json:"entities"`
	Aliases      int    `json:"aliases"`
	Relations    int    `json:"relations"`
	Rules        int    `json:"rules"`
	VaultUpdated bool   `json:"vault_updated"`
	Timestamp    string `json:"timestamp"`
}

// SyncStatusReport combines remote backend status with local sync_meta timestamps.
type SyncStatusReport struct {
	BackendStatus
	DeviceID   string `json:"device_id"`
	LastPushAt string `json:"last_push_at,omitempty"`
	LastPullAt string `json:"last_pull_at,omitempty"`
}

// Manager orchestrates two-tier knowledge + ciphertext vault sync against a SyncBackend.
type Manager struct {
	cfg     *config.Config
	cs      *store.CortexStore
	backend SyncBackend
	passFn  PassphraseProvider
}

func NewManager(cfg *config.Config, cs *store.CortexStore, backend SyncBackend, passFn PassphraseProvider) *Manager {
	return &Manager{
		cfg:     cfg,
		cs:      cs,
		backend: backend,
		passFn:  passFn,
	}
}

func (m *Manager) exportLocalSnapshot(ctx context.Context) (*SyncSnapshot, error) {
	data, err := m.cs.ExportSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return &SyncSnapshot{
		SchemaVersion: SnapshotSchemaVersion,
		ExportedAt:    store.NowUTC(),
		DeviceID:      m.cs.DeviceID(),
		Entities:      data.Entities,
		Aliases:       data.Aliases,
		Relations:     data.Relations,
		Rules:         data.Rules,
	}, nil
}

// Pull fetches remote state, merges cortex.db via FK-safe LWW, and merges vault.enc ciphertext/entries.
func (m *Manager) Pull(ctx context.Context) (*SyncSummary, error) {
	sum, _, err := m.pullState(ctx)
	return sum, err
}

func (m *Manager) pullState(ctx context.Context) (*SyncSummary, *RemoteState, error) {
	remote, err := m.backend.Pull(ctx)
	if err != nil {
		return nil, nil, err
	}

	summary := &SyncSummary{
		Backend:   m.backend.Name(),
		Action:    "pull",
		Timestamp: store.NowUTC(),
	}

	if remote != nil && remote.UpdatedAt != "" {
		metaKey := "last_remote_updated_at_" + m.backend.Name()
		if prev, ok, _ := m.cs.GetSyncMeta(ctx, metaKey); ok && prev != "" {
			if prevNorm, e1 := store.NormalizeTimestamp(prev); e1 == nil {
				if curNorm, e2 := store.NormalizeTimestamp(remote.UpdatedAt); e2 == nil && curNorm < prevNorm {
					return nil, nil, fmt.Errorf("refusing remote rollback: %s manifest updated_at %s is older than previously seen %s", m.backend.Name(), curNorm, prevNorm)
				}
			}
		}
	}

	if remote != nil && remote.Snapshot != nil {
		err = m.cs.MergeAndApplySnapshot(ctx, func(localData *store.SyncSnapshotData) (*store.MergedSnapshotData, error) {
			local := &SyncSnapshot{
				SchemaVersion: SnapshotSchemaVersion,
				ExportedAt:    store.NowUTC(),
				DeviceID:      m.cs.DeviceID(),
				Entities:      localData.Entities,
				Aliases:       localData.Aliases,
				Relations:     localData.Relations,
				Rules:         localData.Rules,
			}
			merged := MergeSnapshots(local, remote.Snapshot)
			summary.Entities = len(merged.Entities)
			summary.Aliases = len(merged.Aliases)
			summary.Relations = len(merged.Relations)
			summary.Rules = len(merged.Rules)
			return merged, nil
		}, "last_pull_at")
		if err != nil {
			return nil, nil, err
		}
	} else {
		_ = m.cs.SetSyncMeta(ctx, "last_pull_at", summary.Timestamp)
	}
	if remote != nil && remote.UpdatedAt != "" {
		metaKey := "last_remote_updated_at_" + m.backend.Name()
		prev, ok, _ := m.cs.GetSyncMeta(ctx, metaKey)
		shouldAdvance := true
		if ok && prev != "" {
			if prevNorm, e1 := store.NormalizeTimestamp(prev); e1 == nil {
				if curNorm, e2 := store.NormalizeTimestamp(remote.UpdatedAt); e2 == nil {
					if curNorm <= prevNorm {
						shouldAdvance = false
					}
				}
			}
		}
		if shouldAdvance {
			_ = m.cs.SetSyncMeta(ctx, metaKey, remote.UpdatedAt)
		}
	}

	if remote != nil && len(remote.VaultBytes) > 0 {
		vaultPath := filepath.Join(m.cfg.Core.DataDir, "vault.enc")
		updated, err := MergeVaultFiles(vaultPath, remote.VaultBytes, m.passFn)
		if err != nil {
			return nil, nil, fmt.Errorf("merge vault.enc: %w", err)
		}
		summary.VaultUpdated = updated
	}

	return summary, remote, nil
}

// Push pulls and LWW-merges any existing remote state first to prevent clobbering concurrent remote edits,
// then pushes the merged cortex.db snapshot and vault.enc ciphertext using optimistic locking when supported.
func (m *Manager) Push(ctx context.Context) (*SyncSummary, error) {
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		_, remoteState, err := m.pullState(ctx)
		if err != nil {
			return nil, fmt.Errorf("pre-push pull: %w", err)
		}

		snap, err := m.exportLocalSnapshot(ctx)
		if err != nil {
			return nil, err
		}

		var vaultBytes []byte
		vaultPath := filepath.Join(m.cfg.Core.DataDir, "vault.enc")
		if b, err := os.ReadFile(vaultPath); err == nil {
			vaultBytes = b
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read local vault.enc: %w", err)
		}

		if opt, ok := m.backend.(OptimisticSyncBackend); ok {
			err = opt.ConditionalPush(ctx, snap, vaultBytes, remoteState)
		} else {
			err = m.backend.Push(ctx, snap, vaultBytes)
		}
		if errors.Is(err, ErrSyncConflict) && attempt+1 < maxAttempts {
			backoff := time.Duration(50*(1<<attempt)) * time.Millisecond
			backoff += time.Duration(rand.IntN(50)) * time.Millisecond
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		if err != nil {
			return nil, err
		}

		now := store.NowUTC()
		if err := m.cs.SetSyncMeta(ctx, "last_push_at", now); err != nil {
			return nil, err
		}

		return &SyncSummary{
			Backend:   m.backend.Name(),
			Action:    "push",
			Entities:  len(snap.Entities),
			Aliases:   len(snap.Aliases),
			Relations: len(snap.Relations),
			Rules:     len(snap.Rules),
			Timestamp: now,
		}, nil
	}
	return nil, ErrSyncConflict
}

// Status reports remote reachability and local sync_meta timestamps.
func (m *Manager) Status(ctx context.Context) (*SyncStatusReport, error) {
	st, err := m.backend.Status(ctx)
	report := &SyncStatusReport{
		DeviceID: m.cs.DeviceID(),
	}
	if st != nil {
		report.BackendStatus = *st
	} else {
		report.Backend = m.backend.Name()
	}
	if v, ok, _ := m.cs.GetSyncMeta(ctx, "last_push_at"); ok {
		report.LastPushAt = v
	}
	if v, ok, _ := m.cs.GetSyncMeta(ctx, "last_pull_at"); ok {
		report.LastPullAt = v
	}
	return report, err
}
