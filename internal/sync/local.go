package sync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

// LocalBackend implements SyncBackend and OptimisticSyncBackend against a local
// directory using the exact same on-disk layout (manifest.json, blobs/,
// .cortex-sync.lock) as SSHBackend. This lets an SSH sync host server push and
// pull directly without loopback SSH while interoperating with remote SSH PCs.
type LocalBackend struct {
	cfg    config.SyncConfig
	passFn PassphraseProvider
}

func NewLocalBackend(cfg config.SyncConfig, passFn PassphraseProvider) *LocalBackend {
	return &LocalBackend{cfg: cfg, passFn: passFn}
}

func (b *LocalBackend) Name() string { return "local" }

func (b *LocalBackend) resolveDir() (string, error) {
	raw := strings.TrimSpace(b.cfg.LocalDir)
	if raw == "" {
		return "", errors.New("sync.local_dir is not configured")
	}
	expanded, err := config.ExpandPath(raw)
	if err != nil {
		return "", fmt.Errorf("sync.local_dir: %w", err)
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", fmt.Errorf("resolve sync.local_dir %q: %w", expanded, err)
	}
	return filepath.Clean(abs), nil
}

func (b *LocalBackend) snapshotFilename() string {
	if b.cfg.EncryptRemoteDB {
		return "cortex-snapshot.enc"
	}
	return "cortex-snapshot.json"
}

func (b *LocalBackend) Push(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte) error {
	return b.pushConditional(ctx, snapshot, vaultBytes, nil, false)
}

func (b *LocalBackend) ConditionalPush(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, expected *RemoteState) error {
	return b.pushConditional(ctx, snapshot, vaultBytes, expected, true)
}

func (b *LocalBackend) pushConditional(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, expected *RemoteState, checkExpected bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rootDir, err := b.resolveDir()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return fmt.Errorf("local sync mkdir %q: %w", rootDir, err)
	}
	if err := os.Chmod(rootDir, 0o700); err != nil {
		return fmt.Errorf("local sync chmod %q: %w", rootDir, err)
	}
	blobsDir := filepath.Join(rootDir, "blobs")
	if err := os.MkdirAll(blobsDir, 0o700); err != nil {
		return fmt.Errorf("local sync mkdir %q: %w", blobsDir, err)
	}
	if err := os.Chmod(blobsDir, 0o700); err != nil {
		return fmt.Errorf("local sync chmod %q: %w", blobsDir, err)
	}

	releaseLock, err := acquireLocalLock(filepath.Join(rootDir, ".cortex-sync.lock"))
	if err != nil {
		return err
	}
	defer releaseLock()

	curBytes, rerr := localReadOptional(rootDir, "manifest.json")
	if rerr != nil {
		return rerr
	}
	var curManifest Manifest
	hasCurManifest := false
	if len(curBytes) > 0 {
		if jerr := json.Unmarshal(curBytes, &curManifest); jerr != nil {
			return fmt.Errorf("local corrupt remote manifest.json: %w", jerr)
		}
		hasCurManifest = true
	}

	if hasCurManifest && curManifest.Encrypted && !b.cfg.EncryptRemoteDB {
		return errors.New("refusing plaintext downgrade: remote manifest is encrypted while local sync.encrypt_remote_db is false")
	}

	if checkExpected {
		expectedUpdated := ""
		if expected != nil {
			expectedUpdated = expected.UpdatedAt
		}
		if hasCurManifest {
			if curManifest.UpdatedAt != expectedUpdated {
				return ErrSyncConflict
			}
		} else if expectedUpdated != "" {
			return ErrSyncConflict
		}
	}

	snapBlob, err := encodeSnapshot(snapshot, b.cfg.EncryptRemoteDB, b.passFn)
	if err != nil {
		return err
	}
	snapHash := SHA256Hex(snapBlob)
	snapExt := ".json"
	if b.cfg.EncryptRemoteDB {
		snapExt = ".enc"
	}
	snapKey := "blobs/snapshot-" + snapHash + snapExt
	snapPath, err := localSafePath(rootDir, snapKey)
	if err != nil {
		return err
	}
	if err := localWriteAtomic(snapPath, snapBlob); err != nil {
		return err
	}

	manifest := Manifest{
		SchemaVersion:  SnapshotSchemaVersion,
		DeviceID:       snapshot.DeviceID,
		UpdatedAt:      store.NowUTC(),
		Encrypted:      b.cfg.EncryptRemoteDB,
		SnapshotKey:    snapKey,
		SnapshotSHA256: snapHash,
	}
	if len(vaultBytes) > 0 {
		vaultHash := SHA256Hex(vaultBytes)
		vaultKey := "blobs/vault-" + vaultHash + ".enc"
		vaultPath, err := localSafePath(rootDir, vaultKey)
		if err != nil {
			return err
		}
		if err := localWriteAtomic(vaultPath, vaultBytes); err != nil {
			return err
		}
		manifest.VaultKey = vaultKey
		manifest.VaultSHA256 = vaultHash
	}

	mBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	manifestPath, err := localSafePath(rootDir, "manifest.json")
	if err != nil {
		return err
	}
	return localWriteAtomic(manifestPath, mBytes)
}

func acquireLocalLock(lockPath string) (func(), error) {
	token := store.NewULID()
	createLock := func() error {
		f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, werr := f.Write([]byte(token))
		serr := f.Sync()
		cerr := f.Close()
		if werr != nil {
			_ = os.Remove(lockPath)
			return werr
		}
		if serr != nil {
			_ = os.Remove(lockPath)
			return serr
		}
		if cerr != nil {
			_ = os.Remove(lockPath)
			return cerr
		}
		return nil
	}

	err := createLock()
	if err != nil {
		if info, serr := os.Stat(lockPath); serr == nil {
			if time.Since(info.ModTime()) > 2*time.Minute {
				stalePath := lockPath + ".stale-" + store.NewULID()
				if rerr := os.Rename(lockPath, stalePath); rerr == nil {
					_ = os.Remove(stalePath)
					err = createLock()
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%w: lock busy at %s", ErrSyncConflict, lockPath)
		}
	}
	return func() {
		if cur, rerr := os.ReadFile(lockPath); rerr == nil && strings.TrimSpace(string(cur)) == token {
			_ = os.Remove(lockPath)
		}
	}, nil
}

func (b *LocalBackend) Pull(ctx context.Context) (*RemoteState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rootDir, err := b.resolveDir()
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &RemoteState{}, nil
		}
		return nil, fmt.Errorf("local sync stat %q: %w", rootDir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("sync.local_dir %q is not a directory", rootDir)
	}

	state := &RemoteState{}
	var (
		manifest    Manifest
		hasManifest bool
	)

	if mBytes, err := localReadOptional(rootDir, "manifest.json"); err != nil {
		return nil, err
	} else if len(mBytes) > 0 {
		if err := json.Unmarshal(mBytes, &manifest); err != nil {
			return nil, fmt.Errorf("local decode manifest: %w", err)
		}
		hasManifest = true
		state.UpdatedAt = manifest.UpdatedAt
	}

	if b.cfg.EncryptRemoteDB && hasManifest && !manifest.Encrypted {
		return nil, errors.New("refusing unencrypted remote snapshot: sync.encrypt_remote_db is enabled but manifest.encrypted is false")
	}

	foundSnap := false
	if hasManifest && strings.TrimSpace(manifest.SnapshotKey) != "" {
		snapKey := strings.TrimSpace(manifest.SnapshotKey)
		if err := validateSafeObjectKey(snapKey); err != nil {
			return nil, fmt.Errorf("local manifest snapshot_key: %w", err)
		}
		if b.cfg.EncryptRemoteDB && strings.HasSuffix(snapKey, ".json") {
			return nil, errors.New("refusing plaintext downgrade: sync.encrypt_remote_db is enabled but manifest snapshot_key points to .json")
		}
		blob, err := localReadOptional(rootDir, snapKey)
		if err != nil {
			return nil, err
		}
		if len(blob) == 0 {
			return nil, fmt.Errorf("local missing snapshot blob %q", snapKey)
		}
		if b.cfg.EncryptRemoteDB && strings.TrimSpace(manifest.SnapshotSHA256) == "" {
			return nil, errors.New("refusing remote snapshot: sync.encrypt_remote_db is enabled but manifest snapshot_sha256 is empty")
		}
		if strings.TrimSpace(manifest.SnapshotSHA256) != "" {
			if got := SHA256Hex(blob); got != manifest.SnapshotSHA256 {
				return nil, fmt.Errorf("local snapshot SHA-256 mismatch: got %s, manifest expects %s", got, manifest.SnapshotSHA256)
			}
		}
		snap, err := decodeSnapshot(blob, b.cfg.EncryptRemoteDB, b.passFn)
		if err != nil {
			return nil, err
		}
		state.Snapshot = snap
		foundSnap = true
	} else {
		names := []string{b.snapshotFilename()}
		if !b.cfg.EncryptRemoteDB {
			names = append(names, "cortex-snapshot.enc")
		}
		for _, n := range names {
			blob, err := localReadOptional(rootDir, n)
			if err != nil {
				return nil, err
			}
			if len(blob) > 0 {
				if b.cfg.EncryptRemoteDB {
					if !hasManifest {
						return nil, errors.New("refusing remote snapshot: sync.encrypt_remote_db is enabled but manifest.json is missing")
					}
					if strings.TrimSpace(manifest.SnapshotSHA256) == "" {
						return nil, errors.New("refusing remote snapshot: sync.encrypt_remote_db is enabled but manifest snapshot_sha256 is empty")
					}
				}
				if hasManifest && strings.TrimSpace(manifest.SnapshotSHA256) != "" {
					if got := SHA256Hex(blob); got != manifest.SnapshotSHA256 {
						return nil, fmt.Errorf("local snapshot SHA-256 mismatch: got %s, manifest expects %s", got, manifest.SnapshotSHA256)
					}
				}
				snap, err := decodeSnapshot(blob, b.cfg.EncryptRemoteDB, b.passFn)
				if err != nil {
					return nil, err
				}
				state.Snapshot = snap
				foundSnap = true
				break
			}
		}
	}
	if b.cfg.EncryptRemoteDB && !foundSnap {
		plainBlob, err := localReadOptional(rootDir, "cortex-snapshot.json")
		if err != nil {
			return nil, err
		}
		if len(plainBlob) > 0 {
			return nil, errors.New("refusing plaintext downgrade: sync.encrypt_remote_db is enabled but only cortex-snapshot.json exists remotely")
		}
	}

	vaultKey := "vault.enc"
	requireVaultKey := false
	if hasManifest && strings.TrimSpace(manifest.VaultKey) != "" {
		vaultKey = strings.TrimSpace(manifest.VaultKey)
		if err := validateSafeObjectKey(vaultKey); err != nil {
			return nil, fmt.Errorf("local manifest vault_key: %w", err)
		}
		requireVaultKey = true
	}
	vaultBlob, err := localReadOptional(rootDir, vaultKey)
	if err != nil {
		return nil, err
	}
	if requireVaultKey && len(vaultBlob) == 0 {
		return nil, fmt.Errorf("local missing vault blob %q", vaultKey)
	}
	if len(vaultBlob) > 0 {
		if b.cfg.EncryptRemoteDB {
			if !hasManifest {
				return nil, errors.New("refusing remote vault.enc: sync.encrypt_remote_db is enabled but manifest.json is missing")
			}
			if strings.TrimSpace(manifest.VaultSHA256) == "" {
				return nil, errors.New("refusing remote vault.enc: sync.encrypt_remote_db is enabled but manifest vault_sha256 is empty")
			}
		}
		actualHash := SHA256Hex(vaultBlob)
		if hasManifest && strings.TrimSpace(manifest.VaultSHA256) != "" && actualHash != manifest.VaultSHA256 {
			return nil, fmt.Errorf("local vault.enc SHA-256 mismatch: got %s, manifest expects %s", actualHash, manifest.VaultSHA256)
		}
		state.VaultBytes = vaultBlob
		state.VaultHash = actualHash
	}
	return state, nil
}

func (b *LocalBackend) Status(ctx context.Context) (*BackendStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rootDir, err := b.resolveDir()
	if err != nil {
		return &BackendStatus{Backend: "local", Reachable: false, Detail: err.Error()}, err
	}

	info, err := os.Stat(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &BackendStatus{Backend: "local", Reachable: true, HasRemote: false, Detail: rootDir}, nil
		}
		return &BackendStatus{Backend: "local", Reachable: false, Detail: err.Error()}, err
	}
	if !info.IsDir() {
		err := fmt.Errorf("sync.local_dir %q is not a directory", rootDir)
		return &BackendStatus{Backend: "local", Reachable: false, Detail: err.Error()}, err
	}

	st := &BackendStatus{Backend: "local", Reachable: true, Detail: rootDir}
	if mBytes, err := localReadOptional(rootDir, "manifest.json"); err == nil && len(mBytes) > 0 {
		var m Manifest
		if err := json.Unmarshal(mBytes, &m); err == nil {
			st.HasRemote = true
			st.UpdatedAt = m.UpdatedAt
		}
	}
	return st, nil
}

func localSafePath(rootDir, key string) (string, error) {
	rel := filepath.FromSlash(strings.TrimSpace(key))
	if rel == "" || filepath.IsAbs(rel) {
		return "", fmt.Errorf("invalid local sync path %q", key)
	}
	target := filepath.Clean(filepath.Join(rootDir, rel))
	rootClean := filepath.Clean(rootDir)
	prefix := rootClean + string(os.PathSeparator)
	if target != rootClean && !strings.HasPrefix(target, prefix) {
		return "", fmt.Errorf("local sync path %q escapes root directory", key)
	}
	// Resolve symlinks on existing target to prevent symlink escape out of rootDir.
	if resolvedRoot, err := filepath.EvalSymlinks(rootClean); err == nil {
		if resolvedTarget, err := filepath.EvalSymlinks(target); err == nil {
			resolvedPrefix := filepath.Clean(resolvedRoot) + string(os.PathSeparator)
			if resolvedTarget != filepath.Clean(resolvedRoot) && !strings.HasPrefix(resolvedTarget, resolvedPrefix) {
				return "", fmt.Errorf("local sync path %q resolves outside root directory", key)
			}
		}
	}
	return target, nil
}

func localWriteAtomic(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	tmpFile, err := os.CreateTemp(dir, ".sync-*")
	if err != nil {
		return fmt.Errorf("local sync create temp in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("local sync chmod %q: %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("local sync write %q: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("local sync fsync %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("local sync close %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("local sync rename %q -> %q: %w", tmpPath, dst, err)
	}
	return nil
}

func localReadOptional(rootDir, key string) ([]byte, error) {
	p, err := localSafePath(rootDir, key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("local sync path %q is not a regular file", key)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRemoteBlobBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRemoteBlobBytes {
		return nil, fmt.Errorf("local sync file %q exceeds maximum supported size (%d bytes)", key, maxRemoteBlobBytes)
	}
	return data, nil
}
