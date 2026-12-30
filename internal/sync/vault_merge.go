package sync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/The-darknova/agent-cortex/internal/vault"
)

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// MergeVaultFiles reconciles remote ciphertext vault.enc bytes with local vault.enc.
// - If local vault.enc does not exist, remote ciphertext is written directly without decryption.
// - If both exist and differ by SHA-256, both are unlocked in memory, LWW-merged by entry,
//   zeroed on return, and written atomically as 0600 ciphertext.
func MergeVaultFiles(vaultPath string, remoteCiphertext []byte, passFn PassphraseProvider) (bool, error) {
	if len(remoteCiphertext) == 0 {
		return false, nil
	}
	if !bytes.HasPrefix(remoteCiphertext, []byte(vault.MagicHeader)) {
		return false, errors.New("refusing remote vault.enc without CRTXV1 header")
	}

	if mkErr := os.MkdirAll(filepath.Dir(vaultPath), 0o700); mkErr != nil {
		return false, mkErr
	}
	unlock, lockErr := vault.TryFileLock(vaultPath + ".lock")
	if lockErr != nil {
		return false, fmt.Errorf("lock vault merge: %w", lockErr)
	}
	defer unlock()

	localCiphertext, err := os.ReadFile(vaultPath)
	if errors.Is(err, os.ErrNotExist) {
		if werr := vault.WriteFileAtomic(vaultPath, remoteCiphertext, 0o600); werr != nil {
			return false, werr
		}
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read local vault %q: %w", vaultPath, err)
	}

	if SHA256Hex(localCiphertext) == SHA256Hex(remoteCiphertext) {
		return false, nil
	}

	if passFn == nil {
		return false, errors.New("cannot merge differing vaults without passphrase provider")
	}
	pw, err := passFn()
	if err != nil {
		return false, fmt.Errorf("resolve passphrase for vault merge: %w", err)
	}
	defer clear(pw)

	localPT, err := vault.EnvelopeDecrypt(localCiphertext, pw)
	if err != nil {
		if errors.Is(err, vault.ErrDecryptFailed) {
			return false, fmt.Errorf("%w: decrypt local vault: %w", vault.ErrAuthDenied, err)
		}
		return false, fmt.Errorf("decrypt local vault: %w", err)
	}
	defer clear(localPT)

	remotePT, err := vault.EnvelopeDecrypt(remoteCiphertext, pw)
	if err != nil {
		if errors.Is(err, vault.ErrDecryptFailed) {
			return false, fmt.Errorf("%w: decrypt remote vault: %w", vault.ErrAuthDenied, err)
		}
		return false, fmt.Errorf("decrypt remote vault: %w", err)
	}
	defer clear(remotePT)

	var localPayload, remotePayload vault.VaultPayload
	decL := json.NewDecoder(bytes.NewReader(localPT))
	decL.DisallowUnknownFields()
	if err := decL.Decode(&localPayload); err != nil {
		return false, fmt.Errorf("decode local vault: %w", err)
	}
	if err := decL.Decode(&struct{}{}); err != io.EOF {
		return false, errors.New("decode local vault: unexpected trailing data")
	}
	if localPayload.Version > 1 {
		return false, fmt.Errorf("unsupported local vault version %d (upgrade cortex)", localPayload.Version)
	}
	decR := json.NewDecoder(bytes.NewReader(remotePT))
	decR.DisallowUnknownFields()
	if err := decR.Decode(&remotePayload); err != nil {
		return false, fmt.Errorf("decode remote vault: %w", err)
	}
	if err := decR.Decode(&struct{}{}); err != io.EOF {
		return false, errors.New("decode remote vault: unexpected trailing data")
	}
	if remotePayload.Version > 1 {
		return false, fmt.Errorf("unsupported remote vault version %d (upgrade cortex)", remotePayload.Version)
	}

	merged := MergeVaultPayloads(&localPayload, &remotePayload)
	defer func() {
		for k := range localPayload.Entries {
			localPayload.Entries[k] = vault.VaultEntry{}
		}
		for k := range remotePayload.Entries {
			remotePayload.Entries[k] = vault.VaultEntry{}
		}
		for k := range merged.Entries {
			merged.Entries[k] = vault.VaultEntry{}
		}
	}()

	if vaultPayloadsEqual(&localPayload, merged) {
		return false, nil
	}

	mergedJSON, err := json.Marshal(merged)
	if err != nil {
		return false, fmt.Errorf("marshal merged vault: %w", err)
	}
	defer clear(mergedJSON)

	mergedBlob, err := vault.EnvelopeEncrypt(mergedJSON, pw)
	if err != nil {
		return false, fmt.Errorf("encrypt merged vault: %w", err)
	}
	if err := vault.WriteFileAtomic(vaultPath, mergedBlob, 0o600); err != nil {
		return false, err
	}
	return true, nil
}

// MergeVaultPayloads merges two VaultPayloads at the entry level via LWW on (updated_at, device_id),
// respecting deleted_at tombstones.
func MergeVaultPayloads(local, remote *vault.VaultPayload) *vault.VaultPayload {
	out := &vault.VaultPayload{
		Version: 1,
		Entries: make(map[string]vault.VaultEntry),
	}
	if local != nil {
		for k, e := range local.Entries {
			out.Entries[k] = e
		}
	}
	if remote != nil {
		for k, e := range remote.Entries {
			cur, ok := out.Entries[k]
			if !ok || LWWWins(e.UpdatedAt, e.DeviceID, cur.UpdatedAt, cur.DeviceID) {
				out.Entries[k] = e
			}
		}
	}
	return out
}

func vaultPayloadsEqual(a, b *vault.VaultPayload) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil || len(a.Entries) != len(b.Entries) {
		return false
	}
	for k, ea := range a.Entries {
		eb, ok := b.Entries[k]
		if !ok {
			return false
		}
		if ea.Value != eb.Value ||
			ea.Scope != eb.Scope ||
			ea.Description != eb.Description ||
			ea.UpdatedAt != eb.UpdatedAt ||
			ea.DeviceID != eb.DeviceID ||
			ea.DeletedAt != eb.DeletedAt ||
			len(ea.AllowedBins) != len(eb.AllowedBins) {
			return false
		}
		for i := range ea.AllowedBins {
			if ea.AllowedBins[i] != eb.AllowedBins[i] {
				return false
			}
		}
	}
	return true
}
