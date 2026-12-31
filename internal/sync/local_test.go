package sync

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
	"golang.org/x/crypto/ssh"
)

func TestLocalBackendTwoPCAndVaultMerge(t *testing.T) {
	for _, enc := range []bool{true, false} {
		name := "encrypted"
		if !enc {
			name = "plaintext"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			hubDir := filepath.Join(t.TempDir(), "hub")
			dirA := t.TempDir()
			dirB := t.TempDir()
			const pw = "shared-local-sync-pass"
			t.Setenv("CORTEX_PASSPHRASE", pw)

			csA, err := store.OpenCortex(dirA)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = csA.Close() }()
			csB, err := store.OpenCortex(dirB)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = csB.Close() }()

			sumA := "Created on PC A"
			if _, err := csA.SetEntity(ctx, store.SetEntityInput{
				CanonicalName: "node-a",
				Type:          "host",
				Summary:       &sumA,
			}); err != nil {
				t.Fatal(err)
			}
			vA, err := vault.Open(filepath.Join(dirA, "vault.enc"), csA.DeviceID(), vault.PassphraseOptions{
				UnlockMethod:    "passphrase",
				CreateIfMissing: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := vA.Set("tok_a", "val_a", "global", "from A", nil, true, true, false); err != nil {
				t.Fatal(err)
			}
			if err := vA.Save(); err != nil {
				t.Fatal(err)
			}
			vA.Close()

			cfgA := config.DefaultConfig()
			cfgA.Core.DataDir = dirA
			cfgA.Sync.Backend = "local"
			cfgA.Sync.LocalDir = hubDir
			cfgA.Sync.EncryptRemoteDB = enc

			cfgB := config.DefaultConfig()
			cfgB.Core.DataDir = dirB
			cfgB.Sync.Backend = "local"
			cfgB.Sync.LocalDir = hubDir
			cfgB.Sync.EncryptRemoteDB = enc

			beA := NewLocalBackend(cfgA.Sync, testPassFn(pw))
			beB := NewLocalBackend(cfgB.Sync, testPassFn(pw))
			mgrA := NewManager(cfgA, csA, beA, testPassFn(pw))
			mgrB := NewManager(cfgB, csB, beB, testPassFn(pw))

			if _, err := mgrA.Push(ctx); err != nil {
				t.Fatalf("mgrA.Push: %v", err)
			}

			// Verify 0700 dirs and 0600 manifest.json.
			for _, d := range []string{hubDir, filepath.Join(hubDir, "blobs")} {
				info, err := os.Stat(d)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != 0o700 {
					t.Fatalf("%s perm = %04o, want 0700", d, info.Mode().Perm())
				}
			}
			if info, err := os.Stat(filepath.Join(hubDir, "manifest.json")); err != nil {
				t.Fatal(err)
			} else if info.Mode().Perm() != 0o600 {
				t.Fatalf("manifest.json perm = %04o, want 0600", info.Mode().Perm())
			}

			if _, err := mgrB.Pull(ctx); err != nil {
				t.Fatalf("mgrB.Pull: %v", err)
			}
			if _, err := csB.GetEntity(ctx, "node-a"); err != nil {
				t.Fatalf("PC B missing node-a: %v", err)
			}

			if _, err := csB.AddRule(ctx, store.AddRuleInput{
				Category: "constraint",
				Title:    "from-b",
				Content:  "Always test local backend",
			}); err != nil {
				t.Fatal(err)
			}
			vB, err := vault.Open(filepath.Join(dirB, "vault.enc"), csB.DeviceID(), vault.PassphraseOptions{
				UnlockMethod: "passphrase",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := vB.Set("tok_b", "val_b", "global", "from B", nil, true, true, false); err != nil {
				t.Fatal(err)
			}
			if err := vB.Save(); err != nil {
				t.Fatal(err)
			}
			vB.Close()

			if _, err := mgrB.Push(ctx); err != nil {
				t.Fatalf("mgrB.Push: %v", err)
			}
			if _, err := mgrA.Pull(ctx); err != nil {
				t.Fatalf("mgrA.Pull: %v", err)
			}
			rulesA, err := csA.ListRules(ctx, "", "all")
			if err != nil || len(rulesA) != 1 || rulesA[0].Title != "from-b" {
				t.Fatalf("PC A rules = %+v, err=%v", rulesA, err)
			}
			vACheck, err := vault.Open(filepath.Join(dirA, "vault.enc"), csA.DeviceID(), vault.PassphraseOptions{
				UnlockMethod: "passphrase",
			})
			if err != nil {
				t.Fatal(err)
			}
			defer vACheck.Close()
			if len(vACheck.List("")) != 2 {
				t.Fatalf("expected 2 merged vault entries on PC A, got %d", len(vACheck.List("")))
			}
		})
	}
}

func TestLocalBackendInteropWithSSH(t *testing.T) {
	ctx := context.Background()
	sftpRoot := t.TempDir()
	hubRel := "cortex-sync"
	hubDir := filepath.Join(sftpRoot, hubRel)
	dirA := t.TempDir()
	dirB := t.TempDir()
	const pw = "interop-passphrase-123"

	addr, hostPub, clientSigner := startTestSFTPServer(t, sftpRoot)
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)

	csA, err := store.OpenCortex(dirA)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = csA.Close() }()
	csB, err := store.OpenCortex(dirB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = csB.Close() }()

	sumA := "Pushed via SSH"
	if _, err := csA.SetEntity(ctx, store.SetEntityInput{
		CanonicalName: "laptop-a",
		Type:          "host",
		Summary:       &sumA,
	}); err != nil {
		t.Fatal(err)
	}

	cfgA := config.DefaultConfig()
	cfgA.Core.DataDir = dirA
	cfgA.Sync.Backend = "ssh"
	cfgA.Sync.SSHHost = host
	cfgA.Sync.SSHPort = port
	cfgA.Sync.SSHUser = "tester"
	cfgA.Sync.SSHRemoteDir = hubRel
	cfgA.Sync.EncryptRemoteDB = true
	sshBE := NewSSHBackend(cfgA.Sync, testPassFn(pw))
	sshBE.HostKeyCallback = ssh.FixedHostKey(hostPub)
	sshBE.AuthMethods = []ssh.AuthMethod{ssh.PublicKeys(clientSigner)}
	mgrA := NewManager(cfgA, csA, sshBE, testPassFn(pw))

	cfgB := config.DefaultConfig()
	cfgB.Core.DataDir = dirB
	cfgB.Sync.Backend = "local"
	cfgB.Sync.LocalDir = hubDir
	cfgB.Sync.EncryptRemoteDB = true
	localBE := NewLocalBackend(cfgB.Sync, testPassFn(pw))
	mgrB := NewManager(cfgB, csB, localBE, testPassFn(pw))

	// PC A pushes over SSH -> Server B pulls directly over local backend.
	if _, err := mgrA.Push(ctx); err != nil {
		t.Fatalf("SSH push failed: %v", err)
	}
	if _, err := mgrB.Pull(ctx); err != nil {
		t.Fatalf("Local pull failed: %v", err)
	}
	if ent, err := csB.GetEntity(ctx, "laptop-a"); err != nil || ent.Entity.Summary != "Pushed via SSH" {
		t.Fatalf("Server B missing laptop-a: %+v (%v)", ent, err)
	}

	// Server B writes and pushes locally -> PC A pulls over SSH.
	if _, err := csB.AddRule(ctx, store.AddRuleInput{
		Category: "playbook",
		Title:    "server-rule",
		Content:  "Added directly on SSH host",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgrB.Push(ctx); err != nil {
		t.Fatalf("Local push failed: %v", err)
	}
	if _, err := mgrA.Pull(ctx); err != nil {
		t.Fatalf("SSH pull failed: %v", err)
	}
	rules, err := csA.ListRules(ctx, "", "all")
	if err != nil || len(rules) != 1 || rules[0].Title != "server-rule" {
		t.Fatalf("PC A missing server-rule: %+v (%v)", rules, err)
	}
}

func TestLocalBackendLockingConflictAndStatus(t *testing.T) {
	ctx := context.Background()
	hubDir := filepath.Join(t.TempDir(), "hub")
	const pw = "lock-test-pass"

	cfg := config.DefaultConfig().Sync
	cfg.Backend = "local"
	cfg.LocalDir = hubDir
	cfg.EncryptRemoteDB = true
	be := NewLocalBackend(cfg, testPassFn(pw))

	// Non-existent dir: reachable=true, has_remote=false.
	st, err := be.Status(ctx)
	if err != nil || !st.Reachable || st.HasRemote {
		t.Fatalf("Status(missing) = (%+v, %v)", st, err)
	}

	snap := &SyncSnapshot{SchemaVersion: SnapshotSchemaVersion, ExportedAt: store.NowUTC(), DeviceID: "dev1"}
	if err := be.Push(ctx, snap, nil); err != nil {
		t.Fatalf("initial Push: %v", err)
	}
	st, err = be.Status(ctx)
	if err != nil || !st.Reachable || !st.HasRemote || st.UpdatedAt == "" {
		t.Fatalf("Status(populated) = (%+v, %v)", st, err)
	}

	// ConditionalPush mismatch -> ErrSyncConflict.
	err = be.ConditionalPush(ctx, snap, nil, &RemoteState{UpdatedAt: "2000-01-01T00:00:00.000000Z"})
	if !errors.Is(err, ErrSyncConflict) {
		t.Fatalf("expected ErrSyncConflict on stale expected UpdatedAt, got %v", err)
	}

	// Active lock -> ErrSyncConflict.
	lockPath := filepath.Join(hubDir, ".cortex-sync.lock")
	if err := os.WriteFile(lockPath, []byte("other-owner"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := be.Push(ctx, snap, nil); !errors.Is(err, ErrSyncConflict) {
		t.Fatalf("expected ErrSyncConflict with active lock, got %v", err)
	}

	// Stale lock (>2m) -> reclaimed cleanly.
	old := time.Now().Add(-5 * time.Minute)
	if err := os.Chtimes(lockPath, old, old); err != nil {
		t.Fatal(err)
	}
	if err := be.Push(ctx, snap, nil); err != nil {
		t.Fatalf("expected stale lock reclaim to succeed, got %v", err)
	}

	// Regular file path -> reachable=false, error.
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgFile := cfg
	cfgFile.LocalDir = filePath
	beFile := NewLocalBackend(cfgFile, testPassFn(pw))
	if st, err := beFile.Status(ctx); err == nil || st.Reachable {
		t.Fatalf("expected Status on regular file to fail, got (%+v, %v)", st, err)
	}
}

func TestLocalBackendSecurityRejectsDowngradeAndTamper(t *testing.T) {
	ctx := context.Background()
	hubDir := filepath.Join(t.TempDir(), "hub")
	if err := os.MkdirAll(filepath.Join(hubDir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	const pw = "sec-pass-123"

	cfg := config.DefaultConfig().Sync
	cfg.Backend = "local"
	cfg.LocalDir = hubDir
	cfg.EncryptRemoteDB = true
	be := NewLocalBackend(cfg, testPassFn(pw))

	plainSnap := []byte(`{"schema_version":1,"exported_at":"2026-01-01T00:00:00.000000Z","device_id":"d1","entities":[],"entity_aliases":[],"relations":[],"rules":[]}`)
	if err := os.WriteFile(filepath.Join(hubDir, "cortex-snapshot.json"), plainSnap, 0o600); err != nil {
		t.Fatal(err)
	}
	// Missing manifest with plaintext snapshot -> rejected.
	if _, err := be.Pull(ctx); err == nil {
		t.Fatal("expected Pull to reject plaintext downgrade without manifest")
	}
	_ = os.Remove(filepath.Join(hubDir, "cortex-snapshot.json"))

	// Path traversal key in manifest -> rejected.
	badManifest, _ := json.Marshal(Manifest{
		SchemaVersion:  1,
		Encrypted:      true,
		SnapshotKey:    "../escape.enc",
		SnapshotSHA256: strings.Repeat("a", 64),
	})
	if err := os.WriteFile(filepath.Join(hubDir, "manifest.json"), badManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := be.Pull(ctx); err == nil {
		t.Fatal("expected Pull to reject traversal snapshot_key")
	}

	// Valid encrypted blob with wrong SHA-256 -> rejected.
	encSnap, err := vault.EnvelopeEncrypt(plainSnap, []byte(pw))
	if err != nil {
		t.Fatal(err)
	}
	blobKey := "blobs/snapshot-bad.enc"
	if err := os.WriteFile(filepath.Join(hubDir, filepath.FromSlash(blobKey)), encSnap, 0o600); err != nil {
		t.Fatal(err)
	}
	mismatchManifest, _ := json.Marshal(Manifest{
		SchemaVersion:  1,
		Encrypted:      true,
		SnapshotKey:    blobKey,
		SnapshotSHA256: strings.Repeat("0", 64),
	})
	if err := os.WriteFile(filepath.Join(hubDir, "manifest.json"), mismatchManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
}
