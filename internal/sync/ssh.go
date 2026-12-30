package sync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHBackend implements SyncBackend over pure-Go SSH/SFTP with strict host key verification.
type SSHBackend struct {
	cfg             config.SyncConfig
	passFn          PassphraseProvider
	HostKeyCallback ssh.HostKeyCallback // Injectable for in-process test servers; nil uses known_hosts.
	AuthMethods     []ssh.AuthMethod    // Optional override for tests.
}

func NewSSHBackend(cfg config.SyncConfig, passFn PassphraseProvider) *SSHBackend {
	return &SSHBackend{cfg: cfg, passFn: passFn}
}

func (b *SSHBackend) Name() string { return "ssh" }

func (b *SSHBackend) dial(ctx context.Context) (*ssh.Client, *sftp.Client, string, error) {
	if strings.TrimSpace(b.cfg.SSHHost) == "" {
		return nil, nil, "", errors.New("sync.ssh_host is not configured")
	}

	hkCallback := b.HostKeyCallback
	if hkCallback == nil {
		khPath := b.cfg.SSHKnownHostsPath
		if khPath == "" {
			var err error
			khPath, err = config.ExpandPath("~/.ssh/known_hosts")
			if err != nil {
				return nil, nil, "", err
			}
		}
		cb, err := knownhosts.New(khPath)
		if err != nil {
			return nil, nil, "", fmt.Errorf("load ssh known_hosts %q: %w", khPath, err)
		}
		hkCallback = cb
	}

	auth := b.AuthMethods
	var agentConn net.Conn
	defer func() {
		if agentConn != nil {
			_ = agentConn.Close()
		}
	}()
	if len(auth) == 0 {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if conn, err := net.Dial("unix", sock); err == nil {
				agentConn = conn
				ag := agent.NewClient(conn)
				auth = append(auth, ssh.PublicKeysCallback(ag.Signers))
			}
		}
		if strings.TrimSpace(b.cfg.SSHKeyPath) != "" {
			keyBytes, err := os.ReadFile(b.cfg.SSHKeyPath)
			if err != nil {
				return nil, nil, "", fmt.Errorf("read ssh_key_path %q: %w", b.cfg.SSHKeyPath, err)
			}
			signer, err := parseSSHPrivateKey(keyBytes)
			if err != nil {
				var missingErr *ssh.PassphraseMissingError
				if errors.As(err, &missingErr) && len(auth) > 0 {
					// Encrypted key with no CORTEX_SSH_KEY_PASSPHRASE set: fall back to SSH agent.
				} else if errors.As(err, &missingErr) {
					return nil, nil, "", fmt.Errorf("ssh_key_path %q is encrypted: set CORTEX_SSH_KEY_PASSPHRASE or load it into SSH_AUTH_SOCK", b.cfg.SSHKeyPath)
				} else {
					return nil, nil, "", fmt.Errorf("parse ssh_key_path %q: %w", b.cfg.SSHKeyPath, err)
				}
			} else {
				auth = append([]ssh.AuthMethod{ssh.PublicKeys(signer)}, auth...)
			}
		}
	}
	if len(auth) == 0 {
		return nil, nil, "", errors.New("no SSH authentication methods available (configure sync.ssh_key_path or SSH_AUTH_SOCK)")
	}

	user := strings.TrimSpace(b.cfg.SSHUser)
	if user == "" {
		user = os.Getenv("USER")
	}
	port := b.cfg.SSHPort
	if port <= 0 {
		port = 22
	}

	addr := net.JoinHostPort(b.cfg.SSHHost, strconv.Itoa(port))
	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: hkCallback,
		Timeout:         20 * time.Second,
	}

	dialer := &net.Dialer{Timeout: 20 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, "", fmt.Errorf("ssh dial %s: %w", addr, err)
	}

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, "", fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	sshClient := ssh.NewClient(c, chans, reqs)

	sftpClient, err := sftp.NewClient(sshClient)
	if err != nil {
		_ = sshClient.Close()
		return nil, nil, "", fmt.Errorf("sftp client: %w", err)
	}

	remoteDir := strings.TrimSpace(b.cfg.SSHRemoteDir)
	if remoteDir == "" {
		remoteDir = ".local/share/cortex-sync"
	} else if remoteDir == "~" {
		wd, werr := sftpClient.Getwd()
		if werr != nil {
			_ = sftpClient.Close()
			_ = sshClient.Close()
			return nil, nil, "", fmt.Errorf("sftp getwd for ~: %w", werr)
		}
		remoteDir = wd
	} else if strings.HasPrefix(remoteDir, "~/") {
		wd, werr := sftpClient.Getwd()
		if werr != nil {
			_ = sftpClient.Close()
			_ = sshClient.Close()
			return nil, nil, "", fmt.Errorf("sftp getwd for ~/: %w", werr)
		}
		remoteDir = path.Join(wd, remoteDir[2:])
	}

	return sshClient, sftpClient, remoteDir, nil
}

func parseSSHPrivateKey(keyBytes []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err == nil {
		return signer, nil
	}
	var missingErr *ssh.PassphraseMissingError
	if errors.As(err, &missingErr) {
		if pw := os.Getenv("CORTEX_SSH_KEY_PASSPHRASE"); pw != "" {
			return ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(pw))
		}
	}
	return nil, err
}

func (b *SSHBackend) snapshotFilename() string {
	if b.cfg.EncryptRemoteDB {
		return "cortex-snapshot.enc"
	}
	return "cortex-snapshot.json"
}

func (b *SSHBackend) Push(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte) error {
	return b.pushConditional(ctx, snapshot, vaultBytes, nil, false)
}

func (b *SSHBackend) ConditionalPush(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, expected *RemoteState) error {
	return b.pushConditional(ctx, snapshot, vaultBytes, expected, true)
}

func (b *SSHBackend) pushConditional(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, expected *RemoteState, checkExpected bool) error {
	sshClient, sftpClient, remoteDir, err := b.dial(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = sftpClient.Close()
		_ = sshClient.Close()
	}()

	if err := sftpClient.MkdirAll(remoteDir); err != nil {
		return fmt.Errorf("sftp mkdir %q: %w", remoteDir, err)
	}
	_ = sftpClient.Chmod(remoteDir, 0o700)
	blobsDir := path.Join(remoteDir, "blobs")
	if err := sftpClient.MkdirAll(blobsDir); err != nil {
		return fmt.Errorf("sftp mkdir %q: %w", blobsDir, err)
	}
	_ = sftpClient.Chmod(blobsDir, 0o700)

	releaseLock, err := acquireRemoteLock(sftpClient, path.Join(remoteDir, ".cortex-sync.lock"))
	if err != nil {
		return err
	}
	defer releaseLock()

	curBytes, rerr := sftpReadOptional(sftpClient, path.Join(remoteDir, "manifest.json"))
	if rerr != nil {
		return rerr
	}
	var curManifest Manifest
	hasCurManifest := false
	if len(curBytes) > 0 {
		if jerr := json.Unmarshal(curBytes, &curManifest); jerr != nil {
			return fmt.Errorf("ssh corrupt remote manifest.json: %w", jerr)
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
	if err := sftpWriteAtomic(sftpClient, path.Join(remoteDir, snapKey), snapBlob); err != nil {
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
		if err := sftpWriteAtomic(sftpClient, path.Join(remoteDir, vaultKey), vaultBytes); err != nil {
			return err
		}
		manifest.VaultKey = vaultKey
		manifest.VaultSHA256 = vaultHash
	}

	mBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	return sftpWriteAtomic(sftpClient, path.Join(remoteDir, "manifest.json"), mBytes)
}

func serverNow(c *sftp.Client, dir string) (time.Time, error) {
	probe := path.Join(dir, ".cortex-clock-"+store.NewULID())
	f, err := c.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return time.Time{}, err
	}
	_ = f.Close()
	defer func() { _ = c.Remove(probe) }()
	info, err := c.Stat(probe)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

func acquireRemoteLock(c *sftp.Client, lockPath string) (func(), error) {
	token := store.NewULID()
	createLock := func() error {
		f, err := c.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return err
		}
		_ = f.Chmod(0o600)
		_, werr := f.Write([]byte(token))
		cerr := f.Close()
		if werr != nil {
			_ = c.Remove(lockPath)
			return werr
		}
		if cerr != nil {
			_ = c.Remove(lockPath)
			return cerr
		}
		return nil
	}

	err := createLock()
	if err != nil {
		// Compare lock mtime against the remote server's own clock (via probe file) to avoid skew bugs.
		if info, serr := c.Stat(lockPath); serr == nil {
			if sNow, terr := serverNow(c, path.Dir(lockPath)); terr == nil && sNow.Sub(info.ModTime()) > 2*time.Minute {
				stalePath := lockPath + ".stale-" + store.NewULID()
				if rerr := c.Rename(lockPath, stalePath); rerr == nil {
					_ = c.Remove(stalePath)
					err = createLock()
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%w: lock busy at %s", ErrSyncConflict, lockPath)
		}
	}
	return func() {
		if cur, rerr := sftpReadOptional(c, lockPath); rerr == nil && strings.TrimSpace(string(cur)) == token {
			_ = c.Remove(lockPath)
		}
	}, nil
}

func (b *SSHBackend) Pull(ctx context.Context) (*RemoteState, error) {
	sshClient, sftpClient, remoteDir, err := b.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = sftpClient.Close()
		_ = sshClient.Close()
	}()

	state := &RemoteState{}
	var (
		manifest    Manifest
		hasManifest bool
	)

	if mBytes, err := sftpReadOptional(sftpClient, path.Join(remoteDir, "manifest.json")); err != nil {
		return nil, err
	} else if len(mBytes) > 0 {
		if err := json.Unmarshal(mBytes, &manifest); err != nil {
			return nil, fmt.Errorf("ssh decode manifest: %w", err)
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
			return nil, fmt.Errorf("ssh manifest snapshot_key: %w", err)
		}
		if b.cfg.EncryptRemoteDB && strings.HasSuffix(snapKey, ".json") {
			return nil, errors.New("refusing plaintext downgrade: sync.encrypt_remote_db is enabled but manifest snapshot_key points to .json")
		}
		blob, err := sftpReadOptional(sftpClient, path.Join(remoteDir, snapKey))
		if err != nil {
			return nil, err
		}
		if len(blob) == 0 {
			return nil, fmt.Errorf("ssh missing snapshot blob %q", snapKey)
		}
		if b.cfg.EncryptRemoteDB && strings.TrimSpace(manifest.SnapshotSHA256) == "" {
			return nil, errors.New("refusing remote snapshot: sync.encrypt_remote_db is enabled but manifest snapshot_sha256 is empty")
		}
		if strings.TrimSpace(manifest.SnapshotSHA256) != "" {
			if got := SHA256Hex(blob); got != manifest.SnapshotSHA256 {
				return nil, fmt.Errorf("ssh snapshot SHA-256 mismatch: got %s, manifest expects %s", got, manifest.SnapshotSHA256)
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
			blob, err := sftpReadOptional(sftpClient, path.Join(remoteDir, n))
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
						return nil, fmt.Errorf("ssh snapshot SHA-256 mismatch: got %s, manifest expects %s", got, manifest.SnapshotSHA256)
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
		plainBlob, err := sftpReadOptional(sftpClient, path.Join(remoteDir, "cortex-snapshot.json"))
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
			return nil, fmt.Errorf("ssh manifest vault_key: %w", err)
		}
		requireVaultKey = true
	}
	vaultBlob, err := sftpReadOptional(sftpClient, path.Join(remoteDir, vaultKey))
	if err != nil {
		return nil, err
	}
	if requireVaultKey && len(vaultBlob) == 0 {
		return nil, fmt.Errorf("ssh missing vault blob %q", vaultKey)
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
			return nil, fmt.Errorf("ssh vault.enc SHA-256 mismatch: got %s, manifest expects %s", actualHash, manifest.VaultSHA256)
		}
		state.VaultBytes = vaultBlob
		state.VaultHash = actualHash
	}
	return state, nil
}

func (b *SSHBackend) Status(ctx context.Context) (*BackendStatus, error) {
	sshClient, sftpClient, remoteDir, err := b.dial(ctx)
	if err != nil {
		return &BackendStatus{Backend: "ssh", Reachable: false, Detail: err.Error()}, err
	}
	defer func() {
		_ = sftpClient.Close()
		_ = sshClient.Close()
	}()

	st := &BackendStatus{Backend: "ssh", Reachable: true, Detail: remoteDir}
	if mBytes, err := sftpReadOptional(sftpClient, path.Join(remoteDir, "manifest.json")); err == nil && len(mBytes) > 0 {
		var m Manifest
		if err := json.Unmarshal(mBytes, &m); err == nil {
			st.HasRemote = true
			st.UpdatedAt = m.UpdatedAt
		}
	}
	return st, nil
}

func sftpWriteAtomic(c *sftp.Client, dst string, data []byte) error {
	tmp := dst + "." + store.NewULID() + ".tmp"
	f, err := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fmt.Errorf("sftp open %q: %w", tmp, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = c.Remove(tmp)
		return fmt.Errorf("sftp chmod %q: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = c.Remove(tmp)
		return fmt.Errorf("sftp write %q: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		_ = c.Remove(tmp)
		return fmt.Errorf("sftp close %q: %w", tmp, err)
	}
	if err := c.PosixRename(tmp, dst); err != nil {
		_ = c.Remove(dst)
		if rerr := c.Rename(tmp, dst); rerr != nil {
			_ = c.Remove(tmp)
			return fmt.Errorf("sftp rename %q -> %q: %w", tmp, dst, rerr)
		}
	}
	return nil
}

func sftpReadOptional(c *sftp.Client, p string) ([]byte, error) {
	f, err := c.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxRemoteBlobBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRemoteBlobBytes {
		return nil, fmt.Errorf("sftp file %q exceeds maximum supported size (%d bytes)", p, maxRemoteBlobBytes)
	}
	return data, nil
}
