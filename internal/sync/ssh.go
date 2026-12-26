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
	if len(auth) == 0 {
		if strings.TrimSpace(b.cfg.SSHKeyPath) != "" {
			keyBytes, err := os.ReadFile(b.cfg.SSHKeyPath)
			if err != nil {
				return nil, nil, "", fmt.Errorf("read ssh_key_path %q: %w", b.cfg.SSHKeyPath, err)
			}
			signer, err := ssh.ParsePrivateKey(keyBytes)
			if err != nil {
				return nil, nil, "", fmt.Errorf("parse ssh_key_path %q: %w", b.cfg.SSHKeyPath, err)
			}
			auth = append(auth, ssh.PublicKeys(signer))
		}
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if conn, err := net.Dial("unix", sock); err == nil {
				ag := agent.NewClient(conn)
				auth = append(auth, ssh.PublicKeysCallback(ag.Signers))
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
		if wd, werr := sftpClient.Getwd(); werr == nil {
			remoteDir = wd
		}
	} else if strings.HasPrefix(remoteDir, "~/") {
		if wd, werr := sftpClient.Getwd(); werr == nil {
			remoteDir = path.Join(wd, remoteDir[2:])
		}
	}

	return sshClient, sftpClient, remoteDir, nil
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

	releaseLock, err := acquireRemoteLock(sftpClient, path.Join(remoteDir, ".cortex-sync.lock"))
	if err != nil {
		return err
	}
	defer releaseLock()

	if checkExpected {
		expectedUpdated := ""
		if expected != nil {
			expectedUpdated = expected.UpdatedAt
		}
		if curBytes, rerr := sftpReadOptional(sftpClient, path.Join(remoteDir, "manifest.json")); rerr != nil {
			return rerr
		} else if len(curBytes) > 0 {
			var cur Manifest
			if jerr := json.Unmarshal(curBytes, &cur); jerr == nil && cur.UpdatedAt != expectedUpdated {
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
	snapName := b.snapshotFilename()
	if err := sftpWriteAtomic(sftpClient, path.Join(remoteDir, snapName), snapBlob); err != nil {
		return err
	}

	manifest := Manifest{
		SchemaVersion:  SnapshotSchemaVersion,
		DeviceID:       snapshot.DeviceID,
		UpdatedAt:      store.NowUTC(),
		Encrypted:      b.cfg.EncryptRemoteDB,
		SnapshotSHA256: SHA256Hex(snapBlob),
	}
	if len(vaultBytes) > 0 {
		if err := sftpWriteAtomic(sftpClient, path.Join(remoteDir, "vault.enc"), vaultBytes); err != nil {
			return err
		}
		manifest.VaultSHA256 = SHA256Hex(vaultBytes)
	}

	mBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	return sftpWriteAtomic(sftpClient, path.Join(remoteDir, "manifest.json"), mBytes)
}

func acquireRemoteLock(c *sftp.Client, lockPath string) (func(), error) {
	f, err := c.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		// Clear stale locks older than 2 minutes before failing with ErrSyncConflict.
		if info, serr := c.Stat(lockPath); serr == nil && time.Since(info.ModTime()) > 2*time.Minute {
			_ = c.Remove(lockPath)
			f, err = c.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: lock busy at %s", ErrSyncConflict, lockPath)
		}
	}
	_, _ = f.Write([]byte(store.NowUTC()))
	_ = f.Close()
	return func() { _ = c.Remove(lockPath) }, nil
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

	if mBytes, err := sftpReadOptional(sftpClient, path.Join(remoteDir, "manifest.json")); err != nil {
		return nil, err
	} else if len(mBytes) > 0 {
		var m Manifest
		if err := json.Unmarshal(mBytes, &m); err == nil {
			state.UpdatedAt = m.UpdatedAt
		}
	}

	// Support reading whichever snapshot format exists remotely (.enc or .json), preferring configured mode.
	names := []string{b.snapshotFilename()}
	if b.cfg.EncryptRemoteDB {
		names = append(names, "cortex-snapshot.json")
	} else {
		names = append(names, "cortex-snapshot.enc")
	}
	for _, n := range names {
		blob, err := sftpReadOptional(sftpClient, path.Join(remoteDir, n))
		if err != nil {
			return nil, err
		}
		if len(blob) > 0 {
			snap, err := decodeSnapshot(blob, b.passFn)
			if err != nil {
				return nil, err
			}
			state.Snapshot = snap
			break
		}
	}

	vaultBlob, err := sftpReadOptional(sftpClient, path.Join(remoteDir, "vault.enc"))
	if err != nil {
		return nil, err
	}
	if len(vaultBlob) > 0 {
		state.VaultBytes = vaultBlob
		state.VaultHash = SHA256Hex(vaultBlob)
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
	tmp := dst + ".tmp"
	f, err := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("sftp open %q: %w", tmp, err)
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
	_ = c.Chmod(dst, 0o600)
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
	return io.ReadAll(f)
}
