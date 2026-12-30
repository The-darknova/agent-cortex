package cli_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func readDeviceID(t *testing.T, dataDir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "device_id"))
	if err != nil {
		t.Fatalf("read device_id in %s: %v", dataDir, err)
	}
	id := strings.TrimSpace(string(raw))
	if id == "" {
		t.Fatalf("empty device_id in %s", dataDir)
	}
	return id
}

func startAcceptanceSFTPServer(t *testing.T, rootDir string) (host string, port int, knownHostsPath string, clientKeyPath string) {
	t.Helper()
	hostPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	clientPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	allowedPub := clientSigner.PublicKey().Marshal()

	privDER, err := x509.MarshalECPrivateKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})

	keyDir := t.TempDir()
	clientKeyPath = filepath.Join(keyDir, "id_ecdsa")
	if err := os.WriteFile(clientKeyPath, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), allowedPub) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized ssh key")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				sc, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				defer func() { _ = sc.Close() }()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unknown")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
						defer func() { _ = ch.Close() }()
						for req := range reqs {
							if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
								_ = req.Reply(true, nil)
								srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(rootDir))
								if err == nil {
									_ = srv.Serve()
								}
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}(ch, chReqs)
				}
			}(conn)
		}
	}()

	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatal(err)
	}

	knownHostsPath = filepath.Join(keyDir, "known_hosts")
	khLine := knownhosts.Line([]string{net.JoinHostPort(h, pStr)}, hostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(knownHostsPath, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	return h, p, knownHostsPath, clientKeyPath
}

type s3Mock struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func startAcceptanceS3Server(t *testing.T) (*s3Mock, *httptest.Server) {
	t.Helper()
	m := &s3Mock{objects: make(map[string][]byte)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing SigV4 authorization", http.StatusForbidden)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			m.objects[r.URL.Path] = body
			w.Header().Set("ETag", fmt.Sprintf(`"%x"`, len(body)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			body, ok := m.objects[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("ETag", fmt.Sprintf(`"%x"`, len(body)))
			_, _ = w.Write(body)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

type accHranaValue struct {
	Type  string `json:"type"`
	Value any    `json:"value,omitempty"`
}

type accTursoMock struct {
	mu         sync.Mutex
	meta       map[string]string
	vaultBlobs map[string][2]string
	syncBlobs  map[string]string
	entities   map[string][]accHranaValue
	aliases    map[string][]accHranaValue
	relations  map[string][]accHranaValue
	rules      map[string][]accHranaValue
	txSnapMeta map[string]string
}

func (m *accTursoMock) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.meta = make(map[string]string)
	m.vaultBlobs = make(map[string][2]string)
	m.syncBlobs = make(map[string]string)
	m.entities = make(map[string][]accHranaValue)
	m.aliases = make(map[string][]accHranaValue)
	m.relations = make(map[string][]accHranaValue)
	m.rules = make(map[string][]accHranaValue)
}

func accValStr(v accHranaValue) string {
	if v.Type == "null" || v.Value == nil {
		return ""
	}
	switch x := v.Value.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}

func startAcceptanceTursoServer(t *testing.T, wantToken string) (*accTursoMock, *httptest.Server) {
	t.Helper()
	m := &accTursoMock{}
	m.reset()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/pipeline" {
			http.NotFound(w, r)
			return
		}
		if wantToken != "" && r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, "unauthorized turso token", http.StatusUnauthorized)
			return
		}
		var req struct {
			Baton    string `json:"baton"`
			Requests []struct {
				Type string `json:"type"`
				Stmt *struct {
					SQL  string          `json:"sql"`
					Args []accHranaValue `json:"args"`
				} `json:"stmt"`
			} `json:"requests"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		m.mu.Lock()
		defer m.mu.Unlock()

		var results []map[string]any
		closed := false
		for _, item := range req.Requests {
			if item.Type == "close" {
				closed = true
				results = append(results, map[string]any{"type": "ok"})
				continue
			}
			sql := strings.TrimSpace(item.Stmt.SQL)
			args := item.Stmt.Args
			var rows [][]accHranaValue
			var stmtErr string
			affected := 1
			switch {
			case strings.HasPrefix(sql, "CREATE TABLE"):
			case sql == "BEGIN" || sql == "BEGIN IMMEDIATE":
				m.txSnapMeta = make(map[string]string, len(m.meta))
				for k, v := range m.meta {
					m.txSnapMeta[k] = v
				}
			case sql == "COMMIT":
				m.txSnapMeta = nil
			case sql == "ROLLBACK":
				if m.txSnapMeta != nil {
					m.meta = m.txSnapMeta
					m.txSnapMeta = nil
				}
			case sql == "DELETE FROM entities":
				m.entities = make(map[string][]accHranaValue)
			case strings.HasPrefix(sql, "DELETE FROM entities WHERE id = ?"):
				delete(m.entities, accValStr(args[0]))
			case sql == "DELETE FROM entity_aliases":
				m.aliases = make(map[string][]accHranaValue)
			case strings.HasPrefix(sql, "DELETE FROM entity_aliases WHERE entity_id = ?"):
				eid := accValStr(args[0])
				for k, row := range m.aliases {
					if accValStr(row[1]) == eid {
						delete(m.aliases, k)
					}
				}
			case sql == "DELETE FROM relations":
				m.relations = make(map[string][]accHranaValue)
			case strings.HasPrefix(sql, "DELETE FROM relations WHERE from_entity_id = ? OR to_entity_id = ?"):
				eid := accValStr(args[0])
				for k, row := range m.relations {
					if accValStr(row[1]) == eid || accValStr(row[3]) == eid {
						delete(m.relations, k)
					}
				}
			case sql == "DELETE FROM rules":
				m.rules = make(map[string][]accHranaValue)
			case strings.Contains(sql, "INSERT OR IGNORE INTO cortex_sync_meta"):
				if _, exists := m.meta["manifest"]; exists {
					affected = 0
				} else {
					m.meta["manifest"] = accValStr(args[0])
					affected = 1
				}
			case strings.Contains(sql, "INSERT INTO cortex_sync_meta"):
				m.meta["manifest"] = accValStr(args[0])
			case strings.Contains(sql, "UPDATE cortex_sync_meta SET value = ? WHERE key = 'manifest' AND value = ?"):
				if m.meta["manifest"] == accValStr(args[1]) {
					m.meta["manifest"] = accValStr(args[0])
					affected = 1
				} else {
					affected = 0
				}
			case strings.Contains(sql, "SELECT value FROM cortex_sync_meta"):
				if v, ok := m.meta["manifest"]; ok {
					rows = [][]accHranaValue{{{Type: "text", Value: v}}}
				}
			case strings.Contains(sql, "INSERT INTO cortex_vault_blobs"):
				m.vaultBlobs["primary"] = [2]string{accValStr(args[0]), accValStr(args[1])}
			case strings.Contains(sql, "SELECT data_b64, sha256 FROM cortex_vault_blobs"):
				if v, ok := m.vaultBlobs["primary"]; ok {
					rows = [][]accHranaValue{{{Type: "text", Value: v[0]}, {Type: "text", Value: v[1]}}}
				}
			case strings.Contains(sql, "INSERT INTO cortex_sync_blobs"):
				m.syncBlobs["primary"] = accValStr(args[0])
			case strings.Contains(sql, "SELECT payload_b64 FROM cortex_sync_blobs"):
				if v, ok := m.syncBlobs["primary"]; ok {
					rows = [][]accHranaValue{{{Type: "text", Value: v}}}
				}
			case strings.Contains(sql, "INSERT INTO entities"):
				id := accValStr(args[0])
				cname := accValStr(args[1])
				for existingID, existingRow := range m.entities {
					if existingID != id && accValStr(existingRow[1]) == cname {
						stmtErr = fmt.Sprintf("UNIQUE constraint failed: entities.canonical_name (%s)", cname)
						break
					}
				}
				if stmtErr == "" {
					m.entities[id] = append([]accHranaValue(nil), args...)
				}
			case strings.Contains(sql, "FROM entities"):
				for _, r := range m.entities {
					rows = append(rows, r)
				}
			case strings.Contains(sql, "INSERT INTO entity_aliases"):
				m.aliases[accValStr(args[0])] = append([]accHranaValue(nil), args...)
			case strings.Contains(sql, "FROM entity_aliases"):
				for _, r := range m.aliases {
					rows = append(rows, r)
				}
			case strings.Contains(sql, "INSERT INTO relations"):
				m.relations[accValStr(args[0])] = append([]accHranaValue(nil), args...)
			case strings.Contains(sql, "FROM relations"):
				for _, r := range m.relations {
					rows = append(rows, r)
				}
			case strings.Contains(sql, "INSERT INTO rules"):
				m.rules[accValStr(args[0])] = append([]accHranaValue(nil), args...)
			case strings.Contains(sql, "FROM rules"):
				for _, r := range m.rules {
					rows = append(rows, r)
				}
			}

			if stmtErr != "" {
				results = append(results, map[string]any{
					"type": "error",
					"error": map[string]any{
						"message": stmtErr,
					},
				})
				continue
			}

			results = append(results, map[string]any{
				"type": "ok",
				"response": map[string]any{
					"type": "execute",
					"result": map[string]any{
						"cols":               []any{},
						"rows":               rows,
						"affected_row_count": affected,
					},
				},
			})
		}
		respObj := map[string]any{"results": results}
		if !closed {
			respObj["baton"] = "acc-baton-1"
		}
		_ = json.NewEncoder(w).Encode(respObj)
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func writeConfigFile(t *testing.T, h *acceptanceHarness, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(h.configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPhase4BlackBoxAcceptance(t *testing.T) {
	cortexBin := buildCortexBinary(t)

	t.Run("SSHEndToEndWithKnownHostsAndVaultBootstrap", func(t *testing.T) {
		const sharedPW = "ssh-sync-shared-pass"
		const dbSecret = "ssh-db-secret-9988!"
		sftpRoot := t.TempDir()
		sshHost, sshPort, knownHostsPath, clientKeyPath := startAcceptanceSFTPServer(t, sftpRoot)

		makeSSHConfig := func(h *acceptanceHarness) {
			writeConfigFile(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[secrets]
unlock_method = "passphrase"

[sync]
backend = "ssh"
auto_sync_on_digest = false
encrypt_remote_db = true
ssh_host = %q
ssh_port = %d
ssh_user = "tester"
ssh_key_path = %q
ssh_remote_dir = "cortex-sync"
ssh_known_hosts_path = %q
`, h.dataDir, sshHost, sshPort, clientKeyPath, knownHostsPath))
		}

		pcA := newAcceptanceHarness(t, cortexBin)
		pcB := newAcceptanceHarness(t, cortexBin)
		makeSSHConfig(pcA)
		makeSSHConfig(pcB)

		if res := pcA.run("", "init"); res.Code != 0 {
			t.Fatalf("PC A init failed: %s", res.Stderr)
		}
		if res := pcB.run("", "init"); res.Code != 0 {
			t.Fatalf("PC B init failed: %s", res.Stderr)
		}
		devA := readDeviceID(t, pcA.dataDir)
		devB := readDeviceID(t, pcB.dataDir)
		if devA == devB {
			t.Fatalf("PC A and PC B must have distinct device IDs: %s", devA)
		}

		env := []string{"CORTEX_PASSPHRASE=" + sharedPW}

		// PC A populates entity alpha, rule, and secret db_pass, then pushes over SSH/SFTP.
		if r := pcA.runWith("", env, "", "entity", "set", "alpha", "--type", "host", "--summary", "Alpha SSH node", "--alias", "10.10.1.1"); r.Code != 0 {
			t.Fatalf("PC A entity set failed: %s", r.Stderr)
		}
		if r := pcA.runWith("", env, "", "rule", "add", "Always check alpha SSH logs", "--category", "constraint", "--title", "ssh-rule"); r.Code != 0 {
			t.Fatalf("PC A rule add failed: %s", r.Stderr)
		}
		if r := pcA.runWith("", env, dbSecret, "secret", "set", "db_pass", "--allow-bin", "sh", "--stdin"); r.Code != 0 {
			t.Fatalf("PC A secret set failed: %s", r.Stderr)
		}

		if r := pcA.runWith("", env, "", "--json", "sync", "push"); r.Code != 0 {
			t.Fatalf("PC A sync push failed (code=%d): stdout=%s stderr=%s", r.Code, r.Stdout, r.Stderr)
		}

		// Verify remote SSH files are strictly CRTXV1 ciphertext with zero plaintext secrets or entities.
		remoteDir := filepath.Join(sftpRoot, "cortex-sync")
		manifestRaw, err := os.ReadFile(filepath.Join(remoteDir, "manifest.json"))
		if err != nil {
			t.Fatalf("read remote manifest.json: %v", err)
		}
		var sshManifest struct {
			Encrypted   bool   `json:"encrypted"`
			SnapshotKey string `json:"snapshot_key"`
			VaultKey    string `json:"vault_key"`
		}
		if err := json.Unmarshal(manifestRaw, &sshManifest); err != nil {
			t.Fatalf("decode remote manifest.json: %v", err)
		}
		if !sshManifest.Encrypted || sshManifest.SnapshotKey == "" || sshManifest.VaultKey == "" {
			t.Fatalf("unexpected remote SSH manifest: %s", string(manifestRaw))
		}
		for _, relPath := range []string{sshManifest.VaultKey, sshManifest.SnapshotKey} {
			raw, err := os.ReadFile(filepath.Join(remoteDir, relPath))
			if err != nil {
				t.Fatalf("read remote %s: %v", relPath, err)
			}
			if !bytes.HasPrefix(raw, []byte("CRTXV1")) {
				t.Fatalf("remote %s missing CRTXV1 header", relPath)
			}
			for _, forbidden := range []string{dbSecret, "Alpha SSH node", "Always check alpha SSH logs"} {
				if bytes.Contains(raw, []byte(forbidden)) {
					t.Fatalf("remote %s leaked plaintext %q!", relPath, forbidden)
				}
			}
		}

		// PC B checks sync status, pulls, and verifies entity, rule, bootstrapped vault.enc, and preserved device_id.
		if r := pcB.runWith("", env, "", "--json", "sync", "status"); r.Code != 0 {
			t.Fatalf("PC B sync status failed: %s", r.Stderr)
		} else if !strings.Contains(r.Stdout, `"reachable":true`) || !strings.Contains(r.Stdout, `"has_remote":true`) {
			t.Fatalf("unexpected PC B sync status: %s", r.Stdout)
		}

		if r := pcB.runWith("", env, "", "--json", "sync", "pull"); r.Code != 0 {
			t.Fatalf("PC B sync pull failed: %s", r.Stderr)
		}

		if r := pcB.runWith("", env, "", "entity", "get", "10.10.1.1"); r.Code != 0 || !strings.Contains(r.Stdout, "name=alpha") {
			t.Fatalf("PC B missing alpha via alias: code=%d out=%q err=%s", r.Code, r.Stdout, r.Stderr)
		}
		if r := pcB.runWith("", env, "", "rule", "list"); r.Code != 0 || !strings.Contains(r.Stdout, "ssh-rule") {
			t.Fatalf("PC B missing ssh-rule: code=%d out=%q err=%s", r.Code, r.Stdout, r.Stderr)
		}
		if r := pcB.runWith("", env, "", "exec", "--env", "P={{secret:db_pass}}", "--", "sh", "-c", `printf "got=%s" "$P"`); r.Code != 0 || r.Stdout != "got=[REDACTED:db_pass]" {
			t.Fatalf("PC B exec with bootstrapped secret failed: code=%d out=%q err=%s", r.Code, r.Stdout, r.Stderr)
		}
		if gotDevB := readDeviceID(t, pcB.dataDir); gotDevB != devB {
			t.Fatalf("PC B device_id overwritten by pull: got %q want %q", gotDevB, devB)
		}
		if r := pcB.runWith("", env, "", "--json", "index"); r.Code != 0 || !strings.Contains(r.Stdout, `"device_id":"`+devB+`"`) {
			t.Fatalf("PC B index device_id mismatch: %s", r.Stdout)
		}
	})

	t.Run("S3ConcurrentOfflineEditsTombstonesAndVaultLWWMerge", func(t *testing.T) {
		const sharedPW = "s3-sync-shared-pass"
		s3Mem, s3Srv := startAcceptanceS3Server(t)

		makeS3Config := func(h *acceptanceHarness) {
			writeConfigFile(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[secrets]
unlock_method = "passphrase"

[sync]
backend = "s3"
auto_sync_on_digest = false
encrypt_remote_db = true
s3_endpoint = %q
s3_region = "us-east-1"
s3_bucket = "cortex-bkt"
s3_prefix = "acc/"
s3_use_path_style = true
`, h.dataDir, s3Srv.URL))
		}

		pcA := newAcceptanceHarness(t, cortexBin)
		pcB := newAcceptanceHarness(t, cortexBin)
		makeS3Config(pcA)
		makeS3Config(pcB)
		if r := pcA.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcB.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}

		env := []string{
			"CORTEX_PASSPHRASE=" + sharedPW,
			"CORTEX_S3_ACCESS_KEY=AKIAACCEPTANCE",
			"CORTEX_S3_SECRET_KEY=secret-acceptance-key",
		}

		// Initial baseline synced on both PC A and PC B.
		if r := pcA.runWith("", env, "", "entity", "set", "shared-gw", "--type", "router", "--summary", "Initial GW"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcA.runWith("", env, "", "entity", "set", "to-delete", "--type", "host", "--summary", "Ephemeral host"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcA.runWith("", env, "old-shared-secret-val", "secret", "set", "old_shared", "--stdin"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcA.runWith("", env, "", "sync", "push"); r.Code != 0 {
			t.Fatalf("baseline A push failed: %s", r.Stderr)
		}
		if r := pcB.runWith("", env, "", "sync", "pull"); r.Code != 0 {
			t.Fatalf("baseline B pull failed: %s", r.Stderr)
		}

		// Offline edits on PC A (older timestamps).
		if r := pcA.runWith("", env, "", "entity", "set", "shared-gw", "--type", "router", "--summary", "GW from A older"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcA.runWith("", env, "", "entity", "set", "pc-a-host", "--type", "host", "--summary", "Host created on A"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcA.runWith("", env, "", "entity", "set", "to-delete", "--type", "host", "--summary", "A touched before B delete"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcA.runWith("", env, "secret-a-val", "secret", "set", "secret_a", "--allow-bin", "sh", "--stdin"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcA.runWith("", env, "", "secret", "delete", "old_shared"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}

		time.Sleep(20 * time.Millisecond)

		// Concurrent offline edits on PC B (newer timestamps win LWW conflicts & tombstones).
		if r := pcB.runWith("", env, "", "entity", "set", "shared-gw", "--type", "router", "--summary", "GW from B newer"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcB.runWith("", env, "", "entity", "set", "pc-b-host", "--type", "host", "--summary", "Host created on B"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcB.runWith("", env, "", "entity", "delete", "to-delete"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcB.runWith("", env, "secret-b-val", "secret", "set", "secret_b", "--allow-bin", "sh", "--stdin"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}

		// Sync: A pushes -> B pushes (pulls A, merges, pushes merged) -> A pulls.
		if r := pcA.runWith("", env, "", "sync", "push"); r.Code != 0 {
			t.Fatalf("PC A push failed: %s", r.Stderr)
		}
		if r := pcB.runWith("", env, "", "sync", "push"); r.Code != 0 {
			t.Fatalf("PC B push failed: %s", r.Stderr)
		}
		if r := pcA.runWith("", env, "", "sync", "pull"); r.Code != 0 {
			t.Fatalf("PC A pull failed: %s", r.Stderr)
		}

		// Verify identical converged state across both PCs.
		for name, pc := range map[string]*acceptanceHarness{"PC A": pcA, "PC B": pcB} {
			for _, ent := range []string{"pc-a-host", "pc-b-host"} {
				if r := pc.runWith("", env, "", "entity", "get", ent); r.Code != 0 {
					t.Fatalf("%s missing %s: %s", name, ent, r.Stderr)
				}
			}
			if r := pc.runWith("", env, "", "recall", "GW from B newer"); r.Code != 0 || !strings.Contains(r.Stdout, "shared-gw") {
				t.Fatalf("%s LWW winner shared-gw missing from recall: code=%d out=%q", name, r.Code, r.Stdout)
			}
			if r := pc.runWith("", env, "", "entity", "get", "to-delete"); r.Code != 1 {
				t.Fatalf("%s expected to-delete tombstoned (exit 1), got %d (%q)", name, r.Code, r.Stdout)
			}
			if r := pc.runWith("", env, "", "recall", "Ephemeral host"); r.Code != 0 || strings.Contains(r.Stdout, "to-delete") {
				t.Fatalf("%s tombstoned entity leaked in recall: %q", name, r.Stdout)
			}
			if r := pc.runWith("", env, "", "secret", "list"); r.Code != 0 ||
				!strings.Contains(r.Stdout, "secret_a") ||
				!strings.Contains(r.Stdout, "secret_b") ||
				strings.Contains(r.Stdout, "old_shared") {
				t.Fatalf("%s unexpected secret list after LWW vault merge: %q", name, r.Stdout)
			}
			if r := pc.runWith("", env, "", "exec", "--env", "A={{secret:secret_a}}", "--env", "B={{secret:secret_b}}", "--", "sh", "-c", `printf "%s:%s" "$A" "$B"`); r.Code != 0 || r.Stdout != "[REDACTED:secret_a]:[REDACTED:secret_b]" {
				t.Fatalf("%s exec merged secrets failed: code=%d out=%q err=%s", name, r.Code, r.Stdout, r.Stderr)
			}
			if r := pc.runWith("", env, "", "exec", "--env", "O={{secret:old_shared}}", "--", "sh", "-c", "true"); r.Code != 3 {
				t.Fatalf("%s expected exit 3 for tombstoned old_shared, got %d", name, r.Code)
			}
		}

		// Verify S3 objects never contain plaintext secrets.
		s3Mem.mu.Lock()
		for objPath, raw := range s3Mem.objects {
			for _, sec := range []string{"secret-a-val", "secret-b-val", "old-shared-secret-val"} {
				if bytes.Contains(raw, []byte(sec)) {
					t.Fatalf("S3 object %s leaked plaintext secret %q!", objPath, sec)
				}
			}
			if strings.HasSuffix(objPath, ".enc") && !bytes.HasPrefix(raw, []byte("CRTXV1")) {
				t.Fatalf("S3 encrypted object %s missing CRTXV1 header", objPath)
			}
		}
		s3Mem.mu.Unlock()
	})

	t.Run("TursoSyncModesAndAutoSyncOnDigest", func(t *testing.T) {
		const sharedPW = "turso-sync-shared-pass"
		const tursoTok = "turso-acceptance-token"
		tursoMem, tursoSrv := startAcceptanceTursoServer(t, tursoTok)

		// Mock Ollama worker for auto_sync_on_digest test.
		ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": map[string]any{
					"content": `{"entities_upsert":[{"canonical_name":"turso-auto-node","type":"host","summary":"Auto-pushed from digest","confidence":0.95}],"rules_upsert":[],"lessons_learned":[],"refinements":[]}`,
				},
			})
		}))
		defer ollamaSrv.Close()

		for _, encryptDB := range []bool{false, true} {
			t.Run(fmt.Sprintf("encrypt_remote_db=%t", encryptDB), func(t *testing.T) {
				tursoMem.reset()

				makeTursoCfg := func(h *acceptanceHarness) {
					writeConfigFile(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[pipeline]
worker_provider = "ollama"
worker_model = "llama3.2"
worker_base_url = %q

[secrets]
unlock_method = "passphrase"

[sync]
backend = "turso"
auto_sync_on_digest = true
encrypt_remote_db = %t
turso_url = %q
turso_auth_token_env = "CORTEX_TURSO_TOKEN"
`, h.dataDir, ollamaSrv.URL, encryptDB, tursoSrv.URL))
				}

				pcA := newAcceptanceHarness(t, cortexBin)
				pcB := newAcceptanceHarness(t, cortexBin)
				makeTursoCfg(pcA)
				makeTursoCfg(pcB)
				if r := pcA.run("", "init"); r.Code != 0 {
					t.Fatal(r.Stderr)
				}
				if r := pcB.run("", "init"); r.Code != 0 {
					t.Fatal(r.Stderr)
				}

				env := []string{
					"CORTEX_PASSPHRASE=" + sharedPW,
					"CORTEX_TURSO_TOKEN=" + tursoTok,
				}

				// PC A sets secret and runs digest (which triggers auto_sync_on_digest push to Turso).
				if r := pcA.runWith("", env, "turso-secret-val", "secret", "set", "turso_key", "--stdin"); r.Code != 0 {
					t.Fatal(r.Stderr)
				}
				if r := pcA.runWith("", env, "discovered turso-auto-node", "ingest", "--harness", "generic", "--session", "s-t", "--stdin"); r.Code != 0 {
					t.Fatal(r.Stderr)
				}
				res := pcA.runWith("", env, "", "--json", "digest", "--now")
				if res.Code != 0 {
					t.Fatalf("digest failed (code=%d): stdout=%s stderr=%s", res.Code, res.Stdout, res.Stderr)
				}
				if !strings.Contains(res.Stdout, `"auto_synced":true`) {
					t.Fatalf("expected auto_synced=true, got %s (stderr=%s)", res.Stdout, res.Stderr)
				}

				// PC B checks sync status and pulls from Turso.
				if r := pcB.runWith("", env, "", "--json", "sync", "status"); r.Code != 0 || !strings.Contains(r.Stdout, `"has_remote":true`) {
					t.Fatalf("PC B turso sync status = (code=%d out=%s err=%s)", r.Code, r.Stdout, r.Stderr)
				}
				if r := pcB.runWith("", env, "", "sync", "pull"); r.Code != 0 {
					t.Fatalf("PC B turso sync pull failed: %s", r.Stderr)
				}
				if r := pcB.runWith("", env, "", "entity", "get", "turso-auto-node"); r.Code != 0 || !strings.Contains(r.Stdout, "Auto-pushed from digest") {
					t.Fatalf("PC B missing digested entity after turso pull: code=%d out=%q", r.Code, r.Stdout)
				}
				if r := pcB.runWith("", env, "", "secret", "list"); r.Code != 0 || !strings.Contains(r.Stdout, "turso_key") {
					t.Fatalf("PC B missing turso_key after pull: code=%d out=%q", r.Code, r.Stdout)
				}

				// Verify Turso vault blob is strictly ciphertext and encrypted sync blob hides entity text when encryptDB=true.
				tursoMem.mu.Lock()
				vb := tursoMem.vaultBlobs["primary"][0]
				if strings.Contains(vb, "turso-secret-val") {
					t.Fatalf("Turso vault blob leaked plaintext!")
				}
				if encryptDB && strings.Contains(tursoMem.syncBlobs["primary"], "turso-auto-node") {
					t.Fatalf("Turso encrypted sync blob leaked plaintext!")
				}
				tursoMem.mu.Unlock()
			})
		}
	})

	t.Run("TursoPlaintextCanonicalNameCollisionPushAndPull", func(t *testing.T) {
		const tursoTok = "turso-collision-tok"
		tursoMem, tursoSrv := startAcceptanceTursoServer(t, tursoTok)
		defer func() { _ = tursoMem }()

		makeCfg := func(h *acceptanceHarness) {
			writeConfigFile(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[sync]
backend = "turso"
auto_sync_on_digest = false
encrypt_remote_db = false
turso_url = %q
turso_auth_token_env = "CORTEX_TURSO_TOKEN"
`, h.dataDir, tursoSrv.URL))
		}

		pcA := newAcceptanceHarness(t, cortexBin)
		pcB := newAcceptanceHarness(t, cortexBin)
		makeCfg(pcA)
		makeCfg(pcB)
		if r := pcA.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		if r := pcB.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}

		env := []string{"CORTEX_TURSO_TOKEN=" + tursoTok}

		// PC A creates colliding-box (older) with alias 10.1.1.1.
		if r := pcA.runWith("", env, "", "entity", "set", "colliding-box", "--type", "host", "--summary", "from A older", "--alias", "10.1.1.1"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		time.Sleep(20 * time.Millisecond)
		// PC B creates colliding-box (newer, different ULID) with alias 10.2.2.2.
		if r := pcB.runWith("", env, "", "entity", "set", "colliding-box", "--type", "host", "--summary", "from B newer", "--alias", "10.2.2.2"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}

		// A pushes, then B pushes (pulls A, resolves canonical_name collision, deletes loser row in Turso without UNIQUE violation), then A pulls.
		if r := pcA.runWith("", env, "", "sync", "push"); r.Code != 0 {
			t.Fatalf("PC A turso push failed: %s", r.Stderr)
		}
		if r := pcB.runWith("", env, "", "sync", "push"); r.Code != 0 {
			t.Fatalf("PC B turso push with canonical_name collision failed: %s", r.Stderr)
		}
		if r := pcA.runWith("", env, "", "sync", "pull"); r.Code != 0 {
			t.Fatalf("PC A turso pull failed: %s", r.Stderr)
		}

		for label, pc := range map[string]*acceptanceHarness{"PC A": pcA, "PC B": pcB} {
			for _, q := range []string{"colliding-box", "10.1.1.1", "10.2.2.2"} {
				if r := pc.runWith("", env, "", "entity", "get", q); r.Code != 0 || !strings.Contains(r.Stdout, "from B newer") {
					t.Fatalf("%s entity get %s failed: code=%d out=%q err=%s", label, q, r.Code, r.Stdout, r.Stderr)
				}
			}
			if r := pc.runWith("", env, "", "recall", "from B newer"); r.Code != 0 || !strings.Contains(r.Stdout, "colliding-box") {
				t.Fatalf("%s recall failed: code=%d out=%q", label, r.Code, r.Stdout)
			}
		}
	})

	t.Run("MutualCanonicalNameSwapAndIDOrderedRename", func(t *testing.T) {
		const tursoTok = "turso-swap-tok"
		tursoMem, tursoSrv := startAcceptanceTursoServer(t, tursoTok)

		makeCfg := func(h *acceptanceHarness) {
			writeConfigFile(t, h, fmt.Sprintf(`[core]
data_dir = %q
output_default = "compact"

[sync]
backend = "turso"
auto_sync_on_digest = false
encrypt_remote_db = false
turso_url = %q
turso_auth_token_env = "CORTEX_TURSO_TOKEN"
`, h.dataDir, tursoSrv.URL))
		}

		pcA := newAcceptanceHarness(t, cortexBin)
		makeCfg(pcA)
		if r := pcA.run("", "init"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		env := []string{"CORTEX_TURSO_TOKEN=" + tursoTok}

		if r := pcA.runWith("", env, "", "--json", "entity", "set", "alpha", "--type", "host", "--summary", "Alpha host"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		var detA struct {
			Entity struct {
				ID string `json:"id"`
			} `json:"entity"`
		}
		_ = json.Unmarshal([]byte(pcA.runWith("", env, "", "--json", "entity", "get", "alpha").Stdout), &detA)

		if r := pcA.runWith("", env, "", "--json", "entity", "set", "beta", "--type", "host", "--summary", "Beta host"); r.Code != 0 {
			t.Fatal(r.Stderr)
		}
		var detB struct {
			Entity struct {
				ID string `json:"id"`
			} `json:"entity"`
		}
		_ = json.Unmarshal([]byte(pcA.runWith("", env, "", "--json", "entity", "get", "beta").Stdout), &detB)

		if r := pcA.runWith("", env, "", "sync", "push"); r.Code != 0 {
			t.Fatalf("initial push failed: %s", r.Stderr)
		}

		// 1. Mutual swap on remote: alpha <-> beta (same IDs, swapped canonical_name, newer updated_at).
		tursoMem.mu.Lock()
		tursoMem.entities[detA.Entity.ID][1] = accHranaValue{Type: "text", Value: "beta"}
		tursoMem.entities[detA.Entity.ID][9] = accHranaValue{Type: "text", Value: "2099-01-01T00:00:00.000000Z"}
		tursoMem.entities[detB.Entity.ID][1] = accHranaValue{Type: "text", Value: "alpha"}
		tursoMem.entities[detB.Entity.ID][9] = accHranaValue{Type: "text", Value: "2099-01-01T00:00:00.000000Z"}
		tursoMem.mu.Unlock()

		if r := pcA.runWith("", env, "", "sync", "pull"); r.Code != 0 {
			t.Fatalf("mutual swap sync pull failed: %s", r.Stderr)
		}
		if r := pcA.runWith("", env, "", "--json", "entity", "get", "alpha"); r.Code != 0 || !strings.Contains(r.Stdout, detB.Entity.ID) {
			t.Fatalf("expected alpha -> %s after swap, got code=%d out=%s", detB.Entity.ID, r.Code, r.Stdout)
		}
		if r := pcA.runWith("", env, "", "--json", "entity", "get", "beta"); r.Code != 0 || !strings.Contains(r.Stdout, detA.Entity.ID) {
			t.Fatalf("expected beta -> %s after swap, got code=%d out=%s", detA.Entity.ID, r.Code, r.Stdout)
		}

		// 2. ID-ordered rename: detA (smaller ULID, currently "beta") -> "alpha", detB (larger ULID, currently "alpha") -> "gamma".
		tursoMem.mu.Lock()
		tursoMem.entities[detA.Entity.ID][1] = accHranaValue{Type: "text", Value: "alpha"}
		tursoMem.entities[detA.Entity.ID][9] = accHranaValue{Type: "text", Value: "2099-02-01T00:00:00.000000Z"}
		tursoMem.entities[detB.Entity.ID][1] = accHranaValue{Type: "text", Value: "gamma"}
		tursoMem.entities[detB.Entity.ID][9] = accHranaValue{Type: "text", Value: "2099-02-01T00:00:00.000000Z"}
		tursoMem.mu.Unlock()

		if r := pcA.runWith("", env, "", "sync", "pull"); r.Code != 0 {
			t.Fatalf("ID-ordered rename sync pull failed: %s", r.Stderr)
		}
		if r := pcA.runWith("", env, "", "--json", "entity", "get", "alpha"); r.Code != 0 || !strings.Contains(r.Stdout, detA.Entity.ID) {
			t.Fatalf("expected alpha -> %s after ID-ordered rename, got code=%d out=%s", detA.Entity.ID, r.Code, r.Stdout)
		}
		if r := pcA.runWith("", env, "", "--json", "entity", "get", "gamma"); r.Code != 0 || !strings.Contains(r.Stdout, detB.Entity.ID) {
			t.Fatalf("expected gamma -> %s after ID-ordered rename, got code=%d out=%s", detB.Entity.ID, r.Code, r.Stdout)
		}
		if r := pcA.runWith("", env, "", "entity", "get", "beta"); r.Code != 1 {
			t.Fatalf("expected old name beta to no longer exist, got code=%d out=%s", r.Code, r.Stdout)
		}
	})
}
