package sync

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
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

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
	"github.com/The-darknova/agent-cortex/internal/vault"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func testPassFn(pw string) PassphraseProvider {
	return func() ([]byte, error) {
		return []byte(pw), nil
	}
}

func TestLWWMergeCollisionRemapTombstonesAndFKApply(t *testing.T) {
	ctx := context.Background()

	// PC A: creates entity jena (id=E_A, updated T1, dev=DEV_A), alias 10.45.0.21 -> E_A,
	// relation E_A -> E_OTHER, rule R1 (to be deleted by PC B), and entity onlyA.
	dirA := t.TempDir()
	csA, err := store.OpenCortex(dirA)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = csA.Close() }()

	dirB := t.TempDir()
	csB, err := store.OpenCortex(dirB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = csB.Close() }()

	// Seed shared entity "switch" with identical ID on both via deterministic snapshot construction,
	// plus colliding canonical_name "jena" with distinct IDs!
	t1 := "2026-01-01T10:00:00.000000Z"
	t2 := "2026-01-01T11:00:00.000000Z"
	t3 := "2026-01-01T12:00:00.000000Z"
	delTS := t3

	local := &SyncSnapshot{
		SchemaVersion: 1,
		DeviceID:      "DEV_A",
		Entities: []store.Entity{
			{ID: "E_A", CanonicalName: "jena", Type: "host", Summary: "older jena", Attributes: map[string]string{"os": "arch"}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_A", CreatedAt: t1, UpdatedAt: t1},
			{ID: "E_SWITCH", CanonicalName: "switch", Type: "net", Summary: "core switch", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_A", CreatedAt: t1, UpdatedAt: t1},
			{ID: "E_ONLY_A", CanonicalName: "node-a", Type: "host", Summary: "only on A", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_A", CreatedAt: t1, UpdatedAt: t1},
			// Tie-break test: same timestamp t2, DEV_A < DEV_B
			{ID: "E_TIE", CanonicalName: "tie-node", Type: "host", Summary: "from A", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_A", CreatedAt: t2, UpdatedAt: t2},
		},
		Aliases: []store.EntityAlias{
			{Alias: "10.45.0.21", EntityID: "E_A", UpdatedAt: t1, DeviceID: "DEV_A"},
		},
		Relations: []store.Relation{
			{ID: "REL_A", FromEntityID: "E_A", RelationType: "connects_to", ToEntityID: "E_SWITCH", Metadata: map[string]any{}, DeviceID: "DEV_A", UpdatedAt: t1},
			// Self-collapsing relation after E_A -> E_B remap
			{ID: "REL_SELF", FromEntityID: "E_A", RelationType: "alias_of", ToEntityID: "E_B", Metadata: map[string]any{}, DeviceID: "DEV_A", UpdatedAt: t1},
		},
		Rules: []store.Rule{
			{ID: "RULE_DEL", Category: "preference", Title: "Old rule", Content: "to be deleted", Scope: "global", Confidence: 1, Source: "user_direct", Status: "active", DeviceID: "DEV_A", CreatedAt: t1, UpdatedAt: t1},
		},
	}
	// Persist local into csA first so ApplyMergedSnapshot must safely handle loser E_A in SQLite with FK=ON!
	if err := csA.ApplyMergedSnapshot(ctx, MergeSnapshots(local, nil), ""); err != nil {
		t.Fatalf("seed csA: %v", err)
	}

	remote := &SyncSnapshot{
		SchemaVersion: 1,
		DeviceID:      "DEV_B",
		Entities: []store.Entity{
			{ID: "E_B", CanonicalName: "jena", Type: "host", Summary: "newer jena", Attributes: map[string]string{"os": "nixos"}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_B", CreatedAt: t2, UpdatedAt: t2},
			{ID: "E_ONLY_B", CanonicalName: "node-b", Type: "host", Summary: "only on B", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_B", CreatedAt: t2, UpdatedAt: t2},
			{ID: "E_TIE", CanonicalName: "tie-node", Type: "host", Summary: "from B wins tie", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_B", CreatedAt: t2, UpdatedAt: t2},
		},
		Aliases: []store.EntityAlias{
			{Alias: "jena.lan", EntityID: "E_B", UpdatedAt: t2, DeviceID: "DEV_B"},
		},
		Rules: []store.Rule{
			{ID: "RULE_DEL", Category: "preference", Title: "Old rule", Content: "to be deleted", Scope: "global", Confidence: 1, Source: "user_direct", Status: "active", DeviceID: "DEV_B", CreatedAt: t1, UpdatedAt: t3, DeletedAt: &delTS},
		},
	}

	merged := MergeSnapshots(local, remote)
	if len(merged.LoserEntityIDs) != 1 || merged.LoserEntityIDs[0] != "E_A" {
		t.Fatalf("LoserEntityIDs = %v, want [E_A]", merged.LoserEntityIDs)
	}
	if err := csA.ApplyMergedSnapshot(ctx, merged, "last_pull_at"); err != nil {
		t.Fatalf("ApplyMergedSnapshot: %v", err)
	}

	// Verify E_B won canonical_name "jena" and alias 10.45.0.21 remapped to E_B
	jena, err := csA.GetEntity(ctx, "10.45.0.21")
	if err != nil || jena.Entity.ID != "E_B" || jena.Entity.Summary != "newer jena" {
		t.Fatalf("jena after merge = (%+v, %v)", jena, err)
	}
	if len(jena.Aliases) != 2 || len(jena.Relations) != 1 || jena.Relations[0].ID != "REL_A" {
		t.Fatalf("remapped aliases/relations wrong: %+v", jena)
	}
	// Tie-break winner DEV_B
	tie, err := csA.GetEntity(ctx, "tie-node")
	if err != nil || tie.Entity.Summary != "from B wins tie" {
		t.Fatalf("tie-break failed: (%+v, %v)", tie, err)
	}
	// Distinct entities from both A and B present
	if _, err := csA.GetEntity(ctx, "node-a"); err != nil {
		t.Fatalf("missing node-a: %v", err)
	}
	if _, err := csA.GetEntity(ctx, "node-b"); err != nil {
		t.Fatalf("missing node-b: %v", err)
	}
	// Deleted rule tombstone propagated
	if rules, err := csA.ListRules(ctx, "", "all"); err != nil || len(rules) != 0 {
		t.Fatalf("tombstoned rule leaked: %+v (err=%v)", rules, err)
	}
	// Local device_id preserved
	if devMeta, ok, _ := csA.GetSyncMeta(ctx, "device_id"); !ok || devMeta != csA.DeviceID() {
		t.Fatalf("local device_id overwritten: got %q, want %q", devMeta, csA.DeviceID())
	}
}

// --- In-process S3 Mock Server (validates AWS SigV4 Authorization header presence) ---

type memS3Server struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newMemS3Server() (*memS3Server, *httptest.Server) {
	s := &memS3Server{objects: make(map[string][]byte)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIA") {
			http.Error(w, "missing/bad SigV4 header", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			s.objects[r.URL.Path] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := s.objects[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	return s, srv
}

// --- In-process SSH+SFTP Server ---

func startTestSFTPServer(t *testing.T, rootDir string) (addr string, hostPub ssh.PublicKey, clientSigner ssh.Signer) {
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
	cSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	allowedPub := cSigner.PublicKey().Marshal()

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), allowedPub) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized key")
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

	return ln.Addr().String(), hostSigner.PublicKey(), cSigner
}

// --- In-process Turso /v2/pipeline Mock Server ---

type memTursoServer struct {
	mu         sync.Mutex
	meta       map[string]string
	vaultBlobs map[string][2]string // data_b64, sha256
	syncBlobs  map[string]string    // payload_b64
	entities   map[string][]hranaValue
	aliases    map[string][]hranaValue
	relations  map[string][]hranaValue
	rules      map[string][]hranaValue
}

func newMemTursoServer() (*memTursoServer, *httptest.Server) {
	m := &memTursoServer{
		meta:       make(map[string]string),
		vaultBlobs: make(map[string][2]string),
		syncBlobs:  make(map[string]string),
		entities:   make(map[string][]hranaValue),
		aliases:    make(map[string][]hranaValue),
		relations:  make(map[string][]hranaValue),
		rules:      make(map[string][]hranaValue),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/pipeline" {
			http.NotFound(w, r)
			return
		}
		var req hranaPipelineReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()

		var results []hranaRespItem
		for _, item := range req.Requests {
			if item.Type == "close" {
				results = append(results, hranaRespItem{Type: "ok"})
				continue
			}
			sql := strings.TrimSpace(item.Stmt.SQL)
			args := item.Stmt.Args
			var rows [][]hranaValue
			var stmtErr string
			switch {
			case sql == "BEGIN" || sql == "COMMIT":
			case strings.HasPrefix(sql, "CREATE TABLE"):
			case sql == "DELETE FROM relations":
				m.relations = map[string][]hranaValue{}
			case sql == "DELETE FROM entity_aliases":
				m.aliases = map[string][]hranaValue{}
			case sql == "DELETE FROM entities":
				m.entities = map[string][]hranaValue{}
			case sql == "DELETE FROM rules":
				m.rules = map[string][]hranaValue{}
			case strings.Contains(sql, "INSERT INTO cortex_sync_meta"):
				m.meta["manifest"] = valStr(args[0])
			case strings.Contains(sql, "SELECT value FROM cortex_sync_meta"):
				if v, ok := m.meta["manifest"]; ok {
					rows = [][]hranaValue{{textVal(v)}}
				}
			case strings.Contains(sql, "INSERT INTO cortex_vault_blobs"):
				m.vaultBlobs["primary"] = [2]string{valStr(args[0]), valStr(args[1])}
			case strings.Contains(sql, "SELECT data_b64, sha256 FROM cortex_vault_blobs"):
				if v, ok := m.vaultBlobs["primary"]; ok {
					rows = [][]hranaValue{{textVal(v[0]), textVal(v[1])}}
				}
			case strings.Contains(sql, "INSERT INTO cortex_sync_blobs"):
				m.syncBlobs["primary"] = valStr(args[0])
			case strings.Contains(sql, "SELECT payload_b64 FROM cortex_sync_blobs"):
				if v, ok := m.syncBlobs["primary"]; ok {
					rows = [][]hranaValue{{textVal(v)}}
				}
			case strings.Contains(sql, "INSERT INTO entities"):
				id := valStr(args[0])
				cname := valStr(args[1])
				for eid, erow := range m.entities {
					if eid != id && valStr(erow[1]) == cname {
						stmtErr = "UNIQUE constraint failed: entities.canonical_name"
						break
					}
				}
				if stmtErr == "" {
					m.entities[id] = append([]hranaValue(nil), args...)
				}
			case strings.Contains(sql, "FROM entities"):
				for _, r := range m.entities {
					rows = append(rows, r)
				}
			case strings.Contains(sql, "INSERT INTO entity_aliases"):
				m.aliases[valStr(args[0])] = append([]hranaValue(nil), args...)
			case strings.Contains(sql, "FROM entity_aliases"):
				for _, r := range m.aliases {
					rows = append(rows, r)
				}
			case strings.Contains(sql, "INSERT INTO relations"):
				m.relations[valStr(args[0])] = append([]hranaValue(nil), args...)
			case strings.Contains(sql, "FROM relations"):
				for _, r := range m.relations {
					rows = append(rows, r)
				}
			case strings.Contains(sql, "INSERT INTO rules"):
				m.rules[valStr(args[0])] = append([]hranaValue(nil), args...)
			case strings.Contains(sql, "FROM rules"):
				for _, r := range m.rules {
					rows = append(rows, r)
				}
			}
			if stmtErr != "" {
				results = append(results, hranaRespItem{
					Type: "error",
					Error: &struct {
						Message string `json:"message"`
					}{Message: stmtErr},
				})
				continue
			}
			results = append(results, hranaRespItem{
				Type: "ok",
				Response: &struct {
					Type   string `json:"type"`
					Result *struct {
						Cols []hranaCol     `json:"cols"`
						Rows [][]hranaValue `json:"rows"`
					} `json:"result"`
				}{
					Type: "execute",
					Result: &struct {
						Cols []hranaCol     `json:"cols"`
						Rows [][]hranaValue `json:"rows"`
					}{Rows: rows},
				},
			})
		}
		_ = json.NewEncoder(w).Encode(hranaPipelineResp{Results: results})
	}))
	return m, srv
}

func TestTwoPCSyncAcrossSSH_S3_AndTursoWithCiphertextVaultMerge(t *testing.T) {
	ctx := context.Background()
	sharedPW := "shared-multi-pc-pw"
	passFn := testPassFn(sharedPW)

	// Setup backends
	s3Mem, s3Srv := newMemS3Server()
	defer s3Srv.Close()
	t.Setenv("CORTEX_S3_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("CORTEX_S3_SECRET_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

	sftpRoot := t.TempDir()
	sshAddr, hostPub, clientSigner := startTestSFTPServer(t, sftpRoot)
	host, portStr, _ := net.SplitHostPort(sshAddr)
	sshPort, _ := strconv.Atoi(portStr)

	tursoMem, tursoSrv := newMemTursoServer()
	defer tursoSrv.Close()

	makeBackend := func(kind string, enc bool) SyncBackend {
		cfg := config.DefaultConfig().Sync
		cfg.Backend = kind
		cfg.EncryptRemoteDB = enc
		switch kind {
		case "s3":
			cfg.S3Endpoint = s3Srv.URL
			cfg.S3Bucket = "cortex-bucket"
			cfg.S3Region = "us-east-1"
			cfg.S3Prefix = "test/" + strconv.FormatBool(enc)
			cfg.S3UsePathStyle = true
			return NewS3Backend(cfg, passFn)
		case "ssh":
			cfg.SSHHost = host
			cfg.SSHPort = sshPort
			cfg.SSHUser = "tester"
			cfg.SSHRemoteDir = "sync-" + strconv.FormatBool(enc)
			b := NewSSHBackend(cfg, passFn)
			b.HostKeyCallback = ssh.FixedHostKey(hostPub)
			b.AuthMethods = []ssh.AuthMethod{ssh.PublicKeys(clientSigner)}
			return b
		case "turso":
			cfg.TursoURL = tursoSrv.URL
			return NewTursoBackend(cfg, passFn)
		default:
			t.Fatalf("unknown kind %s", kind)
			return nil
		}
	}

	for _, tc := range []struct {
		name string
		kind string
		enc  bool
	}{
		{"ssh_encrypted", "ssh", true},
		{"s3_encrypted", "s3", true},
		{"turso_encrypted", "turso", true},
		{"turso_plaintext_sql", "turso", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.kind == "turso" {
				// reset mock turso state per subtest
				tursoMem.mu.Lock()
				tursoMem.meta = map[string]string{}
				tursoMem.vaultBlobs = map[string][2]string{}
				tursoMem.syncBlobs = map[string]string{}
				tursoMem.entities = map[string][]hranaValue{}
				tursoMem.aliases = map[string][]hranaValue{}
				tursoMem.relations = map[string][]hranaValue{}
				tursoMem.rules = map[string][]hranaValue{}
				tursoMem.mu.Unlock()
			}

			dirA := t.TempDir()
			dirB := t.TempDir()
			csA, _ := store.OpenCortex(dirA)
			defer func() { _ = csA.Close() }()
			csB, _ := store.OpenCortex(dirB)
			defer func() { _ = csB.Close() }()

			cfgA := config.DefaultConfig()
			cfgA.Core.DataDir = dirA
			cfgB := config.DefaultConfig()
			cfgB.Core.DataDir = dirB

			t.Setenv("CORTEX_PASSPHRASE", sharedPW)

			// PC A creates entity_a + vault secret key_a
			sumA := "PC A service"
			_, _ = csA.SetEntity(ctx, store.SetEntityInput{CanonicalName: "svc-a", Type: "service", Summary: &sumA, Aliases: []string{"10.0.0.1"}})
			vA, err := vault.Open(filepath.Join(dirA, "vault.enc"), csA.DeviceID(), vault.PassphraseOptions{UnlockMethod: "passphrase", CreateIfMissing: true})
			if err != nil {
				t.Fatal(err)
			}
			_ = vA.Set("key_a", "secret_val_from_A", "prod", "desc A", nil, true, true, false)
			_ = vA.Save()
			vA.Close()

			// PC B concurrently edits entity_b + vault secret key_b
			sumB := "PC B service"
			_, _ = csB.SetEntity(ctx, store.SetEntityInput{CanonicalName: "svc-b", Type: "service", Summary: &sumB})
			vB, err := vault.Open(filepath.Join(dirB, "vault.enc"), csB.DeviceID(), vault.PassphraseOptions{UnlockMethod: "passphrase", CreateIfMissing: true})
			if err != nil {
				t.Fatal(err)
			}
			_ = vB.Set("key_b", "secret_val_from_B", "prod", "desc B", nil, true, true, false)
			_ = vB.Save()
			vB.Close()

			mgrA := NewManager(cfgA, csA, makeBackend(tc.kind, tc.enc), passFn)
			mgrB := NewManager(cfgB, csB, makeBackend(tc.kind, tc.enc), passFn)

			// A pushes, B pushes (merges A first without clobbering A!), A pulls
			if _, err := mgrA.Push(ctx); err != nil {
				t.Fatalf("A push: %v", err)
			}
			if _, err := mgrB.Push(ctx); err != nil {
				t.Fatalf("B push: %v", err)
			}
			if _, err := mgrA.Pull(ctx); err != nil {
				t.Fatalf("A pull: %v", err)
			}

			// Verify both A and B have both svc-a (with alias 10.0.0.1) and svc-b
			for label, cs := range map[string]*store.CortexStore{"A": csA, "B": csB} {
				if _, err := cs.GetEntity(ctx, "10.0.0.1"); err != nil {
					t.Fatalf("PC %s missing svc-a alias: %v", label, err)
				}
				if _, err := cs.GetEntity(ctx, "svc-b"); err != nil {
					t.Fatalf("PC %s missing svc-b: %v", label, err)
				}
			}

			// Verify both vaults contain key_a AND key_b
			for label, dir := range map[string]string{"A": dirA, "B": dirB} {
				v, err := vault.Open(filepath.Join(dir, "vault.enc"), "CHECK", vault.PassphraseOptions{UnlockMethod: "passphrase"})
				if err != nil {
					t.Fatalf("PC %s open vault: %v", label, err)
				}
				ea, okA := v.Get("key_a")
				eb, okB := v.Get("key_b")
				v.Close()
				if !okA || ea.Value != "secret_val_from_A" || !okB || eb.Value != "secret_val_from_B" {
					t.Fatalf("PC %s vault merge missing keys: okA=%v okB=%v", label, okA, okB)
				}
			}

			// Verify wire storage is strictly ciphertext for vault.enc and snapshot (when encrypted)
			switch tc.kind {
			case "s3":
				s3Mem.mu.Lock()
				for k, raw := range s3Mem.objects {
					if bytes.Contains(raw, []byte("secret_val_from_")) {
						t.Fatalf("S3 object %s leaked plaintext secret!", k)
					}
					if tc.enc && strings.HasSuffix(k, ".enc") && !bytes.HasPrefix(raw, []byte(vault.MagicHeader)) {
						t.Fatalf("S3 encrypted object %s missing CRTXV1 header", k)
					}
				}
				s3Mem.mu.Unlock()
			case "ssh":
				vRaw, _ := os.ReadFile(filepath.Join(sftpRoot, "sync-"+strconv.FormatBool(tc.enc), "vault.enc"))
				if !bytes.HasPrefix(vRaw, []byte(vault.MagicHeader)) || bytes.Contains(vRaw, []byte("secret_val_from_")) {
					t.Fatalf("SSH remote vault.enc not ciphertext!")
				}
			case "turso":
				tursoMem.mu.Lock()
				vb := tursoMem.vaultBlobs["primary"][0]
				if strings.Contains(vb, "secret_val_from_") {
					t.Fatalf("Turso vault blob leaked plaintext!")
				}
				if tc.enc && strings.Contains(tursoMem.syncBlobs["primary"], "svc-a") {
					t.Fatalf("Turso encrypted sync blob leaked plaintext!")
				}
				tursoMem.mu.Unlock()
			}
		})
	}
}

func TestTursoPlaintextPushCanonicalNameCollision(t *testing.T) {
	ctx := context.Background()
	tursoMem, tursoSrv := newMemTursoServer()
	defer tursoSrv.Close()

	cfgA := config.DefaultConfig()
	cfgA.Core.DataDir = t.TempDir()
	cfgA.Sync.Backend = "turso"
	cfgA.Sync.EncryptRemoteDB = false
	cfgA.Sync.TursoURL = tursoSrv.URL

	cfgB := config.DefaultConfig()
	cfgB.Core.DataDir = t.TempDir()
	cfgB.Sync.Backend = "turso"
	cfgB.Sync.EncryptRemoteDB = false
	cfgB.Sync.TursoURL = tursoSrv.URL

	csA, err := store.OpenCortex(cfgA.Core.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = csA.Close() }()
	csB, err := store.OpenCortex(cfgB.Core.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = csB.Close() }()

	// PC A creates older entity "shared-host"
	t1 := "2026-01-01T10:00:00.000000Z"
	t2 := "2026-01-01T12:00:00.000000Z"
	if err := csA.ApplyMergedSnapshot(ctx, &store.MergedSnapshotData{
		Entities: []store.Entity{{
			ID: "E_OLD", CanonicalName: "shared-host", Type: "host", Summary: "old summary",
			Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: csA.DeviceID(),
			CreatedAt: t1, UpdatedAt: t1,
		}},
		Aliases: []store.EntityAlias{{Alias: "10.0.0.99", EntityID: "E_OLD", UpdatedAt: t1, DeviceID: csA.DeviceID()}},
	}, ""); err != nil {
		t.Fatal(err)
	}

	// PC B creates newer entity "shared-host" under a distinct ID
	if err := csB.ApplyMergedSnapshot(ctx, &store.MergedSnapshotData{
		Entities: []store.Entity{{
			ID: "E_NEW", CanonicalName: "shared-host", Type: "host", Summary: "new summary",
			Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: csB.DeviceID(),
			CreatedAt: t2, UpdatedAt: t2,
		}},
	}, ""); err != nil {
		t.Fatal(err)
	}

	mgrA := NewManager(cfgA, csA, NewTursoBackend(cfgA.Sync, nil), nil)
	mgrB := NewManager(cfgB, csB, NewTursoBackend(cfgB.Sync, nil), nil)

	if _, err := mgrA.Push(ctx); err != nil {
		t.Fatalf("mgrA.Push: %v", err)
	}
	if _, err := mgrB.Push(ctx); err != nil {
		t.Fatalf("mgrB.Push (with canonical_name collision): %v", err)
	}
	if _, err := mgrA.Pull(ctx); err != nil {
		t.Fatalf("mgrA.Pull: %v", err)
	}

	// Stale E_OLD must not remain in Turso entities
	tursoMem.mu.Lock()
	entCount := len(tursoMem.entities)
	_, hasOld := tursoMem.entities["E_OLD"]
	_, hasNew := tursoMem.entities["E_NEW"]
	tursoMem.mu.Unlock()
	if entCount != 1 || hasOld || !hasNew {
		t.Fatalf("unexpected remote Turso entities: count=%d hasOld=%v hasNew=%v", entCount, hasOld, hasNew)
	}

	// PC A should resolve alias 10.0.0.99 -> E_NEW ("new summary")
	got, err := csA.GetEntity(ctx, "10.0.0.99")
	if err != nil || got.Entity.ID != "E_NEW" || got.Entity.Summary != "new summary" {
		t.Fatalf("PC A converged entity = (%+v, %v)", got, err)
	}
}

func TestSyncPullRejectsPlaintextDowngradeAndHashMismatch(t *testing.T) {
	ctx := context.Background()
	sharedPW := "integrity-test-pw"
	passFn := testPassFn(sharedPW)

	snap := &SyncSnapshot{
		SchemaVersion: SnapshotSchemaVersion,
		ExportedAt:    store.NowUTC(),
		DeviceID:      "DEV_A",
	}
	encSnap, err := encodeSnapshot(snap, true, passFn)
	if err != nil {
		t.Fatal(err)
	}
	plainSnap, err := encodeSnapshot(snap, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	validVault := []byte("CRTXV1-mock-vault-bytes")

	t.Run("s3", func(t *testing.T) {
		s3Mem, s3Srv := newMemS3Server()
		defer s3Srv.Close()
		t.Setenv("CORTEX_S3_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE")
		t.Setenv("CORTEX_S3_SECRET_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

		cfg := config.DefaultConfig().Sync
		cfg.Backend = "s3"
		cfg.EncryptRemoteDB = true
		cfg.S3Endpoint = s3Srv.URL
		cfg.S3Bucket = "bkt"
		cfg.S3Region = "us-east-1"
		cfg.S3Prefix = "sec"
		cfg.S3UsePathStyle = true
		be := NewS3Backend(cfg, passFn)

		// 1. manifest.encrypted == false rejected
		mBytes, _ := json.Marshal(Manifest{SchemaVersion: 1, Encrypted: false})
		s3Mem.objects["/bkt/sec/manifest.json"] = mBytes
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.encrypted is false") {
			t.Fatalf("expected manifest.encrypted rejection, got %v", err)
		}

		// 2. Only cortex-snapshot.json exists remotely
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true})
		s3Mem.objects["/bkt/sec/manifest.json"] = mBytes
		s3Mem.objects["/bkt/sec/cortex-snapshot.json"] = plainSnap
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "plaintext downgrade") {
			t.Fatalf("expected plaintext downgrade rejection, got %v", err)
		}

		// 3. Snapshot SHA-256 mismatch
		delete(s3Mem.objects, "/bkt/sec/cortex-snapshot.json")
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: strings.Repeat("0", 64)})
		s3Mem.objects["/bkt/sec/manifest.json"] = mBytes
		s3Mem.objects["/bkt/sec/cortex-snapshot.enc"] = encSnap
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "snapshot SHA-256 mismatch") {
			t.Fatalf("expected snapshot SHA-256 mismatch, got %v", err)
		}

		// 4. Vault SHA-256 mismatch
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: SHA256Hex(encSnap), VaultSHA256: strings.Repeat("a", 64)})
		s3Mem.objects["/bkt/sec/manifest.json"] = mBytes
		s3Mem.objects["/bkt/sec/vault.enc"] = validVault
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "vault.enc SHA-256 mismatch") {
			t.Fatalf("expected vault SHA-256 mismatch, got %v", err)
		}
	})

	t.Run("ssh", func(t *testing.T) {
		sftpRoot := t.TempDir()
		sshAddr, hostPub, clientSigner := startTestSFTPServer(t, sftpRoot)
		host, portStr, _ := net.SplitHostPort(sshAddr)
		sshPort, _ := strconv.Atoi(portStr)
		remoteDir := filepath.Join(sftpRoot, "sec")
		if err := os.MkdirAll(remoteDir, 0o700); err != nil {
			t.Fatal(err)
		}

		cfg := config.DefaultConfig().Sync
		cfg.Backend = "ssh"
		cfg.EncryptRemoteDB = true
		cfg.SSHHost = host
		cfg.SSHPort = sshPort
		cfg.SSHUser = "tester"
		cfg.SSHRemoteDir = "sec"
		be := NewSSHBackend(cfg, passFn)
		be.HostKeyCallback = ssh.FixedHostKey(hostPub)
		be.AuthMethods = []ssh.AuthMethod{ssh.PublicKeys(clientSigner)}

		// 1. manifest.encrypted == false rejected
		mBytes, _ := json.Marshal(Manifest{SchemaVersion: 1, Encrypted: false})
		_ = os.WriteFile(filepath.Join(remoteDir, "manifest.json"), mBytes, 0o600)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.encrypted is false") {
			t.Fatalf("expected manifest.encrypted rejection, got %v", err)
		}

		// 2. Only cortex-snapshot.json exists remotely
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true})
		_ = os.WriteFile(filepath.Join(remoteDir, "manifest.json"), mBytes, 0o600)
		_ = os.WriteFile(filepath.Join(remoteDir, "cortex-snapshot.json"), plainSnap, 0o600)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "plaintext downgrade") {
			t.Fatalf("expected plaintext downgrade rejection, got %v", err)
		}

		// 3. Snapshot SHA-256 mismatch
		_ = os.Remove(filepath.Join(remoteDir, "cortex-snapshot.json"))
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: strings.Repeat("0", 64)})
		_ = os.WriteFile(filepath.Join(remoteDir, "manifest.json"), mBytes, 0o600)
		_ = os.WriteFile(filepath.Join(remoteDir, "cortex-snapshot.enc"), encSnap, 0o600)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "snapshot SHA-256 mismatch") {
			t.Fatalf("expected snapshot SHA-256 mismatch, got %v", err)
		}

		// 4. Vault SHA-256 mismatch
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: SHA256Hex(encSnap), VaultSHA256: strings.Repeat("b", 64)})
		_ = os.WriteFile(filepath.Join(remoteDir, "manifest.json"), mBytes, 0o600)
		_ = os.WriteFile(filepath.Join(remoteDir, "vault.enc"), validVault, 0o600)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "vault.enc SHA-256 mismatch") {
			t.Fatalf("expected vault SHA-256 mismatch, got %v", err)
		}
	})

	t.Run("turso", func(t *testing.T) {
		tursoMem, tursoSrv := newMemTursoServer()
		defer tursoSrv.Close()

		cfg := config.DefaultConfig().Sync
		cfg.Backend = "turso"
		cfg.EncryptRemoteDB = true
		cfg.TursoURL = tursoSrv.URL
		be := NewTursoBackend(cfg, passFn)

		// 1. manifest.encrypted == false rejected
		mBytes, _ := json.Marshal(Manifest{SchemaVersion: 1, Encrypted: false})
		tursoMem.meta["manifest"] = string(mBytes)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.encrypted is false") {
			t.Fatalf("expected manifest.encrypted rejection, got %v", err)
		}

		// 2. Stored sha256 column mismatch on vault blob
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true})
		tursoMem.meta["manifest"] = string(mBytes)
		tursoMem.vaultBlobs["primary"] = [2]string{base64.StdEncoding.EncodeToString(validVault), strings.Repeat("c", 64)}
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "stored sha256") {
			t.Fatalf("expected stored sha256 mismatch, got %v", err)
		}

		// 3. Manifest vault SHA-256 mismatch
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, VaultSHA256: strings.Repeat("d", 64)})
		tursoMem.meta["manifest"] = string(mBytes)
		tursoMem.vaultBlobs["primary"] = [2]string{base64.StdEncoding.EncodeToString(validVault), SHA256Hex(validVault)}
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "against manifest") {
			t.Fatalf("expected manifest vault sha256 mismatch, got %v", err)
		}

		// 4. Snapshot SHA-256 mismatch
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, VaultSHA256: SHA256Hex(validVault), SnapshotSHA256: strings.Repeat("e", 64)})
		tursoMem.meta["manifest"] = string(mBytes)
		tursoMem.syncBlobs["primary"] = base64.StdEncoding.EncodeToString(encSnap)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "snapshot SHA-256 mismatch") {
			t.Fatalf("expected snapshot sha256 mismatch, got %v", err)
		}
	})
}
