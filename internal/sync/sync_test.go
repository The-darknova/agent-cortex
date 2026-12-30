package sync

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	"time"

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
			if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
				cur, exists := s.objects[r.URL.Path]
				if !exists || `"`+SHA256Hex(cur)+`"` != ifMatch {
					http.Error(w, "precondition failed", http.StatusPreconditionFailed)
					return
				}
			}
			if r.Header.Get("If-None-Match") == "*" {
				if _, exists := s.objects[r.URL.Path]; exists {
					http.Error(w, "precondition failed", http.StatusPreconditionFailed)
					return
				}
			}
			s.objects[r.URL.Path] = b
			w.Header().Set("ETag", `"`+SHA256Hex(b)+`"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := s.objects[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("ETag", `"`+SHA256Hex(b)+`"`)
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

type memTursoSnapshot struct {
	meta       map[string]string
	vaultBlobs map[string][2]string
	syncBlobs  map[string]string
	entities   map[string][]hranaValue
	aliases    map[string][]hranaValue
	relations  map[string][]hranaValue
	rules      map[string][]hranaValue
}

type memTursoServer struct {
	mu          sync.Mutex
	meta        map[string]string
	vaultBlobs  map[string][2]string // data_b64, sha256
	syncBlobs   map[string]string    // payload_b64
	entities    map[string][]hranaValue
	aliases     map[string][]hranaValue
	relations   map[string][]hranaValue
	rules       map[string][]hranaValue
	sqlLog      []string
	noMetaTable bool
	txSnap      *memTursoSnapshot
	nextBaton   int
}

func (m *memTursoServer) saveSnap() {
	s := &memTursoSnapshot{
		meta:       make(map[string]string, len(m.meta)),
		vaultBlobs: make(map[string][2]string, len(m.vaultBlobs)),
		syncBlobs:  make(map[string]string, len(m.syncBlobs)),
		entities:   make(map[string][]hranaValue, len(m.entities)),
		aliases:    make(map[string][]hranaValue, len(m.aliases)),
		relations:  make(map[string][]hranaValue, len(m.relations)),
		rules:      make(map[string][]hranaValue, len(m.rules)),
	}
	for k, v := range m.meta {
		s.meta[k] = v
	}
	for k, v := range m.vaultBlobs {
		s.vaultBlobs[k] = v
	}
	for k, v := range m.syncBlobs {
		s.syncBlobs[k] = v
	}
	for k, v := range m.entities {
		s.entities[k] = append([]hranaValue(nil), v...)
	}
	for k, v := range m.aliases {
		s.aliases[k] = append([]hranaValue(nil), v...)
	}
	for k, v := range m.relations {
		s.relations[k] = append([]hranaValue(nil), v...)
	}
	for k, v := range m.rules {
		s.rules[k] = append([]hranaValue(nil), v...)
	}
	m.txSnap = s
}

func (m *memTursoServer) restoreSnap() {
	if m.txSnap == nil {
		return
	}
	s := m.txSnap
	m.meta = s.meta
	m.vaultBlobs = s.vaultBlobs
	m.syncBlobs = s.syncBlobs
	m.entities = s.entities
	m.aliases = s.aliases
	m.relations = s.relations
	m.rules = s.rules
	m.txSnap = nil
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
		closed := false
		for _, item := range req.Requests {
			if item.Type == "close" {
				closed = true
				results = append(results, hranaRespItem{Type: "ok"})
				continue
			}
			sql := strings.TrimSpace(item.Stmt.SQL)
			m.sqlLog = append(m.sqlLog, sql)
			args := item.Stmt.Args
			var rows [][]hranaValue
			var stmtErr string
			affected := 1
			switch {
			case sql == "BEGIN" || sql == "BEGIN IMMEDIATE":
				m.saveSnap()
			case sql == "COMMIT":
				m.txSnap = nil
			case sql == "ROLLBACK":
				m.restoreSnap()
			case strings.HasPrefix(sql, "CREATE TABLE"):
			case sql == "DELETE FROM relations":
				m.relations = map[string][]hranaValue{}
			case strings.HasPrefix(sql, "DELETE FROM relations WHERE from_entity_id = ? OR to_entity_id = ?"):
				eid := valStr(args[0])
				for k, row := range m.relations {
					if valStr(row[1]) == eid || valStr(row[3]) == eid {
						delete(m.relations, k)
					}
				}
			case sql == "DELETE FROM entity_aliases":
				m.aliases = map[string][]hranaValue{}
			case strings.HasPrefix(sql, "DELETE FROM entity_aliases WHERE entity_id = ?"):
				eid := valStr(args[0])
				for k, row := range m.aliases {
					if valStr(row[1]) == eid {
						delete(m.aliases, k)
					}
				}
			case sql == "DELETE FROM entities":
				m.entities = map[string][]hranaValue{}
			case strings.HasPrefix(sql, "DELETE FROM entities WHERE id = ?"):
				delete(m.entities, valStr(args[0]))
			case sql == "DELETE FROM rules":
				m.rules = map[string][]hranaValue{}
			case strings.Contains(sql, "INSERT OR IGNORE INTO cortex_sync_meta"):
				if _, exists := m.meta["manifest"]; exists {
					affected = 0
				} else {
					m.meta["manifest"] = valStr(args[0])
					affected = 1
				}
			case strings.Contains(sql, "INSERT INTO cortex_sync_meta"):
				m.meta["manifest"] = valStr(args[0])
			case strings.Contains(sql, "UPDATE cortex_sync_meta SET value = ? WHERE key = 'manifest' AND value = ?"):
				if m.meta["manifest"] == valStr(args[1]) {
					m.meta["manifest"] = valStr(args[0])
					affected = 1
				} else {
					affected = 0
				}
			case strings.Contains(sql, "SELECT value FROM cortex_sync_meta"):
				if m.noMetaTable {
					stmtErr = "no such table: cortex_sync_meta"
					break
				}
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
						Cols             []hranaCol     `json:"cols"`
						Rows             [][]hranaValue `json:"rows"`
						AffectedRowCount int            `json:"affected_row_count"`
					} `json:"result"`
				}{
					Type: "execute",
					Result: &struct {
						Cols             []hranaCol     `json:"cols"`
						Rows             [][]hranaValue `json:"rows"`
						AffectedRowCount int            `json:"affected_row_count"`
					}{Rows: rows, AffectedRowCount: affected},
				},
			})
		}
		out := hranaPipelineResp{Results: results}
		if !closed {
			m.nextBaton++
			out.Baton = "baton-" + strconv.Itoa(m.nextBaton)
		}
		_ = json.NewEncoder(w).Encode(out)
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
				dir := filepath.Join(sftpRoot, "sync-"+strconv.FormatBool(tc.enc))
				mRaw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
				if err != nil {
					t.Fatalf("read SSH manifest.json: %v", err)
				}
				var m Manifest
				if err := json.Unmarshal(mRaw, &m); err != nil {
					t.Fatalf("decode SSH manifest.json: %v", err)
				}
				if m.VaultKey == "" {
					t.Fatalf("SSH manifest missing vault_key: %s", string(mRaw))
				}
				vRaw, err := os.ReadFile(filepath.Join(dir, m.VaultKey))
				if err != nil {
					t.Fatalf("read SSH vault blob %s: %v", m.VaultKey, err)
				}
				if !bytes.HasPrefix(vRaw, []byte(vault.MagicHeader)) || bytes.Contains(vRaw, []byte("secret_val_from_")) {
					t.Fatalf("SSH remote vault blob not ciphertext!")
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

func TestNoOpVaultMergeSkipsRewrite(t *testing.T) {
	pw := []byte("noop-vault-pw")
	passFn := func() ([]byte, error) { return append([]byte(nil), pw...), nil }
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")

	v, err := vault.Open(vaultPath, "DEV1", vault.PassphraseOptions{UnlockMethod: "passphrase", CreateIfMissing: true, Keyring: nil})
	if err != nil {
		t.Setenv("CORTEX_PASSPHRASE", string(pw))
		v, err = vault.Open(vaultPath, "DEV1", vault.PassphraseOptions{UnlockMethod: "passphrase", CreateIfMissing: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Set("k1", "v1", "global", "d", nil, true, true, false); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	// Encrypt identical payload with fresh random salt/nonce so ciphertext SHA-256 differs.
	localBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := vault.EnvelopeDecrypt(localBytes, pw)
	if err != nil {
		t.Fatal(err)
	}
	remoteBytes, err := vault.EnvelopeEncrypt(pt, pw)
	if err != nil {
		t.Fatal(err)
	}
	if SHA256Hex(localBytes) == SHA256Hex(remoteBytes) {
		t.Fatal("expected distinct ciphertexts due to random salt/nonce")
	}

	updated, err := MergeVaultFiles(vaultPath, remoteBytes, passFn)
	if err != nil {
		t.Fatalf("MergeVaultFiles: %v", err)
	}
	if updated {
		t.Fatal("expected updated=false when decrypted payloads are identical")
	}
	afterBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(localBytes, afterBytes) {
		t.Fatal("vault.enc was rewritten despite identical decrypted payload")
	}
}

func TestCaseOnlyAndUnicodeEntityMergeAndStore(t *testing.T) {
	ctx := context.Background()
	t1 := "2026-01-01T10:00:00.000000Z"
	t2 := "2026-01-01T11:00:00.000000Z"

	local := &SyncSnapshot{
		SchemaVersion: 1,
		DeviceID:      "DEV_A",
		Entities: []store.Entity{
			{ID: "E1", CanonicalName: "Homelab", Type: "env", Summary: "old", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_A", CreatedAt: t1, UpdatedAt: t1},
			{ID: "E3", CanonicalName: "Ärger", Type: "note", Summary: "old u", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_A", CreatedAt: t1, UpdatedAt: t1},
		},
	}
	remote := &SyncSnapshot{
		SchemaVersion: 1,
		DeviceID:      "DEV_B",
		Entities: []store.Entity{
			{ID: "E2", CanonicalName: "homelab", Type: "env", Summary: "new", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_B", CreatedAt: t2, UpdatedAt: t2},
			{ID: "E4", CanonicalName: "ärger", Type: "note", Summary: "new u", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_B", CreatedAt: t2, UpdatedAt: t2},
		},
	}
	merged := MergeSnapshots(local, remote)
	if len(merged.Entities) != 2 {
		t.Fatalf("expected 2 merged entities after case-folding, got %d: %+v", len(merged.Entities), merged.Entities)
	}

	// Local store Unicode case-folding.
	cs, err := store.OpenCortex(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	s1 := "upper"
	s2 := "lower"
	if _, err := cs.SetEntity(ctx, store.SetEntityInput{CanonicalName: "Ärger", Type: "note", Summary: &s1, Aliases: []string{"Ärger-Alias"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.SetEntity(ctx, store.SetEntityInput{CanonicalName: "ärger", Type: "note", Summary: &s2}); err != nil {
		t.Fatal(err)
	}
	ents, err := cs.ListEntities(ctx, "")
	if err != nil || len(ents) != 1 || ents[0].Summary != "lower" {
		t.Fatalf("expected single Unicode case-folded entity, got %+v (err=%v)", ents, err)
	}
	if got, err := cs.GetEntity(ctx, "ärger-alias"); err != nil || got.Entity.ID != ents[0].ID {
		t.Fatalf("expected lowercase non-ASCII alias lookup to succeed, got (%+v, %v)", got, err)
	}
	if got, err := cs.GetEntity(ctx, "ÄRGER-ALIAS"); err != nil || got.Entity.ID != ents[0].ID {
		t.Fatalf("expected uppercase non-ASCII alias lookup to succeed, got (%+v, %v)", got, err)
	}
}

func TestOptimisticPushConflictDetection(t *testing.T) {
	ctx := context.Background()
	snap := &SyncSnapshot{SchemaVersion: 1, ExportedAt: store.NowUTC(), DeviceID: "DEV_A"}

	t.Run("s3_412", func(t *testing.T) {
		s3Mem, s3Srv := newMemS3Server()
		defer s3Srv.Close()
		t.Setenv("CORTEX_S3_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE")
		t.Setenv("CORTEX_S3_SECRET_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

		cfg := config.DefaultConfig().Sync
		cfg.Backend = "s3"
		cfg.EncryptRemoteDB = false
		cfg.S3Endpoint = s3Srv.URL
		cfg.S3Bucket = "bkt"
		cfg.S3Region = "us-east-1"
		cfg.S3Prefix = "lock"
		cfg.S3UsePathStyle = true
		be := NewS3Backend(cfg, nil)

		vaultA := []byte("CRTXV1-vault-A")
		if err := be.ConditionalPush(ctx, snap, vaultA, &RemoteState{}); err != nil {
			t.Fatalf("initial push: %v", err)
		}
		stale, err := be.Pull(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Concurrent writer updates remote manifest and content-addressed blobs.
		snapB := &SyncSnapshot{SchemaVersion: 1, ExportedAt: store.NowUTC(), DeviceID: "DEV_B"}
		vaultB := []byte("CRTXV1-vault-B")
		if err := be.Push(ctx, snapB, vaultB); err != nil {
			t.Fatal(err)
		}
		s3Mem.mu.Lock()
		winnerManifestBytes := append([]byte(nil), s3Mem.objects["/bkt/lock/manifest.json"]...)
		var winnerManifest Manifest
		if err := json.Unmarshal(winnerManifestBytes, &winnerManifest); err != nil {
			s3Mem.mu.Unlock()
			t.Fatal(err)
		}
		winnerSnapBytes := append([]byte(nil), s3Mem.objects["/bkt/lock/"+winnerManifest.SnapshotKey]...)
		winnerVaultBytes := append([]byte(nil), s3Mem.objects["/bkt/lock/"+winnerManifest.VaultKey]...)
		s3Mem.mu.Unlock()

		// Losing writer attempts ConditionalPush with stale ETag.
		loserVault := []byte("CRTXV1-vault-LOSER")
		loserSnap := &SyncSnapshot{SchemaVersion: 1, ExportedAt: store.NowUTC(), DeviceID: "DEV_LOSER"}
		if err := be.ConditionalPush(ctx, loserSnap, loserVault, stale); !errors.Is(err, ErrSyncConflict) {
			t.Fatalf("expected ErrSyncConflict on stale ETag, got %v", err)
		}

		// Winner's manifest, snapshot blob, and vault blob must remain intact.
		s3Mem.mu.Lock()
		gotManifest := s3Mem.objects["/bkt/lock/manifest.json"]
		gotSnap := s3Mem.objects["/bkt/lock/"+winnerManifest.SnapshotKey]
		gotVault := s3Mem.objects["/bkt/lock/"+winnerManifest.VaultKey]
		s3Mem.mu.Unlock()
		if !bytes.Equal(gotManifest, winnerManifestBytes) || !bytes.Equal(gotSnap, winnerSnapBytes) || !bytes.Equal(gotVault, winnerVaultBytes) {
			t.Fatal("winner S3 manifest or content-addressed blobs mutated after 412 conflict")
		}
		pulled, err := be.Pull(ctx)
		if err != nil {
			t.Fatalf("pull after 412 conflict failed: %v", err)
		}
		if pulled.Snapshot == nil || pulled.Snapshot.DeviceID != "DEV_B" || !bytes.Equal(pulled.VaultBytes, vaultB) {
			t.Fatalf("unexpected winner state after 412 conflict: %+v", pulled)
		}
	})

	t.Run("ssh_manifest_and_lock", func(t *testing.T) {
		sftpRoot := t.TempDir()
		sshAddr, hostPub, clientSigner := startTestSFTPServer(t, sftpRoot)
		host, portStr, _ := net.SplitHostPort(sshAddr)
		sshPort, _ := strconv.Atoi(portStr)
		remoteDir := filepath.Join(sftpRoot, "lock")
		_ = os.MkdirAll(remoteDir, 0o700)

		cfg := config.DefaultConfig().Sync
		cfg.Backend = "ssh"
		cfg.EncryptRemoteDB = false
		cfg.SSHHost = host
		cfg.SSHPort = sshPort
		cfg.SSHUser = "tester"
		cfg.SSHRemoteDir = "lock"
		be := NewSSHBackend(cfg, nil)
		be.HostKeyCallback = ssh.FixedHostKey(hostPub)
		be.AuthMethods = []ssh.AuthMethod{ssh.PublicKeys(clientSigner)}

		if err := be.ConditionalPush(ctx, snap, nil, &RemoteState{}); err != nil {
			t.Fatalf("initial ssh push: %v", err)
		}
		stale, err := be.Pull(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Active lockfile blocks push.
		lockPath := filepath.Join(remoteDir, ".cortex-sync.lock")
		_ = os.WriteFile(lockPath, []byte("busy"), 0o600)
		if err := be.ConditionalPush(ctx, snap, nil, stale); !errors.Is(err, ErrSyncConflict) {
			t.Fatalf("expected ErrSyncConflict when lock exists, got %v", err)
		}
		_ = os.Remove(lockPath)
		// Stale timestamp triggers conflict after concurrent push.
		time.Sleep(5 * time.Millisecond)
		if err := be.Push(ctx, &SyncSnapshot{SchemaVersion: 1, ExportedAt: store.NowUTC(), DeviceID: "DEV_B"}, nil); err != nil {
			t.Fatal(err)
		}
		if err := be.ConditionalPush(ctx, snap, nil, stale); !errors.Is(err, ErrSyncConflict) {
			t.Fatalf("expected ErrSyncConflict on stale SSH manifest, got %v", err)
		}
	})

	t.Run("turso_cas_plaintext", func(t *testing.T) {
		tursoMem, tursoSrv := newMemTursoServer()
		defer tursoSrv.Close()
		cfg := config.DefaultConfig().Sync
		cfg.Backend = "turso"
		cfg.EncryptRemoteDB = false
		cfg.TursoURL = tursoSrv.URL
		be := NewTursoBackend(cfg, nil)

		now := store.NowUTC()
		snapA := &SyncSnapshot{
			SchemaVersion: 1, ExportedAt: now, DeviceID: "DEV_A",
			Entities: []store.Entity{{ID: "EA", CanonicalName: "a", Type: "host", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_A", CreatedAt: now, UpdatedAt: now}},
		}
		if err := be.ConditionalPush(ctx, snapA, []byte("CRTXV1-vA"), &RemoteState{}); err != nil {
			t.Fatalf("initial turso push: %v", err)
		}
		stale, err := be.Pull(ctx)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		snapB := &SyncSnapshot{
			SchemaVersion: 1, ExportedAt: store.NowUTC(), DeviceID: "DEV_B",
			Entities: []store.Entity{{ID: "EB", CanonicalName: "b", Type: "host", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_B", CreatedAt: now, UpdatedAt: now}},
			Rules:    []store.Rule{{ID: "RB", Category: "general", Title: "tb", Content: "cb", Scope: "global", Confidence: 1, Source: "user_direct", Status: "active", DeviceID: "DEV_B", CreatedAt: now, UpdatedAt: now}},
		}
		vaultB := []byte("CRTXV1-vB")
		if err := be.Push(ctx, snapB, vaultB); err != nil {
			t.Fatal(err)
		}
		tursoMem.mu.Lock()
		winManifest := tursoMem.meta["manifest"]
		winVault := tursoMem.vaultBlobs["primary"]
		tursoMem.sqlLog = nil
		tursoMem.mu.Unlock()

		snapLoser := &SyncSnapshot{
			SchemaVersion: 1, ExportedAt: store.NowUTC(), DeviceID: "DEV_LOSER",
			Entities: []store.Entity{{ID: "EL", CanonicalName: "loser", Type: "host", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_LOSER", CreatedAt: now, UpdatedAt: now}},
			Rules:    []store.Rule{{ID: "RL", Category: "general", Title: "tl", Content: "cl", Scope: "global", Confidence: 1, Source: "user_direct", Status: "active", DeviceID: "DEV_LOSER", CreatedAt: now, UpdatedAt: now}},
		}
		if err := be.ConditionalPush(ctx, snapLoser, []byte("CRTXV1-vL"), stale); !errors.Is(err, ErrSyncConflict) {
			t.Fatalf("expected ErrSyncConflict on stale Turso manifest, got %v", err)
		}
		tursoMem.mu.Lock()
		sawRollback := false
		for _, s := range tursoMem.sqlLog {
			if s == "ROLLBACK" {
				sawRollback = true
			}
		}
		_, hasLoserEnt := tursoMem.entities["EL"]
		_, hasLoserRule := tursoMem.rules["RL"]
		gotManifest := tursoMem.meta["manifest"]
		gotVault := tursoMem.vaultBlobs["primary"]
		tursoMem.mu.Unlock()
		if !sawRollback || hasLoserEnt || hasLoserRule || gotManifest != winManifest || gotVault != winVault {
			t.Fatalf("Turso plaintext state mutated on conflict: rollback=%v loserEnt=%v loserRule=%v manifestMatch=%v vaultMatch=%v",
				sawRollback, hasLoserEnt, hasLoserRule, gotManifest == winManifest, gotVault == winVault)
		}
	})

	t.Run("turso_cas_encrypted", func(t *testing.T) {
		tursoMem, tursoSrv := newMemTursoServer()
		defer tursoSrv.Close()
		passFn := testPassFn("turso-cas-enc-pw")
		cfg := config.DefaultConfig().Sync
		cfg.Backend = "turso"
		cfg.EncryptRemoteDB = true
		cfg.TursoURL = tursoSrv.URL
		be := NewTursoBackend(cfg, passFn)

		if err := be.ConditionalPush(ctx, snap, []byte("CRTXV1-evA"), &RemoteState{}); err != nil {
			t.Fatalf("initial encrypted turso push: %v", err)
		}
		stale, err := be.Pull(ctx)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		if err := be.Push(ctx, &SyncSnapshot{SchemaVersion: 1, ExportedAt: store.NowUTC(), DeviceID: "DEV_B"}, []byte("CRTXV1-evB")); err != nil {
			t.Fatal(err)
		}
		tursoMem.mu.Lock()
		winManifest := tursoMem.meta["manifest"]
		winSyncBlob := tursoMem.syncBlobs["primary"]
		winVault := tursoMem.vaultBlobs["primary"]
		tursoMem.sqlLog = nil
		tursoMem.mu.Unlock()

		if err := be.ConditionalPush(ctx, &SyncSnapshot{SchemaVersion: 1, ExportedAt: store.NowUTC(), DeviceID: "DEV_LOSER"}, []byte("CRTXV1-evL"), stale); !errors.Is(err, ErrSyncConflict) {
			t.Fatalf("expected ErrSyncConflict on stale encrypted Turso manifest, got %v", err)
		}
		tursoMem.mu.Lock()
		sawRollback := false
		for _, s := range tursoMem.sqlLog {
			if s == "ROLLBACK" {
				sawRollback = true
			}
		}
		gotManifest := tursoMem.meta["manifest"]
		gotSyncBlob := tursoMem.syncBlobs["primary"]
		gotVault := tursoMem.vaultBlobs["primary"]
		tursoMem.mu.Unlock()
		if !sawRollback || gotManifest != winManifest || gotSyncBlob != winSyncBlob || gotVault != winVault {
			t.Fatalf("Turso encrypted state mutated on conflict: rollback=%v manifestMatch=%v syncMatch=%v vaultMatch=%v",
				sawRollback, gotManifest == winManifest, gotSyncBlob == winSyncBlob, gotVault == winVault)
		}
	})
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

		// 0. Completely empty remote succeeds
		st, err := be.Pull(ctx)
		if err != nil || st.Snapshot != nil || len(st.VaultBytes) != 0 {
			t.Fatalf("expected empty remote pull to succeed, got (%+v, %v)", st, err)
		}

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

		// 5. Plaintext JSON disguised inside cortex-snapshot.enc with forged manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: SHA256Hex(plainSnap), VaultSHA256: SHA256Hex(validVault)})
		s3Mem.objects["/bkt/sec/manifest.json"] = mBytes
		s3Mem.objects["/bkt/sec/cortex-snapshot.enc"] = plainSnap
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "lacks CRTXV1 envelope") {
			t.Fatalf("expected CRTXV1 envelope rejection for disguised plaintext, got %v", err)
		}

		// 6. Missing manifest with encrypted snapshot present
		delete(s3Mem.objects, "/bkt/sec/manifest.json")
		s3Mem.objects["/bkt/sec/cortex-snapshot.enc"] = encSnap
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.json is missing") {
			t.Fatalf("expected missing manifest rejection for snapshot, got %v", err)
		}

		// 7. Missing manifest with vault.enc present
		delete(s3Mem.objects, "/bkt/sec/cortex-snapshot.enc")
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.json is missing") {
			t.Fatalf("expected missing manifest rejection for vault.enc, got %v", err)
		}

		// 8. Empty snapshot_sha256 in manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, VaultSHA256: SHA256Hex(validVault)})
		s3Mem.objects["/bkt/sec/manifest.json"] = mBytes
		s3Mem.objects["/bkt/sec/cortex-snapshot.enc"] = encSnap
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "snapshot_sha256 is empty") {
			t.Fatalf("expected empty snapshot_sha256 rejection, got %v", err)
		}

		// 9. Empty vault_sha256 in manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: SHA256Hex(encSnap)})
		s3Mem.objects["/bkt/sec/manifest.json"] = mBytes
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "vault_sha256 is empty") {
			t.Fatalf("expected empty vault_sha256 rejection, got %v", err)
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

		// 0. Completely empty remote succeeds
		st, err := be.Pull(ctx)
		if err != nil || st.Snapshot != nil || len(st.VaultBytes) != 0 {
			t.Fatalf("expected empty remote pull to succeed, got (%+v, %v)", st, err)
		}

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

		// 5. Plaintext JSON disguised inside cortex-snapshot.enc with forged manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: SHA256Hex(plainSnap), VaultSHA256: SHA256Hex(validVault)})
		_ = os.WriteFile(filepath.Join(remoteDir, "manifest.json"), mBytes, 0o600)
		_ = os.WriteFile(filepath.Join(remoteDir, "cortex-snapshot.enc"), plainSnap, 0o600)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "lacks CRTXV1 envelope") {
			t.Fatalf("expected CRTXV1 envelope rejection for disguised plaintext, got %v", err)
		}

		// 6. Missing manifest with encrypted snapshot present
		_ = os.Remove(filepath.Join(remoteDir, "manifest.json"))
		_ = os.WriteFile(filepath.Join(remoteDir, "cortex-snapshot.enc"), encSnap, 0o600)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.json is missing") {
			t.Fatalf("expected missing manifest rejection for snapshot, got %v", err)
		}

		// 7. Missing manifest with vault.enc present
		_ = os.Remove(filepath.Join(remoteDir, "cortex-snapshot.enc"))
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.json is missing") {
			t.Fatalf("expected missing manifest rejection for vault.enc, got %v", err)
		}

		// 8. Empty snapshot_sha256 in manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, VaultSHA256: SHA256Hex(validVault)})
		_ = os.WriteFile(filepath.Join(remoteDir, "manifest.json"), mBytes, 0o600)
		_ = os.WriteFile(filepath.Join(remoteDir, "cortex-snapshot.enc"), encSnap, 0o600)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "snapshot_sha256 is empty") {
			t.Fatalf("expected empty snapshot_sha256 rejection, got %v", err)
		}

		// 9. Empty vault_sha256 in manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: SHA256Hex(encSnap)})
		_ = os.WriteFile(filepath.Join(remoteDir, "manifest.json"), mBytes, 0o600)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "vault_sha256 is empty") {
			t.Fatalf("expected empty vault_sha256 rejection, got %v", err)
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

		// 0. Completely empty remote succeeds
		st, err := be.Pull(ctx)
		if err != nil || st.Snapshot != nil || len(st.VaultBytes) != 0 {
			t.Fatalf("expected empty remote pull to succeed, got (%+v, %v)", st, err)
		}

		// 1. manifest.encrypted == false rejected
		mBytes, _ := json.Marshal(Manifest{SchemaVersion: 1, Encrypted: false})
		tursoMem.meta["manifest"] = string(mBytes)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.encrypted is false") {
			t.Fatalf("expected manifest.encrypted rejection, got %v", err)
		}

		// 2. Stored sha256 column mismatch on vault blob
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, VaultSHA256: SHA256Hex(validVault)})
		tursoMem.meta["manifest"] = string(mBytes)
		tursoMem.vaultBlobs["primary"] = [2]string{base64.StdEncoding.EncodeToString(validVault), strings.Repeat("c", 64)}
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "stored sha256") {
			t.Fatalf("expected stored sha256 mismatch, got %v", err)
		}

		// 3. Empty stored sha256 column on vault blob
		tursoMem.vaultBlobs["primary"] = [2]string{base64.StdEncoding.EncodeToString(validVault), ""}
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "stored sha256 is empty") {
			t.Fatalf("expected empty stored sha256 rejection, got %v", err)
		}

		// 4. Manifest vault SHA-256 mismatch
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, VaultSHA256: strings.Repeat("d", 64)})
		tursoMem.meta["manifest"] = string(mBytes)
		tursoMem.vaultBlobs["primary"] = [2]string{base64.StdEncoding.EncodeToString(validVault), SHA256Hex(validVault)}
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "against manifest") {
			t.Fatalf("expected manifest vault sha256 mismatch, got %v", err)
		}

		// 5. Snapshot SHA-256 mismatch
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, VaultSHA256: SHA256Hex(validVault), SnapshotSHA256: strings.Repeat("e", 64)})
		tursoMem.meta["manifest"] = string(mBytes)
		tursoMem.syncBlobs["primary"] = base64.StdEncoding.EncodeToString(encSnap)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "snapshot SHA-256 mismatch") {
			t.Fatalf("expected snapshot sha256 mismatch, got %v", err)
		}

		// 6. Plaintext JSON disguised inside cortex_sync_blobs with forged manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, VaultSHA256: SHA256Hex(validVault), SnapshotSHA256: SHA256Hex(plainSnap)})
		tursoMem.meta["manifest"] = string(mBytes)
		tursoMem.syncBlobs["primary"] = base64.StdEncoding.EncodeToString(plainSnap)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "lacks CRTXV1 envelope") {
			t.Fatalf("expected CRTXV1 envelope rejection for disguised plaintext, got %v", err)
		}

		// 7. Missing manifest with vault blob present
		delete(tursoMem.meta, "manifest")
		tursoMem.syncBlobs["primary"] = base64.StdEncoding.EncodeToString(encSnap)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.json is missing") {
			t.Fatalf("expected missing manifest rejection for vault.enc, got %v", err)
		}

		// 8. Missing manifest with encrypted snapshot present
		delete(tursoMem.vaultBlobs, "primary")
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "manifest.json is missing") {
			t.Fatalf("expected missing manifest rejection for snapshot, got %v", err)
		}

		// 9. Empty snapshot_sha256 in manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true})
		tursoMem.meta["manifest"] = string(mBytes)
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "snapshot_sha256 is empty") {
			t.Fatalf("expected empty snapshot_sha256 rejection, got %v", err)
		}

		// 10. Empty vault_sha256 in manifest
		mBytes, _ = json.Marshal(Manifest{SchemaVersion: 1, Encrypted: true, SnapshotSHA256: SHA256Hex(encSnap)})
		tursoMem.meta["manifest"] = string(mBytes)
		tursoMem.vaultBlobs["primary"] = [2]string{base64.StdEncoding.EncodeToString(validVault), SHA256Hex(validVault)}
		if _, err := be.Pull(ctx); err == nil || !strings.Contains(err.Error(), "vault_sha256 is empty") {
			t.Fatalf("expected empty vault_sha256 rejection, got %v", err)
		}
	})
}

func TestSSHEncryptedKeyPassphraseAndTursoReadOnlyStatusAndUpserts(t *testing.T) {
	// 1. Encrypted PEM private key decrypted via CORTEX_SSH_KEY_PASSPHRASE.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	//nolint:staticcheck // testing legacy encrypted PEM block handling supported by x/crypto/ssh.
	block, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", der, []byte("ssh-key-pass"), x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(block)

	t.Setenv("CORTEX_SSH_KEY_PASSPHRASE", "")
	if _, err := parseSSHPrivateKey(pemBytes); err == nil {
		t.Fatal("expected error for encrypted SSH key without passphrase")
	}
	t.Setenv("CORTEX_SSH_KEY_PASSPHRASE", "ssh-key-pass")
	if _, err := parseSSHPrivateKey(pemBytes); err != nil {
		t.Fatalf("expected encrypted SSH key parsed with CORTEX_SSH_KEY_PASSPHRASE, got %v", err)
	}

	// 2. Turso Status() performs zero CREATE TABLE DDL and handles missing table cleanly.
	ctx := context.Background()
	tursoMem, tursoSrv := newMemTursoServer()
	defer tursoSrv.Close()
	tursoMem.noMetaTable = true

	cfg := config.DefaultConfig().Sync
	cfg.Backend = "turso"
	cfg.EncryptRemoteDB = false
	cfg.TursoURL = tursoSrv.URL
	be := NewTursoBackend(cfg, nil)

	st, err := be.Status(ctx)
	if err != nil || !st.Reachable || st.HasRemote {
		t.Fatalf("Turso Status on missing table = (%+v, %v)", st, err)
	}
	tursoMem.mu.Lock()
	for _, stmt := range tursoMem.sqlLog {
		if strings.HasPrefix(stmt, "CREATE TABLE") {
			tursoMem.mu.Unlock()
			t.Fatalf("Turso Status() executed DDL statement: %s", stmt)
		}
	}
	tursoMem.noMetaTable = false
	tursoMem.sqlLog = nil
	tursoMem.mu.Unlock()

	// 3. Turso plaintext Push() does not execute full-table DELETE wipes.
	snap := &SyncSnapshot{
		SchemaVersion: 1,
		ExportedAt:    store.NowUTC(),
		DeviceID:      "DEV_A",
		Entities: []store.Entity{
			{ID: "E1", CanonicalName: "host-1", Type: "host", Attributes: map[string]string{}, Confidence: 1, Source: "user_direct", DeviceID: "DEV_A", CreatedAt: store.NowUTC(), UpdatedAt: store.NowUTC()},
		},
	}
	if err := be.Push(ctx, snap, nil); err != nil {
		t.Fatalf("Turso plaintext Push: %v", err)
	}
	tursoMem.mu.Lock()
	for _, stmt := range tursoMem.sqlLog {
		if stmt == "DELETE FROM entities" || stmt == "DELETE FROM entity_aliases" || stmt == "DELETE FROM relations" || stmt == "DELETE FROM rules" {
			tursoMem.mu.Unlock()
			t.Fatalf("Turso plaintext Push() issued full-table wipe: %s", stmt)
		}
	}
	tursoMem.mu.Unlock()
}

func TestTursoRejectsNonLoopbackHTTPWithBearerToken(t *testing.T) {
	t.Setenv("CORTEX_TURSO_TOKEN", "secret-turso-token")

	cfgRemote := config.DefaultConfig().Sync
	cfgRemote.Backend = "turso"
	cfgRemote.TursoURL = "http://db.example.com:8080"
	cfgRemote.TursoAuthTokenEnv = "CORTEX_TURSO_TOKEN"
	if _, _, err := NewTursoBackend(cfgRemote, nil).endpoint(); err == nil || !strings.Contains(err.Error(), "plaintext HTTP") {
		t.Fatalf("expected plaintext HTTP rejection for non-loopback host, got %v", err)
	}

	cfgLoopback := cfgRemote
	cfgLoopback.TursoURL = "http://127.0.0.1:8080"
	if _, _, err := NewTursoBackend(cfgLoopback, nil).endpoint(); err != nil {
		t.Fatalf("expected loopback HTTP to remain allowed, got %v", err)
	}

	cfgLocalhost := cfgRemote
	cfgLocalhost.TursoURL = "http://localhost:8080"
	if _, _, err := NewTursoBackend(cfgLocalhost, nil).endpoint(); err != nil {
		t.Fatalf("expected localhost HTTP to remain allowed, got %v", err)
	}
}
