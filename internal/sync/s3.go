package sync

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/The-darknova/agent-cortex/internal/config"
	"github.com/The-darknova/agent-cortex/internal/store"
)

// S3Backend implements SyncBackend via pure-Go HTTP + AWS Signature V4 (S3/R2/MinIO).
type S3Backend struct {
	cfg    config.SyncConfig
	passFn PassphraseProvider
	HTTP   *http.Client
}

func NewS3Backend(cfg config.SyncConfig, passFn PassphraseProvider) *S3Backend {
	return &S3Backend{
		cfg:    cfg,
		passFn: passFn,
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (b *S3Backend) Name() string { return "s3" }

func (b *S3Backend) objectKey(name string) string {
	prefix := strings.Trim(b.cfg.S3Prefix, "/")
	if prefix == "" {
		return name
	}
	return prefix + "/" + name
}

func (b *S3Backend) snapshotFilename() string {
	if b.cfg.EncryptRemoteDB {
		return "cortex-snapshot.enc"
	}
	return "cortex-snapshot.json"
}

func (b *S3Backend) credentials() (accessKey, secretKey string, err error) {
	if b.cfg.S3AccessKeyEnv != "" {
		accessKey = strings.TrimSpace(os.Getenv(b.cfg.S3AccessKeyEnv))
	}
	if b.cfg.S3SecretKeyEnv != "" {
		secretKey = strings.TrimSpace(os.Getenv(b.cfg.S3SecretKeyEnv))
	}
	if accessKey == "" || secretKey == "" {
		return "", "", fmt.Errorf("missing S3 credentials in %s / %s", b.cfg.S3AccessKeyEnv, b.cfg.S3SecretKeyEnv)
	}
	return accessKey, secretKey, nil
}

func (b *S3Backend) buildURL(key string) (string, string, error) {
	if strings.TrimSpace(b.cfg.S3Bucket) == "" {
		return "", "", errors.New("sync.s3_bucket is not configured")
	}
	region := strings.TrimSpace(b.cfg.S3Region)
	if region == "" {
		region = "us-east-1"
	}
	endpoint := strings.TrimRight(strings.TrimSpace(b.cfg.S3Endpoint), "/")
	if endpoint == "" {
		if region == "auto" {
			region = "us-east-1"
		}
		endpoint = fmt.Sprintf("https://s3.%s.amazonaws.com", region)
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", "", fmt.Errorf("parse s3_endpoint %q: %w", endpoint, err)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return "", "", fmt.Errorf("refusing cleartext HTTP s3_endpoint %q (use https:// for non-loopback endpoints)", endpoint)
	}
	cleanKey := strings.TrimLeft(key, "/")
	if b.cfg.S3UsePathStyle {
		u.Path = path.Join("/", u.Path, b.cfg.S3Bucket, cleanKey)
	} else {
		u.Host = b.cfg.S3Bucket + "." + u.Host
		u.Path = path.Join("/", u.Path, cleanKey)
	}
	return u.String(), region, nil
}

func (b *S3Backend) doSignedRequest(ctx context.Context, method, key string, body []byte) (int, []byte, error) {
	code, _, respBody, err := b.doSignedRequestWithHeaders(ctx, method, key, body, nil)
	return code, respBody, err
}

func (b *S3Backend) doSignedRequestWithHeaders(ctx context.Context, method, key string, body []byte, extraHeaders map[string]string) (int, http.Header, []byte, error) {
	accessKey, secretKey, err := b.credentials()
	if err != nil {
		return 0, nil, nil, err
	}
	rawURL, region, err := b.buildURL(key)
	if err != nil {
		return 0, nil, nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, nil, nil, err
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := SHA256Hex(body)

	req.Header.Set("Host", u.Host)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	headerVals := map[string]string{
		"host":                 u.Host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if method == http.MethodPut {
		req.Header.Set("Content-Type", "application/octet-stream")
		headerVals["content-type"] = "application/octet-stream"
	}
	for k, v := range extraHeaders {
		if v != "" {
			req.Header.Set(k, v)
			headerVals[strings.ToLower(k)] = strings.TrimSpace(v)
		}
	}

	canonicalURI := u.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	headerNames := make([]string, 0, len(headerVals))
	for k := range headerVals {
		headerNames = append(headerNames, k)
	}
	sort.Strings(headerNames)
	var canonicalHeaders strings.Builder
	for _, k := range headerNames {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(headerVals[k])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")
	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		u.RawQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		SHA256Hex([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)

	client := b.HTTP
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteBlobBytes+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	if len(respBody) > maxRemoteBlobBytes {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("s3 response exceeds maximum supported size (%d bytes)", maxRemoteBlobBytes)
	}
	return resp.StatusCode, resp.Header, respBody, nil
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func (b *S3Backend) Push(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte) error {
	return b.pushWithHeaders(ctx, snapshot, vaultBytes, nil)
}

func (b *S3Backend) ConditionalPush(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, expected *RemoteState) error {
	if expected != nil && expected.ManifestJSON != "" && !b.cfg.EncryptRemoteDB {
		var prev Manifest
		if err := json.Unmarshal([]byte(expected.ManifestJSON), &prev); err == nil && prev.Encrypted {
			return errors.New("refusing plaintext downgrade: remote manifest is encrypted while local sync.encrypt_remote_db is false")
		}
	}
	var manifestHeaders map[string]string
	if expected != nil && expected.ETag != "" {
		etag := strings.TrimSpace(expected.ETag)
		if strings.HasPrefix(etag, "W/") {
			return fmt.Errorf("%w: refusing weak ETag %q for conditional S3 put", ErrSyncConflict, etag)
		}
		manifestHeaders = map[string]string{"If-Match": etag}
	} else if expected != nil && expected.UpdatedAt != "" {
		return fmt.Errorf("%w: missing ETag for existing remote manifest", ErrSyncConflict)
	} else {
		manifestHeaders = map[string]string{"If-None-Match": "*"}
	}
	return b.pushWithHeaders(ctx, snapshot, vaultBytes, manifestHeaders)
}

func validateSafeObjectKey(key string) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("empty object key")
	}
	if strings.HasPrefix(key, "/") || strings.Contains(key, "\\") {
		return fmt.Errorf("invalid object key %q", key)
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid object key segment in %q", key)
		}
	}
	return nil
}

func (b *S3Backend) pushWithHeaders(ctx context.Context, snapshot *SyncSnapshot, vaultBytes []byte, manifestHeaders map[string]string) error {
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
	if code, body, err := b.doSignedRequest(ctx, http.MethodPut, b.objectKey(snapKey), snapBlob); err != nil {
		return fmt.Errorf("s3 put snapshot: %w", err)
	} else if code < 200 || code >= 300 {
		return fmt.Errorf("s3 put snapshot HTTP %d: %s", code, strings.TrimSpace(string(body)))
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
		if code, body, err := b.doSignedRequest(ctx, http.MethodPut, b.objectKey(vaultKey), vaultBytes); err != nil {
			return fmt.Errorf("s3 put vault.enc: %w", err)
		} else if code < 200 || code >= 300 {
			return fmt.Errorf("s3 put vault.enc HTTP %d: %s", code, strings.TrimSpace(string(body)))
		}
		manifest.VaultKey = vaultKey
		manifest.VaultSHA256 = vaultHash
	}

	mBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	if code, _, body, err := b.doSignedRequestWithHeaders(ctx, http.MethodPut, b.objectKey("manifest.json"), mBytes, manifestHeaders); err != nil {
		return fmt.Errorf("s3 put manifest: %w", err)
	} else if code == http.StatusPreconditionFailed || code == http.StatusConflict {
		return ErrSyncConflict
	} else if code < 200 || code >= 300 {
		return fmt.Errorf("s3 put manifest HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	return nil
}

func (b *S3Backend) Pull(ctx context.Context) (*RemoteState, error) {
	state := &RemoteState{}
	var (
		manifest    Manifest
		hasManifest bool
	)

	if code, hdrs, mBytes, err := b.doSignedRequestWithHeaders(ctx, http.MethodGet, b.objectKey("manifest.json"), nil, nil); err != nil {
		return nil, fmt.Errorf("s3 get manifest: %w", err)
	} else if code == http.StatusOK {
		state.ETag = hdrs.Get("ETag")
		state.ManifestJSON = string(mBytes)
		if err := json.Unmarshal(mBytes, &manifest); err != nil {
			return nil, fmt.Errorf("s3 decode manifest: %w", err)
		}
		hasManifest = true
		state.UpdatedAt = manifest.UpdatedAt
	} else if code != http.StatusNotFound {
		return nil, fmt.Errorf("s3 get manifest HTTP %d: %s", code, strings.TrimSpace(string(mBytes)))
	}

	if b.cfg.EncryptRemoteDB && hasManifest && !manifest.Encrypted {
		return nil, errors.New("refusing unencrypted remote snapshot: sync.encrypt_remote_db is enabled but manifest.encrypted is false")
	}

	foundSnap := false
	if hasManifest && strings.TrimSpace(manifest.SnapshotKey) != "" {
		snapKey := strings.TrimSpace(manifest.SnapshotKey)
		if err := validateSafeObjectKey(snapKey); err != nil {
			return nil, fmt.Errorf("s3 manifest snapshot_key: %w", err)
		}
		if b.cfg.EncryptRemoteDB && strings.HasSuffix(snapKey, ".json") {
			return nil, errors.New("refusing plaintext downgrade: sync.encrypt_remote_db is enabled but manifest snapshot_key points to .json")
		}
		code, blob, err := b.doSignedRequest(ctx, http.MethodGet, b.objectKey(snapKey), nil)
		if err != nil {
			return nil, fmt.Errorf("s3 get %s: %w", snapKey, err)
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("s3 get %s HTTP %d: %s", snapKey, code, strings.TrimSpace(string(blob)))
		}
		if b.cfg.EncryptRemoteDB && strings.TrimSpace(manifest.SnapshotSHA256) == "" {
			return nil, errors.New("refusing remote snapshot: sync.encrypt_remote_db is enabled but manifest snapshot_sha256 is empty")
		}
		if strings.TrimSpace(manifest.SnapshotSHA256) != "" {
			if got := SHA256Hex(blob); got != manifest.SnapshotSHA256 {
				return nil, fmt.Errorf("s3 snapshot SHA-256 mismatch: got %s, manifest expects %s", got, manifest.SnapshotSHA256)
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
			code, blob, err := b.doSignedRequest(ctx, http.MethodGet, b.objectKey(n), nil)
			if err != nil {
				return nil, fmt.Errorf("s3 get %s: %w", n, err)
			}
			if code == http.StatusNotFound {
				continue
			}
			if code != http.StatusOK {
				return nil, fmt.Errorf("s3 get %s HTTP %d: %s", n, code, strings.TrimSpace(string(blob)))
			}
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
					return nil, fmt.Errorf("s3 snapshot SHA-256 mismatch: got %s, manifest expects %s", got, manifest.SnapshotSHA256)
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
	if b.cfg.EncryptRemoteDB && !foundSnap {
		code, _, err := b.doSignedRequest(ctx, http.MethodGet, b.objectKey("cortex-snapshot.json"), nil)
		if err != nil {
			return nil, fmt.Errorf("s3 check plaintext snapshot: %w", err)
		}
		if code == http.StatusOK {
			return nil, errors.New("refusing plaintext downgrade: sync.encrypt_remote_db is enabled but only cortex-snapshot.json exists remotely")
		}
		if code != http.StatusNotFound {
			return nil, fmt.Errorf("s3 check cortex-snapshot.json HTTP %d", code)
		}
	}

	vaultKey := "vault.enc"
	requireVaultKey := false
	if hasManifest && strings.TrimSpace(manifest.VaultKey) != "" {
		vaultKey = strings.TrimSpace(manifest.VaultKey)
		if err := validateSafeObjectKey(vaultKey); err != nil {
			return nil, fmt.Errorf("s3 manifest vault_key: %w", err)
		}
		requireVaultKey = true
	}
	code, vBlob, err := b.doSignedRequest(ctx, http.MethodGet, b.objectKey(vaultKey), nil)
	if err != nil {
		return nil, fmt.Errorf("s3 get %s: %w", vaultKey, err)
	}
	if requireVaultKey && code != http.StatusOK {
		return nil, fmt.Errorf("s3 get %s HTTP %d: %s", vaultKey, code, strings.TrimSpace(string(vBlob)))
	}
	if code == http.StatusOK && len(vBlob) > 0 {
		if b.cfg.EncryptRemoteDB {
			if !hasManifest {
				return nil, errors.New("refusing remote vault.enc: sync.encrypt_remote_db is enabled but manifest.json is missing")
			}
			if strings.TrimSpace(manifest.VaultSHA256) == "" {
				return nil, errors.New("refusing remote vault.enc: sync.encrypt_remote_db is enabled but manifest vault_sha256 is empty")
			}
		}
		actualHash := SHA256Hex(vBlob)
		if hasManifest && strings.TrimSpace(manifest.VaultSHA256) != "" && actualHash != manifest.VaultSHA256 {
			return nil, fmt.Errorf("s3 vault.enc SHA-256 mismatch: got %s, manifest expects %s", actualHash, manifest.VaultSHA256)
		}
		state.VaultBytes = vBlob
		state.VaultHash = actualHash
	} else if code != http.StatusNotFound && code != http.StatusOK {
		return nil, fmt.Errorf("s3 get %s HTTP %d: %s", vaultKey, code, strings.TrimSpace(string(vBlob)))
	}

	return state, nil
}

func (b *S3Backend) Status(ctx context.Context) (*BackendStatus, error) {
	st := &BackendStatus{Backend: "s3", Detail: b.cfg.S3Bucket}
	code, mBytes, err := b.doSignedRequest(ctx, http.MethodGet, b.objectKey("manifest.json"), nil)
	if err != nil {
		st.Detail = err.Error()
		return st, err
	}
	if code == http.StatusNotFound {
		st.Reachable = true
		st.HasRemote = false
		return st, nil
	}
	if code != http.StatusOK {
		st.Detail = fmt.Sprintf("HTTP %d", code)
		return st, fmt.Errorf("s3 status HTTP %d: %s", code, strings.TrimSpace(string(mBytes)))
	}
	st.Reachable = true
	st.HasRemote = true
	var m Manifest
	if err := json.Unmarshal(mBytes, &m); err == nil {
		st.UpdatedAt = m.UpdatedAt
	}
	return st, nil
}
