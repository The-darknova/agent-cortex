package cli_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func (h *acceptanceHarness) runWith(dir string, extraEnv []string, stdin string, args ...string) cliResult {
	h.t.Helper()
	cmd := exec.Command(h.binPath, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	overrideKeys := map[string]bool{
		"HOME":              true,
		"XDG_CONFIG_HOME":   true,
		"CORTEX_CONFIG":     true,
		"CORTEX_PASSPHRASE": true,
	}
	for _, kv := range extraEnv {
		if k, _, ok := strings.Cut(kv, "="); ok {
			overrideKeys[k] = true
		}
	}
	var env []string
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok && overrideKeys[k] {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+h.homeDir,
		"XDG_CONFIG_HOME="+h.xdgConfig,
	)
	env = append(env, extraEnv...)
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			h.t.Fatalf("exec %v failed unexpectedly: %v", args, err)
		}
	}
	return cliResult{
		Code:   code,
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
}

func initPassphraseHarness(t *testing.T, binPath, passphrase string) *acceptanceHarness {
	t.Helper()
	h := newAcceptanceHarness(t, binPath)
	if res := h.run("", "init"); res.Code != 0 {
		t.Fatalf("init failed: %s", res.Stderr)
	}
	rawCfg, err := os.ReadFile(h.configPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(rawCfg), `unlock_method = "os_keyring"`, `unlock_method = "passphrase"`, 1)
	if err := os.WriteFile(h.configPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func buildLeakHelperBinary(t *testing.T) string {
	t.Helper()
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "main.go")
	binPath := filepath.Join(srcDir, "leakhelper")

	code := `package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
)

func lowerPercentHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			if b[i+1] >= 'A' && b[i+1] <= 'F' {
				b[i+1] += 'a' - 'A'
			}
			if b[i+2] >= 'A' && b[i+2] <= 'F' {
				b[i+2] += 'a' - 'A'
			}
			i += 2
		}
	}
	return string(b)
}

func main() {
	mode := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}

	switch mode {
	case "leak-all":
		tok := os.Getenv("TOK")
		raw := []byte(tok)
		q := url.QueryEscape(tok)
		p := url.PathEscape(tok)
		hexLow := hex.EncodeToString(raw)
		hexUp := strings.ToUpper(hexLow)
		lines := []string{
			"raw=" + tok,
			"b64_std=" + base64.StdEncoding.EncodeToString(raw),
			"b64_rawstd=" + base64.RawStdEncoding.EncodeToString(raw),
			"b64_url=" + base64.URLEncoding.EncodeToString(raw),
			"b64_rawurl=" + base64.RawURLEncoding.EncodeToString(raw),
			"hex_low=" + hexLow,
			"hex_up=" + hexUp,
			"url_q_up=" + q,
			"url_q_low=" + lowerPercentHex(q),
			"url_p_up=" + p,
			"url_p_low=" + lowerPercentHex(p),
		}
		payload := strings.Join(lines, "\n") + "\n"
		// Write byte-by-byte / small chunks to exercise streaming boundary scrubbing.
		for i := 0; i < len(payload); i += 5 {
			end := i + 5
			if end > len(payload) {
				end = len(payload)
			}
			_, _ = os.Stdout.WriteString(payload[i:end])
			_, _ = os.Stderr.WriteString(payload[i:end])
		}
		exitCode := 0
		if len(os.Args) > 2 {
			exitCode, _ = strconv.Atoi(os.Args[2])
		}
		os.Exit(exitCode)

	case "env-check":
		for _, k := range []string{
			"CORTEX_PASSPHRASE",
			"CORTEX_LLM_KEY",
			"CORTEX_S3_ACCESS_KEY",
			"CORTEX_S3_SECRET_KEY",
			"CORTEX_TURSO_TOKEN",
			"CORTEX_TARGET_NAME",
			"CORTEX_TARGET_SUMMARY",
		} {
			val, ok := os.LookupEnv(k)
			fmt.Printf("%s=%t:%s\n", k, ok, val)
		}

	case "stdin-echo":
		in, _ := io.ReadAll(os.Stdin)
		fmt.Printf("target=%s|summary=%s|stdin_len=%d|stdin=%s\n",
			os.Getenv("CORTEX_TARGET_NAME"),
			os.Getenv("CORTEX_TARGET_SUMMARY"),
			len(in),
			string(in),
		)
	}
}
`
	if err := os.WriteFile(srcPath, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", binPath, srcPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build leakhelper: %v\n%s", err, string(out))
	}
	return binPath
}

func allSecretEncodings(secret string) []string {
	raw := []byte(secret)
	q := url.QueryEscape(secret)
	p := url.PathEscape(secret)
	lowerPct := func(s string) string {
		b := []byte(s)
		for i := 0; i+2 < len(b); i++ {
			if b[i] == '%' {
				if b[i+1] >= 'A' && b[i+1] <= 'F' {
					b[i+1] += 'a' - 'A'
				}
				if b[i+2] >= 'A' && b[i+2] <= 'F' {
					b[i+2] += 'a' - 'A'
				}
				i += 2
			}
		}
		return string(b)
	}
	hexLow := hex.EncodeToString(raw)
	return []string{
		secret,
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hexLow,
		strings.ToUpper(hexLow),
		q,
		lowerPct(q),
		p,
		lowerPct(p),
	}
}

func TestPhase2BlackBoxAcceptance(t *testing.T) {
	cortexBin := buildCortexBinary(t)
	helperBin := buildLeakHelperBinary(t)

	t.Run("VaultSetPermissionsHeaderAndHardNoExport", func(t *testing.T) {
		const pw = "vault-master-pass-1"
		const specialSecret = "s3cr3t+v4l/w=th&spec%20chars!"
		h := initPassphraseHarness(t, cortexBin, pw)
		env := []string{"CORTEX_PASSPHRASE=" + pw}

		// 1. Positional secret value argument rejected (exit 2) without creating vault.enc.
		res := h.runWith("", env, "", "secret", "set", "my_key", "my_secret_value")
		if res.Code != 2 {
			t.Fatalf("expected exit 2 for positional secret arg, got %d (stderr=%q)", res.Code, res.Stderr)
		}
		vaultPath := filepath.Join(h.dataDir, "vault.enc")
		if _, err := os.Stat(vaultPath); !os.IsNotExist(err) {
			t.Fatalf("vault.enc should not exist after rejected positional arg, stat err=%v", err)
		}

		// Invalid key names rejected (exit 2).
		for _, badKey := range []string{"bad key", "bad/key", "a$b"} {
			res = h.runWith("", env, "someval\n", "secret", "set", badKey, "--stdin")
			if res.Code != 2 {
				t.Fatalf("expected exit 2 for invalid key %q, got %d", badKey, res.Code)
			}
		}

		// 2. Store secret with special characters via --stdin.
		res = h.runWith("", env, specialSecret+"\n",
			"secret", "set", "special_tok",
			"--scope", "prod",
			"--desc", "Special chars token",
			"--allow-bin", helperBin,
			"--stdin",
		)
		if res.Code != 0 {
			t.Fatalf("secret set --stdin failed (code=%d): %s", res.Code, res.Stderr)
		}
		if strings.Contains(res.Stdout, specialSecret) {
			t.Fatalf("secret set leaked value: %q", res.Stdout)
		}

		// Verify 0600 perms and CRTXV1 magic header, with zero plaintext in ciphertext file.
		assertPerm(t, vaultPath, 0o600)
		vaultBytes, err := os.ReadFile(vaultPath)
		if err != nil {
			t.Fatal(err)
		}
		if len(vaultBytes) < 6 || string(vaultBytes[:6]) != "CRTXV1" {
			t.Fatalf("vault.enc missing CRTXV1 header: %q", string(vaultBytes[:min(len(vaultBytes), 12)]))
		}
		if bytes.Contains(vaultBytes, []byte(specialSecret)) {
			t.Fatalf("vault.enc contains plaintext secret bytes!")
		}

		// Wrong passphrase fails with exit 3.
		res = h.runWith("", []string{"CORTEX_PASSPHRASE=wrong-pass"}, "", "secret", "list")
		if res.Code != 3 {
			t.Fatalf("expected exit 3 for wrong passphrase, got %d (stderr=%q)", res.Code, res.Stderr)
		}

		// 3. No plaintext export subcommands exist.
		helpRes := h.runWith("", env, "", "secret", "--help")
		if helpRes.Code != 0 {
			t.Fatalf("secret --help failed: %d (%s)", helpRes.Code, helpRes.Stderr)
		}
		for _, forbidden := range []string{"get", "show", "dump", "export", "print", "cat"} {
			if strings.Contains(helpRes.Stdout, "\n  "+forbidden+" ") {
				t.Fatalf("forbidden secret subcommand %q listed in secret --help:\n%s", forbidden, helpRes.Stdout)
			}
			res = h.runWith("", env, "", "secret", forbidden, "special_tok")
			if res.Code == 0 && !strings.Contains(res.Stdout, "Available Commands:") {
				t.Fatalf("forbidden secret subcommand %q unexpectedly ran without showing help: %q", forbidden, res.Stdout)
			}
			if strings.Contains(res.Stdout, specialSecret) || strings.Contains(res.Stderr, specialSecret) {
				t.Fatalf("forbidden secret subcommand %q leaked secret!", forbidden)
			}
		}
	})

	t.Run("ImportAtomicValidationListAndDeleteTombstone", func(t *testing.T) {
		const pw = "vault-master-pass-2"
		const seedSecret = "seed-secret-value-XYZ"
		const envSecret1 = "env-secret-one-!@#"
		const envSecret2 = "env-secret-two-abc"
		h := initPassphraseHarness(t, cortexBin, pw)
		env := []string{"CORTEX_PASSPHRASE=" + pw}

		if res := h.runWith("", env, seedSecret, "secret", "set", "seed_key", "--stdin"); res.Code != 0 {
			t.Fatalf("seed set failed: %s", res.Stderr)
		}
		vaultPath := filepath.Join(h.dataDir, "vault.enc")
		beforeBytes, err := os.ReadFile(vaultPath)
		if err != nil {
			t.Fatal(err)
		}

		// Malformed .env must fail with exit 2 and leave vault.enc untouched.
		tmpDir := t.TempDir()
		badEnv := filepath.Join(tmpDir, "bad.env")
		if err := os.WriteFile(badEnv, []byte("GOOD_ONE=val1\nMISSING_EQUALS\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := h.runWith("", env, "", "secret", "import", badEnv)
		if res.Code != 2 {
			t.Fatalf("expected exit 2 for malformed .env, got %d (stderr=%q)", res.Code, res.Stderr)
		}
		afterBadBytes, err := os.ReadFile(vaultPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(beforeBytes, afterBadBytes) {
			t.Fatalf("vault.enc mutated on malformed .env import failure")
		}

		// Valid .env imports cleanly without printing plaintext.
		goodEnv := filepath.Join(tmpDir, "good.env")
		goodContent := "# comment\nexport ENV_ONE='" + envSecret1 + "'\nENV_TWO=\"" + envSecret2 + "\"\n"
		if err := os.WriteFile(goodEnv, []byte(goodContent), 0o600); err != nil {
			t.Fatal(err)
		}
		res = h.runWith("", env, "", "secret", "import", goodEnv, "--scope", "app", "--allow-bin", "sh")
		if res.Code != 0 {
			t.Fatalf("valid .env import failed (code=%d): %s", res.Code, res.Stderr)
		}
		if strings.Contains(res.Stdout, envSecret1) || strings.Contains(res.Stdout, envSecret2) {
			t.Fatalf("secret import output leaked values: %q", res.Stdout)
		}

		// secret list returns metadata only in both compact and json modes.
		for _, modeArgs := range [][]string{{"secret", "list"}, {"--json", "secret", "list"}} {
			r := h.runWith("", env, "", modeArgs...)
			if r.Code != 0 {
				t.Fatalf("secret list %v failed: %s", modeArgs, r.Stderr)
			}
			for _, secret := range []string{seedSecret, envSecret1, envSecret2} {
				if strings.Contains(r.Stdout, secret) || strings.Contains(r.Stderr, secret) {
					t.Fatalf("secret list leaked secret value %q in %v", secret, modeArgs)
				}
			}
		}

		// Delete tombstones key and blocks subsequent cortex exec use with exit 3.
		res = h.runWith("", env, "", "secret", "delete", "ENV_ONE")
		if res.Code != 0 {
			t.Fatalf("secret delete failed: %s", res.Stderr)
		}
		res = h.runWith("", env, "", "--json", "secret", "list")
		if res.Code != 0 {
			t.Fatalf("secret list json failed: %s", res.Stderr)
		}
		var listResp struct {
			Secrets []struct {
				Key string `json:"key"`
			} `json:"secrets"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &listResp); err != nil {
			t.Fatal(err)
		}
		for _, s := range listResp.Secrets {
			if s.Key == "ENV_ONE" {
				t.Fatalf("deleted secret ENV_ONE still appeared in secret list")
			}
		}
		res = h.runWith("", env, "", "exec", "--env", "X={{secret:ENV_ONE}}", "--", "sh", "-c", "true")
		if res.Code != 3 {
			t.Fatalf("expected exit 3 executing with tombstoned secret, got %d (stderr=%q)", res.Code, res.Stderr)
		}
	})

	t.Run("ExecMultiEncodingScrubbingAndExit42Propagation", func(t *testing.T) {
		const pw = "vault-master-pass-3"
		const secretVal = "Top$ecret+42/a=b&c% 9"
		h := initPassphraseHarness(t, cortexBin, pw)
		env := []string{"CORTEX_PASSPHRASE=" + pw}

		if res := h.runWith("", env, secretVal, "secret", "set", "api_tok", "--allow-bin", helperBin, "--stdin"); res.Code != 0 {
			t.Fatalf("secret set failed: %s", res.Stderr)
		}

		res := h.runWith("", env, "",
			"exec",
			"--env", "TOK={{secret:api_tok}}",
			"--",
			helperBin, "leak-all", "42",
		)
		if res.Code != 42 {
			t.Fatalf("expected child exit code 42 propagated, got %d (stdout=%q stderr=%q)", res.Code, res.Stdout, res.Stderr)
		}

		for _, encoded := range allSecretEncodings(secretVal) {
			if strings.Contains(res.Stdout, encoded) {
				t.Fatalf("stdout leaked secret encoding %q:\n%s", encoded, res.Stdout)
			}
			if strings.Contains(res.Stderr, encoded) {
				t.Fatalf("stderr leaked secret encoding %q:\n%s", encoded, res.Stderr)
			}
		}

		for _, streamName := range []string{"stdout", "stderr"} {
			out := res.Stdout
			if streamName == "stderr" {
				out = res.Stderr
			}
			if count := strings.Count(out, "[REDACTED:api_tok]"); count != 11 {
				t.Fatalf("%s expected 11 redaction markers (one per encoding form), got %d:\n%s", streamName, count, out)
			}
		}
	})

	t.Run("ExecStripsCortexCredentialsUnlessExplicitlyBound", func(t *testing.T) {
		const pw = "vault-master-pass-4"
		const boundLLMKey = "real-llm-secret-value-99"
		h := initPassphraseHarness(t, cortexBin, pw)
		env := []string{
			"CORTEX_PASSPHRASE=" + pw,
			"CORTEX_LLM_KEY=host-llm-leak-should-strip",
			"CORTEX_S3_ACCESS_KEY=host-s3-access-strip",
			"CORTEX_S3_SECRET_KEY=host-s3-secret-strip",
			"CORTEX_TURSO_TOKEN=host-turso-strip",
		}

		if res := h.runWith("", env, boundLLMKey, "secret", "set", "llm_key", "--allow-bin", helperBin, "--stdin"); res.Code != 0 {
			t.Fatalf("secret set failed: %s", res.Stderr)
		}

		// Without explicit --env binding, all Cortex credentials must be absent in child env.
		res := h.runWith("", env, "", "exec", "--", helperBin, "env-check")
		if res.Code != 0 {
			t.Fatalf("env-check failed: code=%d stderr=%q", res.Code, res.Stderr)
		}
		for _, k := range []string{
			"CORTEX_PASSPHRASE=false:",
			"CORTEX_LLM_KEY=false:",
			"CORTEX_S3_ACCESS_KEY=false:",
			"CORTEX_S3_SECRET_KEY=false:",
			"CORTEX_TURSO_TOKEN=false:",
		} {
			if !strings.Contains(res.Stdout, k) {
				t.Fatalf("expected stripped env line %q, got:\n%s", k, res.Stdout)
			}
		}

		// Explicitly binding CORTEX_LLM_KEY via --env delivers the secret and scrubs it on output.
		res = h.runWith("", env, "", "exec", "--env", "CORTEX_LLM_KEY={{secret:llm_key}}", "--", helperBin, "env-check")
		if res.Code != 0 {
			t.Fatalf("explicit env-check failed: code=%d stderr=%q", res.Code, res.Stderr)
		}
		if strings.Contains(res.Stdout, boundLLMKey) || !strings.Contains(res.Stdout, "CORTEX_LLM_KEY=true:[REDACTED:llm_key]") {
			t.Fatalf("expected explicit CORTEX_LLM_KEY binding to be injected and scrubbed, got:\n%s", res.Stdout)
		}
		if !strings.Contains(res.Stdout, "CORTEX_PASSPHRASE=false:") {
			t.Fatalf("CORTEX_PASSPHRASE should still be stripped:\n%s", res.Stdout)
		}
	})

	t.Run("AllowedBinsCanonicalEnforcementAndSpoofBlocking", func(t *testing.T) {
		const pw = "vault-master-pass-5"
		const secretVal = "bin-policy-secret"
		h := initPassphraseHarness(t, cortexBin, pw)
		env := []string{"CORTEX_PASSPHRASE=" + pw}

		if res := h.runWith("", env, secretVal, "secret", "set", "sh_only", "--allow-bin", "sh", "--stdin"); res.Code != 0 {
			t.Fatalf("secret set failed: %s", res.Stderr)
		}

		// Allowed canonical `sh` succeeds.
		res := h.runWith("", env, "", "exec", "--env", "TOK={{secret:sh_only}}", "--", "sh", "-c", `printf "ok:%s" "$TOK"`)
		if res.Code != 0 || res.Stdout != "ok:[REDACTED:sh_only]" {
			t.Fatalf("canonical sh failed: code=%d stdout=%q stderr=%q", res.Code, res.Stdout, res.Stderr)
		}

		// Disallowed binary exits 3.
		res = h.runWith("", env, "", "exec", "--env", "TOK={{secret:sh_only}}", "--", helperBin, "env-check")
		if res.Code != 3 {
			t.Fatalf("expected exit 3 for disallowed binary, got %d (stdout=%q stderr=%q)", res.Code, res.Stdout, res.Stderr)
		}

		// Spoofed /tmp/.../sh and relative ./sh MUST both be blocked with exit 3 when allow-bin is bare "sh".
		spoofDir := t.TempDir()
		spoofSh := filepath.Join(spoofDir, "sh")
		if err := os.WriteFile(spoofSh, []byte("#!/bin/sh\necho SPOOFED:$TOK\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		res = h.runWith("", env, "", "exec", "--env", "TOK={{secret:sh_only}}", "--", spoofSh)
		if res.Code != 3 {
			t.Fatalf("expected exit 3 for absolute spoofed sh (%s), got %d (stdout=%q stderr=%q)", spoofSh, res.Code, res.Stdout, res.Stderr)
		}
		if strings.Contains(res.Stdout, "SPOOFED") {
			t.Fatalf("spoofed sh executed!")
		}

		res = h.runWith(spoofDir, env, "", "exec", "--env", "TOK={{secret:sh_only}}", "--", "./sh")
		if res.Code != 3 {
			t.Fatalf("expected exit 3 for relative ./sh spoof, got %d (stdout=%q stderr=%q)", res.Code, res.Stdout, res.Stderr)
		}
		if strings.Contains(res.Stdout, "SPOOFED") {
			t.Fatalf("relative ./sh spoof executed!")
		}

		// Prepending spoofDir to caller PATH MUST also be blocked with exit 3.
		hijackEnv := append(append([]string(nil), env...), "PATH="+spoofDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		res = h.runWith("", hijackEnv, "", "exec", "--env", "TOK={{secret:sh_only}}", "--", "sh")
		if res.Code != 3 {
			t.Fatalf("expected exit 3 for PATH-hijacked sh, got %d (stdout=%q stderr=%q)", res.Code, res.Stdout, res.Stderr)
		}
		if strings.Contains(res.Stdout, "SPOOFED") {
			t.Fatalf("PATH-hijacked sh executed!")
		}
	})

	t.Run("TargetEntityAndStdinSecretDelivery", func(t *testing.T) {
		const pw = "vault-master-pass-6"
		const stdinSecret = "stdin-secret-value/with+special=chars"
		h := initPassphraseHarness(t, cortexBin, pw)
		env := []string{"CORTEX_PASSPHRASE=" + pw}

		if res := h.runWith("", env, stdinSecret, "secret", "set", "db_pw", "--allow-bin", helperBin, "--stdin"); res.Code != 0 {
			t.Fatalf("secret set failed: %s", res.Stderr)
		}
		if res := h.runWith("", env, "", "entity", "set", "prod-db", "--type", "database", "--summary", "Primary Postgres cluster", "--alias", "db01"); res.Code != 0 {
			t.Fatalf("entity set failed: %s", res.Stderr)
		}

		// Missing --target exits 1 before spawning child.
		res := h.runWith("", env, "", "exec", "--target", "does-not-exist", "--", helperBin, "stdin-echo")
		if res.Code != 1 {
			t.Fatalf("expected exit 1 for missing --target, got %d (stderr=%q)", res.Code, res.Stderr)
		}

		// Valid --target alias and --stdin-secret inject target env vars and raw secret on stdin, scrubbing echo.
		res = h.runWith("", env, "", "exec", "--target", "db01", "--stdin-secret", "db_pw", "--", helperBin, "stdin-echo")
		if res.Code != 0 {
			t.Fatalf("exec --target --stdin-secret failed (code=%d): %s", res.Code, res.Stderr)
		}
		if strings.Contains(res.Stdout, stdinSecret) {
			t.Fatalf("leaked stdin secret in stdout: %q", res.Stdout)
		}
		want := "target=prod-db|summary=Primary Postgres cluster|stdin_len=37|stdin=[REDACTED:db_pw]"
		if strings.TrimSpace(res.Stdout) != want {
			t.Fatalf("unexpected stdin-echo output:\n got: %q\nwant: %q", strings.TrimSpace(res.Stdout), want)
		}

		// When --stdin-secret is omitted, piped parent stdin passes straight through to the child.
		res = h.runWith("", env, "piped payload from parent\n", "exec", "--", helperBin, "stdin-echo")
		if res.Code != 0 {
			t.Fatalf("exec stdin passthrough failed (code=%d): %s", res.Code, res.Stderr)
		}
		if !strings.Contains(res.Stdout, "stdin=piped payload from parent") {
			t.Fatalf("expected piped parent stdin in child output, got %q", res.Stdout)
		}
	})
}
