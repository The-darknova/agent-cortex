package execproxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
)

// SecretValue associates a secret key name with its raw plaintext value for scrubbing.
type SecretValue struct {
	Key   string
	Value []byte
}

type scrubPattern struct {
	needle      []byte
	replacement []byte
}

// ScrubWriter wraps an io.Writer and replaces every occurrence of any injected secret
// across all configured encodings with [REDACTED:<key>], safely handling chunked writes.
type ScrubWriter struct {
	mu       sync.Mutex
	dst      io.Writer
	patterns []scrubPattern
	maxLen   int
	buf      []byte
}

// NewScrubWriter constructs a streaming ScrubWriter for the given secrets and encodings.
func NewScrubWriter(dst io.Writer, secrets []SecretValue, encodings []string) *ScrubWriter {
	patterns := buildPatterns(secrets, encodings)
	maxLen := 0
	for _, p := range patterns {
		if len(p.needle) > maxLen {
			maxLen = len(p.needle)
		}
	}
	return &ScrubWriter{
		dst:      dst,
		patterns: patterns,
		maxLen:   maxLen,
	}
}

func buildPatterns(secrets []SecretValue, encodings []string) []scrubPattern {
	if len(secrets) == 0 || len(encodings) == 0 {
		return nil
	}
	encSet := make(map[string]bool, len(encodings))
	for _, e := range encodings {
		encSet[e] = true
	}

	seen := make(map[string]struct{})
	var patterns []scrubPattern
	add := func(needle []byte, repl []byte) {
		if len(needle) == 0 {
			return
		}
		ns := string(needle)
		if _, dup := seen[ns]; dup {
			return
		}
		seen[ns] = struct{}{}
		patterns = append(patterns, scrubPattern{
			needle:      append([]byte(nil), needle...),
			replacement: repl,
		})
	}

	for _, s := range secrets {
		if len(s.Value) == 0 {
			continue
		}
		repl := []byte("[REDACTED:" + s.Key + "]")
		rawStr := string(s.Value)

		if encSet["raw"] {
			add(s.Value, repl)
		}
		if encSet["base64"] {
			add([]byte(base64.StdEncoding.EncodeToString(s.Value)), repl)
			add([]byte(base64.RawStdEncoding.EncodeToString(s.Value)), repl)
			add([]byte(base64.URLEncoding.EncodeToString(s.Value)), repl)
			add([]byte(base64.RawURLEncoding.EncodeToString(s.Value)), repl)
		}
		if encSet["hex"] {
			lower := hex.EncodeToString(s.Value)
			add([]byte(lower), repl)
			add([]byte(strings.ToUpper(lower)), repl)
		}
		if encSet["url"] {
			q := url.QueryEscape(rawStr)
			p := url.PathEscape(rawStr)
			add([]byte(q), repl)
			add([]byte(p), repl)
			add([]byte(lowercasePercentHex(q)), repl)
			add([]byte(lowercasePercentHex(p)), repl)
		}
	}

	sort.Slice(patterns, func(i, j int) bool {
		if len(patterns[i].needle) != len(patterns[j].needle) {
			return len(patterns[i].needle) > len(patterns[j].needle)
		}
		return bytes.Compare(patterns[i].needle, patterns[j].needle) < 0
	})
	return patterns
}

func lowercasePercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexDigit(b[i+1]) && isHexDigit(b[i+2]) {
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

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// Write buffers up to maxPatternLen-1 trailing bytes across writes so boundary-split
// patterns are always detected and replaced with [REDACTED:<key>].
func (w *ScrubWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.maxLen == 0 {
		return w.dst.Write(p)
	}

	w.buf = append(w.buf, p...)
	limit := len(w.buf) - (w.maxLen - 1)
	if limit <= 0 {
		return len(p), nil
	}

	var out []byte
	i := 0
	for i < limit {
		matched := false
		for _, pat := range w.patterns {
			if bytes.HasPrefix(w.buf[i:], pat.needle) {
				out = append(out, pat.replacement...)
				i += len(pat.needle)
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, w.buf[i])
			i++
		}
	}

	rem := len(w.buf) - i
	copy(w.buf[:rem], w.buf[i:])
	w.buf = w.buf[:rem]

	if len(out) > 0 {
		if _, err := w.dst.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Flush drains and scrubs all remaining buffered bytes to the underlying writer.
func (w *ScrubWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.buf) == 0 {
		return nil
	}
	var out []byte
	i := 0
	for i < len(w.buf) {
		matched := false
		for _, pat := range w.patterns {
			if bytes.HasPrefix(w.buf[i:], pat.needle) {
				out = append(out, pat.replacement...)
				i += len(pat.needle)
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, w.buf[i])
			i++
		}
	}
	clear(w.buf)
	w.buf = w.buf[:0]

	if len(out) > 0 {
		_, err := w.dst.Write(out)
		return err
	}
	return nil
}

// ValidEncodings lists all supported scrub encodings.
var ValidEncodings = []string{"raw", "base64", "hex", "url"}

// FilterValidEncodings ensures only supported encodings are used.
func FilterValidEncodings(encs []string) []string {
	var out []string
	for _, e := range encs {
		if slices.Contains(ValidEncodings, e) {
			out = append(out, e)
		}
	}
	return out
}
