package execproxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	key         string
	replacement []byte
}

// ScrubWriter wraps an io.Writer and replaces every occurrence of any injected secret
// across all configured encodings with [REDACTED:<key>], safely handling chunked writes
// and overlapping matches across multiple secrets.
type ScrubWriter struct {
	mu       sync.Mutex
	dst      io.Writer
	patterns []scrubPattern
	byFirst  [256][]int
	maxLen   int
	buf      []byte
	redacted bool
}

// Redacted reports whether any secret pattern was replaced by this writer.
func (w *ScrubWriter) Redacted() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.redacted
}

// Clear zeroes all in-memory pattern needles and residual buffer bytes.
func (w *ScrubWriter) Clear() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.patterns {
		clear(w.patterns[i].needle)
	}
	w.patterns = nil
	for i := range w.byFirst {
		w.byFirst[i] = nil
	}
	clear(w.buf)
	w.buf = nil
	w.maxLen = 0
}

// NewScrubWriter constructs a streaming ScrubWriter for the given secrets and encodings.
func NewScrubWriter(dst io.Writer, secrets []SecretValue, encodings []string) *ScrubWriter {
	if dst == nil {
		dst = io.Discard
	}
	patterns := buildPatterns(secrets, encodings)
	w := &ScrubWriter{
		dst:      dst,
		patterns: patterns,
	}
	for i, p := range patterns {
		if len(p.needle) > w.maxLen {
			w.maxLen = len(p.needle)
		}
		if len(p.needle) > 0 {
			b := p.needle[0]
			w.byFirst[b] = append(w.byFirst[b], i)
		}
	}
	return w
}

func isPEMArmorLine(line string) bool {
	return (strings.HasPrefix(line, "-----BEGIN ") && strings.HasSuffix(line, "-----")) ||
		(strings.HasPrefix(line, "-----END ") && strings.HasSuffix(line, "-----"))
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
	add := func(needle []byte, key string, repl []byte) {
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
			key:         key,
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
			add(s.Value, s.Key, repl)
			if escHTML := jsonEscapeString(rawStr, true); escHTML != "" && escHTML != rawStr {
				add([]byte(escHTML), s.Key, repl)
			}
			if escPlain := jsonEscapeString(rawStr, false); escPlain != "" && escPlain != rawStr {
				add([]byte(escPlain), s.Key, repl)
			}
			if strings.Contains(rawStr, "\n") {
				normLines := strings.ReplaceAll(rawStr, "\r\n", "\n")
				for _, line := range strings.Split(normLines, "\n") {
					trimmed := strings.TrimSpace(line)
					if len(trimmed) >= 8 && !isPEMArmorLine(trimmed) {
						add([]byte(trimmed), s.Key, repl)
					}
				}
			}
		}
		if encSet["base64"] {
			b64Variants := []string{
				base64.StdEncoding.EncodeToString(s.Value),
				base64.RawStdEncoding.EncodeToString(s.Value),
				base64.URLEncoding.EncodeToString(s.Value),
				base64.RawURLEncoding.EncodeToString(s.Value),
			}
			for _, v := range b64Variants {
				add([]byte(v), s.Key, repl)
				for _, width := range []int{76, 64} {
					if len(v) > width {
						add([]byte(wrapLines(v, width, "\n")), s.Key, repl)
						add([]byte(wrapLines(v, width, "\r\n")), s.Key, repl)
					}
				}
			}
			// Alignment-shifted Base64 cores (offsets 1 and 2) to catch secrets embedded
			// inside larger Base64 blobs such as HTTP Basic Auth headers.
			if len(s.Value) >= 6 {
				for _, offset := range []int{1, 2} {
					padded := make([]byte, offset+len(s.Value))
					copy(padded[offset:], s.Value)
					for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
						full := enc.EncodeToString(padded)
						// Leading chars depend on the unknown prefix bytes:
						// offset 1 -> skip first 2 chars; offset 2 -> skip first 3 chars.
						start := offset + 1
						// Trailing chars depend on the unknown suffix byte count.
						remBytes := (offset + len(s.Value)) % 3
						end := len(full)
						if remBytes != 0 {
							end = len(full) - (remBytes + 1)
						}
						if end-start >= 4 {
							add([]byte(full[start:end]), s.Key, repl)
						}
					}
					clear(padded)
				}
			}
		}
		if encSet["hex"] {
			lower := hex.EncodeToString(s.Value)
			add([]byte(lower), s.Key, repl)
			add([]byte(strings.ToUpper(lower)), s.Key, repl)
		}
		if encSet["url"] {
			q := url.QueryEscape(rawStr)
			p := url.PathEscape(rawStr)
			r := rfc3986Escape(rawStr)
			add([]byte(q), s.Key, repl)
			add([]byte(p), s.Key, repl)
			add([]byte(r), s.Key, repl)
			add([]byte(lowercasePercentHex(q)), s.Key, repl)
			add([]byte(lowercasePercentHex(p)), s.Key, repl)
			add([]byte(lowercasePercentHex(r)), s.Key, repl)
			// Double URL-encoding variants.
			qq := url.QueryEscape(q)
			pp := url.PathEscape(p)
			rr := rfc3986Escape(r)
			add([]byte(qq), s.Key, repl)
			add([]byte(pp), s.Key, repl)
			add([]byte(rr), s.Key, repl)
			add([]byte(lowercasePercentHex(qq)), s.Key, repl)
			add([]byte(lowercasePercentHex(pp)), s.Key, repl)
			add([]byte(lowercasePercentHex(rr)), s.Key, repl)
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

// rfc3986Escape matches JS encodeURIComponent unreserved characters (leaving !'()* unescaped).
func rfc3986Escape(s string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' ||
			c == '!' || c == '\'' || c == '(' || c == ')' || c == '*'
		if isUnreserved {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0F])
		}
	}
	return b.String()
}

func wrapLines(s string, width int, sep string) string {
	if width <= 0 || len(s) <= width {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + (len(s)/width)*len(sep))
	for i := 0; i < len(s); i += width {
		if i > 0 {
			b.WriteString(sep)
		}
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
	}
	return b.String()
}

func jsonEscapeString(s string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return ""
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	if len(out) >= 2 && out[0] == '"' && out[len(out)-1] == '"' {
		return out[1 : len(out)-1]
	}
	return ""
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

type matchSpan struct {
	start int
	end   int
	key   string
	repl  []byte
}

// scrubRegion scans data[0:limit] for all matching patterns, coalesces overlapping spans
// so no suffix of an overlapping second secret can leak, and returns the scrubbed bytes
// along with the consumed byte index.
func (w *ScrubWriter) scrubRegion(data []byte, limit int) (out []byte, consumed int) {
	if limit <= 0 {
		return nil, 0
	}

	var spans []matchSpan
	for i := 0; i < limit; i++ {
		idxs := w.byFirst[data[i]]
		for _, pIdx := range idxs {
			pat := w.patterns[pIdx]
			if bytes.HasPrefix(data[i:], pat.needle) {
				spans = append(spans, matchSpan{
					start: i,
					end:   i + len(pat.needle),
					key:   pat.key,
					repl:  pat.replacement,
				})
				// patterns are sorted longest-first, so the first match at i is longest.
				break
			}
		}
	}

	if len(spans) == 0 {
		return append([]byte(nil), data[:limit]...), limit
	}

	w.redacted = true
	// Coalesce overlapping spans.
	type mergedSpan struct {
		start int
		end   int
		keys  []string
		repl  []byte
	}
	merged := make([]mergedSpan, 0, len(spans))
	for _, sp := range spans {
		if len(merged) > 0 && sp.start < merged[len(merged)-1].end {
			last := &merged[len(merged)-1]
			if sp.end > last.end {
				last.end = sp.end
			}
			if !slices.Contains(last.keys, sp.key) {
				last.keys = append(last.keys, sp.key)
				last.repl = append(last.repl, sp.repl...)
			}
		} else {
			merged = append(merged, mergedSpan{
				start: sp.start,
				end:   sp.end,
				keys:  []string{sp.key},
				repl:  append([]byte(nil), sp.repl...),
			})
		}
	}

	out = make([]byte, 0, limit)
	pos := 0
	for _, ms := range merged {
		if ms.start > pos {
			out = append(out, data[pos:ms.start]...)
		}
		out = append(out, ms.repl...)
		pos = ms.end
	}
	if pos < limit {
		out = append(out, data[pos:limit]...)
		pos = limit
	}
	return out, pos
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

	out, consumed := w.scrubRegion(w.buf, limit)
	if len(out) > 0 {
		if _, err := w.dst.Write(out); err != nil {
			return 0, err
		}
	}

	rem := len(w.buf) - consumed
	copy(w.buf[:rem], w.buf[consumed:])
	clear(w.buf[rem:])
	w.buf = w.buf[:rem]
	return len(p), nil
}

// Flush drains and scrubs all remaining buffered bytes to the underlying writer.
func (w *ScrubWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.buf) == 0 {
		return nil
	}
	out, _ := w.scrubRegion(w.buf, len(w.buf))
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
