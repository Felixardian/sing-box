package httpdebug

import (
	"bytes"
	"context"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const bodySearchMaxBytes = 512 * 1024

type filterTermKind uint8

const (
	termWord filterTermKind = iota
	termMethod
	termStatus
	termType
	termHost
	termHeader
	termDuration
	termSize
	termBody
	termReqBody
	termResBody
)

type filterTerm struct {
	kind    filterTermKind
	negated bool
	raw     string
	values  []string
	// Numeric comparison bounds for duration (ms) and size (bytes).
	op    string
	bound int64
	// Header matcher components.
	headerName  string
	headerValue string
	headerSplit bool
}

type captureFilter struct {
	memoryTerms []filterTerm
	bodyTerms   []filterTerm
}

func (f captureFilter) empty() bool {
	return len(f.memoryTerms) == 0 && len(f.bodyTerms) == 0
}

func (f captureFilter) needsBody() bool {
	return len(f.bodyTerms) > 0
}

func parseCaptureFilter(input string) captureFilter {
	tokens := tokenizeFilterQuery(input)
	var parsed captureFilter
	for _, token := range tokens {
		if token == "" {
			continue
		}
		term := parseFilterToken(token)
		if term.kind == termBody || term.kind == termReqBody || term.kind == termResBody {
			parsed.bodyTerms = append(parsed.bodyTerms, term)
		} else {
			parsed.memoryTerms = append(parsed.memoryTerms, term)
		}
	}
	return parsed
}

// tokenizeFilterQuery splits whitespace-delimited terms while preserving quoted
// segments such as body:"hello world" or -"exact match".
func tokenizeFilterQuery(input string) []string {
	var tokens []string
	var current strings.Builder
	var quote rune
	inToken := false
	flush := func() {
		if inToken {
			tokens = append(tokens, current.String())
			current.Reset()
			inToken = false
		}
	}
	for _, r := range input {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				current.WriteRune(r)
			}
			continue
		}
		switch r {
		case '"', '\'':
			quote = r
			inToken = true
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			current.WriteRune(r)
			inToken = true
		}
	}
	flush()
	return tokens
}

func parseFilterToken(token string) filterTerm {
	negated := false
	body := token
	if strings.HasPrefix(body, "-") && len(body) > 1 {
		negated = true
		body = body[1:]
	}
	lowered := strings.ToLower(body)
	if colon := strings.IndexByte(lowered, ':'); colon > 0 && colon+1 < len(lowered) {
		key := lowered[:colon]
		value := lowered[colon+1:]
		switch key {
		case "method", "m":
			if values := splitFilterCSV(value); len(values) > 0 {
				return filterTerm{kind: termMethod, negated: negated, raw: value, values: values}
			}
		case "status", "s":
			if values := splitFilterCSV(value); len(values) > 0 {
				return filterTerm{kind: termStatus, negated: negated, raw: value, values: values}
			}
		case "type", "t":
			if values := splitFilterCSV(value); len(values) > 0 {
				return filterTerm{kind: termType, negated: negated, raw: value, values: values}
			}
		case "host", "h":
			if values := splitFilterCSV(value); len(values) > 0 {
				return filterTerm{kind: termHost, negated: negated, raw: value, values: values}
			}
		case "header", "hdr":
			term := filterTerm{kind: termHeader, negated: negated, raw: value}
			if idx := strings.IndexAny(value, "=:"); idx >= 0 {
				term.headerSplit = true
				term.headerName = strings.TrimSpace(value[:idx])
				term.headerValue = strings.TrimSpace(value[idx+1:])
			}
			return term
		case "body":
			return filterTerm{kind: termBody, negated: negated, raw: value}
		case "reqbody":
			return filterTerm{kind: termReqBody, negated: negated, raw: value}
		case "resbody":
			return filterTerm{kind: termResBody, negated: negated, raw: value}
		case "min-ms":
			if bound, ok := parseDurationBound(value); ok {
				return filterTerm{kind: termDuration, negated: negated, raw: value, op: ">=", bound: bound}
			}
		case "duration":
			if op, bound, ok := parseComparisonBound(value, parseDurationBound); ok {
				return filterTerm{kind: termDuration, negated: negated, raw: value, op: op, bound: bound}
			}
		case "min-bytes":
			if bound, ok := parseSizeBound(value); ok {
				return filterTerm{kind: termSize, negated: negated, raw: value, op: ">=", bound: bound}
			}
		case "size":
			if op, bound, ok := parseComparisonBound(value, parseSizeBound); ok {
				return filterTerm{kind: termSize, negated: negated, raw: value, op: op, bound: bound}
			}
		}
	}
	return filterTerm{kind: termWord, negated: negated, raw: lowered}
}

func splitFilterCSV(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseComparisonBound(value string, parse func(string) (int64, bool)) (string, int64, bool) {
	op := ">="
	rest := strings.TrimSpace(value)
	for _, prefix := range []string{">=", "<=", ">", "<", "="} {
		if strings.HasPrefix(rest, prefix) {
			op = prefix
			rest = strings.TrimSpace(rest[len(prefix):])
			break
		}
	}
	bound, ok := parse(rest)
	return op, bound, ok
}

func parseDurationBound(value string) (int64, bool) {
	v := strings.TrimSpace(strings.ToLower(value))
	multiplier := int64(1)
	if strings.HasSuffix(v, "ms") {
		v = strings.TrimSpace(strings.TrimSuffix(v, "ms"))
	} else if strings.HasSuffix(v, "s") {
		v = strings.TrimSpace(strings.TrimSuffix(v, "s"))
		multiplier = 1000
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n * multiplier, true
}

func parseSizeBound(value string) (int64, bool) {
	v := strings.TrimSpace(strings.ToLower(value))
	multiplier := int64(1)
	switch {
	case strings.HasSuffix(v, "mb"):
		v = strings.TrimSpace(strings.TrimSuffix(v, "mb"))
		multiplier = 1024 * 1024
	case strings.HasSuffix(v, "m"):
		v = strings.TrimSpace(strings.TrimSuffix(v, "m"))
		multiplier = 1024 * 1024
	case strings.HasSuffix(v, "kb"):
		v = strings.TrimSpace(strings.TrimSuffix(v, "kb"))
		multiplier = 1024
	case strings.HasSuffix(v, "k"):
		v = strings.TrimSpace(strings.TrimSuffix(v, "k"))
		multiplier = 1024
	case strings.HasSuffix(v, "b"):
		v = strings.TrimSpace(strings.TrimSuffix(v, "b"))
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n * multiplier, true
}

func compareBound(actual int64, op string, bound int64) bool {
	switch op {
	case ">":
		return actual > bound
	case ">=":
		return actual >= bound
	case "<":
		return actual < bound
	case "<=":
		return actual <= bound
	case "=":
		return actual == bound
	default:
		return actual >= bound
	}
}

func exchangeContentType(r *Exchange) string {
	raw := headerValue(r.Response, "Content-Type")
	if raw == "" {
		raw = headerValue(r.Request, "Content-Type")
	}
	if semi := strings.IndexByte(raw, ';'); semi >= 0 {
		raw = raw[:semi]
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func exchangeContentCategory(protocol string, rawTCP bool, status int, upgradeHeader string, contentType string) string {
	if protocol == "WebSocket" || (status == 101 && strings.EqualFold(strings.TrimSpace(upgradeHeader), "websocket")) {
		return "ws"
	}
	if rawTCP || protocol == "TCP" || protocol == "TLS/TCP" {
		return "tcp"
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	switch {
	case ct == "":
		return "other"
	case ct == "text/event-stream":
		return "sse"
	case strings.Contains(ct, "json"):
		return "json"
	case ct == "text/html" || ct == "application/xhtml+xml":
		return "html"
	case strings.Contains(ct, "xml"):
		return "xml"
	case strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript"):
		return "js"
	case ct == "text/css":
		return "css"
	case ct == "application/x-www-form-urlencoded" || ct == "multipart/form-data":
		return "form"
	case strings.HasPrefix(ct, "image/"):
		return "image"
	case strings.HasPrefix(ct, "audio/") || strings.HasPrefix(ct, "video/"):
		return "media"
	case strings.HasPrefix(ct, "font/") || strings.Contains(ct, "fontobject") || strings.Contains(ct, "woff"):
		return "font"
	case strings.HasPrefix(ct, "text/"):
		return "text"
	default:
		return "other"
	}
}

func matchesStatusToken(status int, errText string, token string) bool {
	switch token {
	case "err", "error":
		return status >= 400 || errText != ""
	case "ok":
		return status >= 200 && status < 300
	case "1xx":
		return status >= 100 && status < 200
	case "2xx":
		return status >= 200 && status < 300
	case "3xx":
		return status >= 300 && status < 400
	case "4xx":
		return status >= 400 && status < 500
	case "5xx":
		return status >= 500 && status < 600
	}
	if dash := strings.IndexByte(token, '-'); dash > 0 && dash+1 < len(token) {
		low, err1 := strconv.Atoi(token[:dash])
		high, err2 := strconv.Atoi(token[dash+1:])
		if err1 == nil && err2 == nil {
			return status >= low && status <= high
		}
	}
	if code, err := strconv.Atoi(token); err == nil {
		return status == code
	}
	return false
}

func matchesTypeToken(ct string, category string, token string) bool {
	switch token {
	case "websocket":
		token = "ws"
	case "javascript":
		token = "js"
	case "img":
		token = "image"
	}
	if category == token {
		return true
	}
	if token == "text" && strings.HasPrefix(ct, "text/") {
		return true
	}
	return ct != "" && strings.Contains(ct, token)
}

func matchesHostToken(r *Exchange, token string) bool {
	if strings.Contains(strings.ToLower(r.Metadata.Host), token) {
		return true
	}
	if strings.Contains(strings.ToLower(r.Metadata.Destination), token) {
		return true
	}
	for _, rawURL := range []string{r.Request.URL, r.OriginalURL} {
		if rawURL == "" {
			continue
		}
		if parsed, err := url.Parse(rawURL); err == nil && parsed.Host != "" {
			if strings.Contains(strings.ToLower(parsed.Host), token) {
				return true
			}
		}
	}
	return false
}

func matchesHeaderTerm(r *Exchange, term filterTerm) bool {
	checkList := func(headers []Header) bool {
		for _, header := range headers {
			name := strings.ToLower(header.Name)
			val := strings.ToLower(header.Value)
			if term.headerSplit {
				nameOK := term.headerName == "" || strings.Contains(name, term.headerName)
				valOK := term.headerValue == "" || strings.Contains(val, term.headerValue)
				if nameOK && valOK {
					return true
				}
			} else if strings.Contains(name, term.raw) || strings.Contains(val, term.raw) {
				return true
			}
		}
		return false
	}
	return checkList(r.Request.Headers) || checkList(r.Response.Headers) ||
		checkList(r.Request.Trailers) || checkList(r.Response.Trailers)
}

func (f captureFilter) matchesMemory(r *Exchange, parentText string, now int64) bool {
	if len(f.memoryTerms) == 0 {
		return true
	}
	var text string
	textLoaded := false
	var ct string
	var category string
	typeLoaded := false
	for _, term := range f.memoryTerms {
		matched := false
		switch term.kind {
		case termWord:
			if !textLoaded {
				text = r.searchText()
				textLoaded = true
			}
			matched = strings.Contains(text, term.raw) || strings.Contains(parentText, term.raw)
		case termMethod:
			method := strings.ToLower(r.Request.Method)
			matched = slices.Contains(term.values, method)
		case termStatus:
			for _, v := range term.values {
				if matchesStatusToken(r.Response.Status, r.Error, v) {
					matched = true
					break
				}
			}
		case termType:
			if !typeLoaded {
				ct = exchangeContentType(r)
				category = exchangeContentCategory(r.Request.Protocol, r.Metadata.RawTCP, r.Response.Status, headerValue(r.Response, "Upgrade"), ct)
				typeLoaded = true
			}
			for _, v := range term.values {
				if matchesTypeToken(ct, category, v) {
					matched = true
					break
				}
			}
		case termHost:
			for _, v := range term.values {
				if matchesHostToken(r, v) {
					matched = true
					break
				}
			}
		case termHeader:
			matched = matchesHeaderTerm(r, term)
		case termDuration:
			duration := r.DurationMS
			if !r.Complete {
				duration = max(0, now-r.StartedAt)
			}
			matched = compareBound(duration, term.op, term.bound)
		case termSize:
			matched = compareBound(r.Request.BodyBytes+r.Response.BodyBytes, term.op, term.bound)
		}
		if term.negated {
			if matched {
				return false
			}
		} else if !matched {
			return false
		}
	}
	return true
}

// canPossiblyMatchBody checks in-memory byte counts so positive body searches
// skip disk I/O for exchanges with no captured body in the requested direction.
func (f captureFilter) canPossiblyMatchBody(r *Exchange) bool {
	for _, term := range f.bodyTerms {
		if term.negated {
			continue
		}
		switch term.kind {
		case termReqBody:
			if r.Request.CapturedBytes == 0 {
				return false
			}
		case termResBody:
			if r.Response.CapturedBytes == 0 {
				return false
			}
		case termBody:
			if r.Request.CapturedBytes == 0 && r.Response.CapturedBytes == 0 {
				return false
			}
		}
	}
	return true
}

// matchesBodyTerms opens a snapshot outside Store.mu and streams decoded body
// prefixes (up to bodySearchMaxBytes per direction) to evaluate body terms.
func (s *Store) matchesBodyTerms(id string, terms []filterTerm) bool {
	snap, err := s.snapshot(id)
	if err != nil {
		return false
	}
	defer snap.close()
	for _, term := range terms {
		matched := false
		switch term.kind {
		case termReqBody:
			matched = snapshotBodyContains(snap, false, term.raw)
		case termResBody:
			matched = snapshotBodyContains(snap, true, term.raw)
		case termBody:
			matched = snapshotBodyContains(snap, false, term.raw) || snapshotBodyContains(snap, true, term.raw)
		}
		if term.negated {
			if matched {
				return false
			}
		} else if !matched {
			return false
		}
	}
	return true
}

func snapshotBodyContains(snap *bodySnapshot, response bool, loweredNeedle string) bool {
	if loweredNeedle == "" {
		return true
	}
	message := snap.message(response)
	if message.CapturedBytes == 0 {
		return false
	}
	reader := snap.reader(response)
	encodings, err := contentEncodings(messageContentEncoding(message))
	if err == nil && slices.ContainsFunc(encodings, func(encoding string) bool { return encoding != "identity" }) {
		state := &bodyReadContext{ctx: context.Background()}
		if decoder, decErr := newBodyContentReader(state, reader, encodings); decErr == nil {
			defer decoder.Close()
			if readerContainsLower(decoder, loweredNeedle, bodySearchMaxBytes) {
				return true
			}
			return false
		}
		// Fall back to raw bytes when the captured prefix cannot be decoded.
		reader = snap.reader(response)
	}
	return readerContainsLower(reader, loweredNeedle, bodySearchMaxBytes)
}

func readerContainsLower(reader io.Reader, loweredNeedle string, limit int64) bool {
	needleBytes := []byte(loweredNeedle)
	if len(needleBytes) == 0 {
		return true
	}
	overlap := max(len(needleBytes)-1, utf8.UTFMax)
	buf := make([]byte, 16*1024)
	var tail []byte
	var total int64
	for total < limit {
		toRead := len(buf)
		if rem := limit - total; int64(toRead) > rem {
			toRead = int(rem)
		}
		n, err := reader.Read(buf[:toRead])
		if n > 0 {
			total += int64(n)
			window := make([]byte, len(tail)+n)
			copy(window, tail)
			copy(window[len(tail):], buf[:n])
			lowered := bytes.ToLower(window)
			if bytes.Contains(lowered, needleBytes) {
				return true
			}
			if len(window) > overlap {
				tail = append(tail[:0], window[len(window)-overlap:]...)
			} else {
				tail = append(tail[:0], window...)
			}
		}
		if err != nil {
			break
		}
	}
	return false
}
