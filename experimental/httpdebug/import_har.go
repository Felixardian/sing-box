package httpdebug

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	harImportMaxFileBytes = 64 << 20
	harImportMaxEntries   = 5000
	harImportMaxBodyBytes = 4 << 20
	harImportMaxHeaders   = 512
)

// HARImportResult reports how many exchanges were imported from a HAR document.
type HARImportResult struct {
	Imported int `json:"imported"`
	Skipped  int `json:"skipped"`
}

type harDocument struct {
	Log *harLog `json:"log"`
}

type harLog struct {
	Version string            `json:"version"`
	Entries []json.RawMessage `json:"entries"`
}

type harImportEntry struct {
	StartedDateTime string            `json:"startedDateTime"`
	Time            float64           `json:"time"`
	Request         *harImportRequest `json:"request"`
	Response        *harImportResp    `json:"response"`
	Timings         *harImportTimings `json:"timings"`
	BBox            *harImportBBox    `json:"_bBox"`
}

type harImportHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harImportParam struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harImportPostData struct {
	MimeType           string           `json:"mimeType"`
	Text               string           `json:"text"`
	Encoding           string           `json:"encoding"`
	UnderscoreEncoding string           `json:"_encoding"`
	Params             []harImportParam `json:"params"`
	RawBody            string           `json:"_rawBody"`
	RawBodyEncoding    string           `json:"_rawBodyEncoding"`
	Truncated          bool             `json:"_truncated"`
	Complete           *bool            `json:"_complete"`
}

type harImportRequest struct {
	Method      string             `json:"method"`
	URL         string             `json:"url"`
	HTTPVersion string             `json:"httpVersion"`
	Headers     []harImportHeader  `json:"headers"`
	Trailers    []harImportHeader  `json:"_trailers"`
	PostData    *harImportPostData `json:"postData"`
	BodySize    int64              `json:"bodySize"`
}

type harImportContent struct {
	Size            int64  `json:"size"`
	MimeType        string `json:"mimeType"`
	Text            string `json:"text"`
	Encoding        string `json:"encoding"`
	RawBody         string `json:"_rawBody"`
	RawBodyEncoding string `json:"_rawBodyEncoding"`
	Truncated       bool   `json:"_truncated"`
	Complete        *bool  `json:"_complete"`
}

type harImportResp struct {
	Status      int               `json:"status"`
	StatusText  string            `json:"statusText"`
	HTTPVersion string            `json:"httpVersion"`
	Headers     []harImportHeader `json:"headers"`
	Trailers    []harImportHeader `json:"_trailers"`
	Content     *harImportContent `json:"content"`
	BodySize    int64             `json:"bodySize"`
}

type harImportTimings struct {
	DNS     *float64 `json:"dns"`
	Connect *float64 `json:"connect"`
	SSL     *float64 `json:"ssl"`
	Send    *float64 `json:"send"`
	Wait    *float64 `json:"wait"`
	Receive *float64 `json:"receive"`
}

type harImportBBox struct {
	Metadata                 *Metadata        `json:"metadata"`
	Complete                 *bool            `json:"complete"`
	Error                    string           `json:"error"`
	Note                     string           `json:"note"`
	OriginalURL              string           `json:"originalUrl"`
	Timings                  *ExchangeTimings `json:"timings"`
	RequestBodyComplete      *bool            `json:"requestBodyComplete"`
	RequestBodyTruncated     bool             `json:"requestBodyTruncated"`
	RequestHeadersTruncated  bool             `json:"requestHeadersTruncated"`
	ResponseHeadersTruncated bool             `json:"responseHeadersTruncated"`
	RequestTrailersTruncated bool             `json:"requestTrailersTruncated"`
	ResponseTrailersTrunc    bool             `json:"responseTrailersTruncated"`
}

// ImportHAR reads a HAR 1.2 document and persists its HTTP exchanges into the store.
func (s *Store) ImportHAR(input io.Reader) (HARImportResult, error) {
	if s == nil {
		return HARImportResult{}, errors.New("capture store is not open")
	}
	if input == nil {
		return HARImportResult{}, errors.New("missing HAR input")
	}
	raw, err := io.ReadAll(io.LimitReader(input, harImportMaxFileBytes+1))
	if err != nil {
		return HARImportResult{}, fmt.Errorf("read HAR input: %w", err)
	}
	if int64(len(raw)) > harImportMaxFileBytes {
		return HARImportResult{}, errors.New("HAR file exceeds the 64 MiB import limit")
	}
	var doc harDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return HARImportResult{}, fmt.Errorf("invalid HAR JSON: %w", err)
	}
	if doc.Log == nil || doc.Log.Entries == nil {
		return HARImportResult{}, errors.New("invalid HAR file: missing log.entries")
	}
	if len(doc.Log.Entries) > harImportMaxEntries {
		return HARImportResult{}, fmt.Errorf("HAR file exceeds the %d entry limit", harImportMaxEntries)
	}
	if len(doc.Log.Entries) == 0 {
		return HARImportResult{}, errors.New("HAR file contains no entries")
	}

	var result HARImportResult
	var imported []*Exchange
	for _, rawEntry := range doc.Log.Entries {
		var entry harImportEntry
		if err := json.Unmarshal(rawEntry, &entry); err != nil {
			result.Skipped++
			continue
		}
		record, reqBody, respBody, ok := buildImportedExchange(&entry)
		if !ok {
			result.Skipped++
			continue
		}
		if err := s.writeImportedRecord(record, reqBody, respBody); err != nil {
			s.cleanupImportedRecords(imported)
			return HARImportResult{}, err
		}
		imported = append(imported, record)
		result.Imported++
	}
	if result.Imported == 0 {
		return result, errors.New("no valid HTTP entries found in HAR")
	}

	s.mu.Lock()
	for _, record := range imported {
		s.records[record.ID] = record
		s.order = append(s.order, record.ID)
		s.totalBytes += record.storedBytes
	}
	slices.SortFunc(s.order, func(a, b string) int {
		if s.records[a].StartedAt < s.records[b].StartedAt {
			return -1
		}
		if s.records[a].StartedAt > s.records[b].StartedAt {
			return 1
		}
		return strings.Compare(a, b)
	})
	s.mu.Unlock()
	return result, nil
}

func (s *Store) cleanupImportedRecords(records []*Exchange) {
	for _, record := range records {
		for _, suffix := range []string{".json", ".request", ".response", ".json.tmp"} {
			_ = os.Remove(filepath.Join(s.directory, record.ID+suffix))
		}
	}
}

func (s *Store) writeImportedRecord(record *Exchange, reqBody, respBody []byte) error {
	var written []string
	cleanup := func() {
		for _, p := range written {
			_ = os.Remove(p)
		}
	}
	if len(reqBody) > 0 {
		p := filepath.Join(s.directory, record.ID+".request")
		if err := os.WriteFile(p, reqBody, 0o600); err != nil {
			cleanup()
			return fmt.Errorf("write imported request body: %w", err)
		}
		written = append(written, p)
		record.storedBytes += int64(len(reqBody))
	}
	if len(respBody) > 0 {
		p := filepath.Join(s.directory, record.ID+".response")
		if err := os.WriteFile(p, respBody, 0o600); err != nil {
			cleanup()
			return fmt.Errorf("write imported response body: %w", err)
		}
		written = append(written, p)
		record.storedBytes += int64(len(respBody))
	}
	data, err := json.Marshal(record)
	if err != nil {
		cleanup()
		return fmt.Errorf("marshal imported exchange: %w", err)
	}
	jsonPath := filepath.Join(s.directory, record.ID+".json")
	tmpPath := jsonPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		cleanup()
		return fmt.Errorf("write imported exchange: %w", err)
	}
	if err := os.Rename(tmpPath, jsonPath); err != nil {
		_ = os.Remove(tmpPath)
		cleanup()
		return fmt.Errorf("commit imported exchange: %w", err)
	}
	record.jsonBytes = int64(len(data))
	record.storedBytes += int64(len(data))
	return nil
}

func buildImportedExchange(entry *harImportEntry) (*Exchange, []byte, []byte, bool) {
	if entry == nil || entry.Request == nil {
		return nil, nil, nil, false
	}
	rawURL := strings.TrimSpace(entry.Request.URL)
	parsedURL, err := url.Parse(rawURL)
	if err != nil || parsedURL.Host == "" || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return nil, nil, nil, false
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return nil, nil, nil, false
	}
	id := hex.EncodeToString(random)

	method := strings.ToUpper(strings.TrimSpace(entry.Request.Method))
	if method == "" {
		method = "GET"
	}
	reqProto := normalizeHARProtocol(entry.Request.HTTPVersion)
	reqHeaders, reqHeadersTrunc := convertHARHeaders(entry.Request.Headers)
	reqTrailers, reqTrailersTrunc := convertHARHeaders(entry.Request.Trailers)

	reqBody, reqRawPreserved, reqSynthesizedForm := decodeHARRequestBody(entry.Request.PostData)
	if !reqRawPreserved && len(reqBody) > 0 {
		reqHeaders = stripContentEncodingHeader(reqHeaders)
	}
	if reqSynthesizedForm && !hasHeaderFold(reqHeaders, "Content-Type") {
		reqHeaders = append(reqHeaders, Header{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
	}
	reqSaved := reqBody
	reqTruncated := false
	if int64(len(reqSaved)) > harImportMaxBodyBytes {
		reqSaved = reqSaved[:harImportMaxBodyBytes]
		reqTruncated = true
	}
	reqBodyBytes := int64(len(reqBody))
	if entry.Request.BodySize > reqBodyBytes {
		reqBodyBytes = entry.Request.BodySize
	}
	if entry.Request.PostData != nil && entry.Request.PostData.Truncated {
		reqTruncated = true
	}
	if entry.BBox != nil && entry.BBox.RequestBodyTruncated {
		reqTruncated = true
	}
	if reqBodyBytes > int64(len(reqSaved)) {
		reqTruncated = true
	}
	reqBodyComplete := !reqTruncated
	if entry.Request.PostData != nil && entry.Request.PostData.Complete != nil {
		reqBodyComplete = *entry.Request.PostData.Complete && !reqTruncated
	}
	if entry.BBox != nil && entry.BBox.RequestBodyComplete != nil {
		reqBodyComplete = *entry.BBox.RequestBodyComplete && !reqTruncated
	}

	var respStatus int
	respProto := reqProto
	var respHeaders, respTrailers []Header
	var respHeadersTrunc, respTrailersTrunc bool
	var respBody []byte
	var respSaved []byte
	var respBodyBytes int64
	var respTruncated bool
	respBodyComplete := true

	if entry.Response != nil {
		respStatus = entry.Response.Status
		if entry.Response.HTTPVersion != "" {
			respProto = normalizeHARProtocol(entry.Response.HTTPVersion)
		}
		respHeaders, respHeadersTrunc = convertHARHeaders(entry.Response.Headers)
		respTrailers, respTrailersTrunc = convertHARHeaders(entry.Response.Trailers)
		var respRawPreserved bool
		respBody, respRawPreserved = decodeHARResponseBody(entry.Response.Content)
		if !respRawPreserved && len(respBody) > 0 {
			respHeaders = stripContentEncodingHeader(respHeaders)
		}
		if entry.Response.Content != nil && entry.Response.Content.MimeType != "" && !hasHeaderFold(respHeaders, "Content-Type") {
			respHeaders = append(respHeaders, Header{Name: "Content-Type", Value: entry.Response.Content.MimeType})
		}
		respSaved = respBody
		if int64(len(respSaved)) > harImportMaxBodyBytes {
			respSaved = respSaved[:harImportMaxBodyBytes]
			respTruncated = true
		}
		respBodyBytes = int64(len(respBody))
		if entry.Response.Content != nil && entry.Response.Content.Size > respBodyBytes {
			respBodyBytes = entry.Response.Content.Size
		}
		if entry.Response.BodySize > respBodyBytes {
			respBodyBytes = entry.Response.BodySize
		}
		if entry.Response.Content != nil && entry.Response.Content.Truncated {
			respTruncated = true
		}
		if respBodyBytes > int64(len(respSaved)) {
			respTruncated = true
		}
		respBodyComplete = !respTruncated
		if entry.Response.Content != nil && entry.Response.Content.Complete != nil {
			respBodyComplete = *entry.Response.Content.Complete && !respTruncated
		}
	} else {
		respHeaders = []Header{}
	}

	startedAt := parseHARStartedAt(entry.StartedDateTime)
	durationMS := int64(math.Round(entry.Time))
	if durationMS < 0 {
		durationMS = 0
	}

	var timings *ExchangeTimings
	if entry.BBox != nil && entry.BBox.Timings != nil {
		timings = entry.BBox.Timings.clone()
	} else {
		timings = convertHARTimings(entry.Timings)
	}

	metadata := buildImportedMetadata(parsedURL, entry.BBox)
	note := "Imported from HAR"
	var originalURL, errMsg string
	if entry.BBox != nil {
		if entry.BBox.Note != "" {
			note = entry.BBox.Note
		}
		originalURL = entry.BBox.OriginalURL
		errMsg = entry.BBox.Error
		if entry.BBox.RequestHeadersTruncated {
			reqHeadersTrunc = true
		}
		if entry.BBox.ResponseHeadersTruncated {
			respHeadersTrunc = true
		}
		if entry.BBox.RequestTrailersTruncated {
			reqTrailersTrunc = true
		}
		if entry.BBox.ResponseTrailersTrunc {
			respTrailersTrunc = true
		}
	}

	record := &Exchange{
		ID:          id,
		StartedAt:   startedAt,
		DurationMS:  durationMS,
		Timings:     timings,
		Complete:    true,
		Error:       errMsg,
		Note:        note,
		OriginalURL: originalURL,
		Metadata:    metadata,
		Request: Message{
			Method:            method,
			URL:               rawURL,
			Protocol:          reqProto,
			Headers:           reqHeaders,
			HeadersTruncated:  reqHeadersTrunc,
			Trailers:          reqTrailers,
			TrailersTruncated: reqTrailersTrunc,
			BodyBytes:         reqBodyBytes,
			CapturedBytes:     int64(len(reqSaved)),
			BodyTruncated:     reqTruncated,
			BodyComplete:      reqBodyComplete,
		},
		Response: Message{
			Status:            respStatus,
			Protocol:          respProto,
			Headers:           respHeaders,
			HeadersTruncated:  respHeadersTrunc,
			Trailers:          respTrailers,
			TrailersTruncated: respTrailersTrunc,
			BodyBytes:         respBodyBytes,
			CapturedBytes:     int64(len(respSaved)),
			BodyTruncated:     respTruncated,
			BodyComplete:      respBodyComplete,
		},
		BodyLimit: harImportMaxBodyBytes,
		saving:    new(sync.Mutex),
	}
	return record, reqSaved, respSaved, true
}

func buildImportedMetadata(parsedURL *url.URL, bbox *harImportBBox) Metadata {
	var metadata Metadata
	if bbox != nil && bbox.Metadata != nil {
		metadata = *bbox.Metadata
		// Offline imported records must never attach to active live connections.
		metadata.ConnectionID = ""
		metadata.StreamID = ""
		metadata.ParentID = ""
		metadata.RawTCP = false
		metadata.Socket = nil
	}
	host := normalizeHost(parsedURL.Hostname())
	port := uint16(80)
	if parsedURL.Scheme == "https" {
		port = 443
	}
	if portText := parsedURL.Port(); portText != "" {
		if parsedPort, err := strconv.ParseUint(portText, 10, 16); err == nil && parsedPort > 0 {
			port = uint16(parsedPort)
		}
	}
	if metadata.Host == "" {
		metadata.Host = host
	}
	if metadata.Port == 0 {
		metadata.Port = port
	}
	if metadata.Protocol == "" {
		if parsedURL.Scheme == "https" {
			metadata.Protocol = "tls"
		} else {
			metadata.Protocol = "http"
		}
	}
	if metadata.Destination == "" && host != "" {
		metadata.Destination = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	if metadata.Inbound == "" {
		metadata.Inbound = "har-import"
	}
	if metadata.Packages == nil {
		metadata.Packages = []string{}
	}
	return metadata
}

func normalizeHARProtocol(version string) string {
	v := strings.TrimSpace(version)
	switch strings.ToLower(v) {
	case "", "http/1.1":
		return "HTTP/1.1"
	case "http/1.0":
		return "HTTP/1.0"
	case "h2", "h2c", "http/2", "http/2.0":
		return "HTTP/2.0"
	case "h3", "http/3", "http/3.0":
		return "HTTP/3.0"
	default:
		if strings.HasPrefix(strings.ToUpper(v), "HTTP/") {
			return "HTTP/" + v[5:]
		}
		return "HTTP/1.1"
	}
}

func convertHARHeaders(raw []harImportHeader) ([]Header, bool) {
	if len(raw) == 0 {
		return []Header{}, false
	}
	truncated := len(raw) > harImportMaxHeaders
	limit := min(len(raw), harImportMaxHeaders)
	headers := make([]Header, 0, limit)
	for _, h := range raw[:limit] {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			continue
		}
		headers = append(headers, Header{Name: name, Value: h.Value})
	}
	return headers, truncated
}

func stripContentEncodingHeader(headers []Header) []Header {
	result := make([]Header, 0, len(headers))
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Content-Encoding") {
			continue
		}
		result = append(result, h)
	}
	return result
}

func hasHeaderFold(headers []Header, name string) bool {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

func decodeHARBase64(text string) ([]byte, bool) {
	cleaned := strings.TrimSpace(text)
	if decoded, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return decoded, true
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(cleaned); err == nil {
		return decoded, true
	}
	return nil, false
}

func decodeHARRequestBody(post *harImportPostData) (body []byte, rawPreserved bool, synthesizedForm bool) {
	if post == nil {
		return nil, false, false
	}
	if post.RawBody != "" && strings.EqualFold(strings.TrimSpace(post.RawBodyEncoding), "base64") {
		if decoded, ok := decodeHARBase64(post.RawBody); ok {
			return decoded, true, false
		}
	}
	if post.Text != "" {
		enc := strings.ToLower(strings.TrimSpace(post.UnderscoreEncoding))
		if enc == "" {
			enc = strings.ToLower(strings.TrimSpace(post.Encoding))
		}
		if enc == "base64" {
			if decoded, ok := decodeHARBase64(post.Text); ok {
				return decoded, false, false
			}
		}
		return []byte(post.Text), false, false
	}
	if len(post.Params) > 0 {
		parts := make([]string, 0, len(post.Params))
		for _, p := range post.Params {
			parts = append(parts, url.QueryEscape(p.Name)+"="+url.QueryEscape(p.Value))
		}
		return []byte(strings.Join(parts, "&")), false, true
	}
	return nil, false, false
}

func decodeHARResponseBody(content *harImportContent) (body []byte, rawPreserved bool) {
	if content == nil {
		return nil, false
	}
	if content.RawBody != "" && strings.EqualFold(strings.TrimSpace(content.RawBodyEncoding), "base64") {
		if decoded, ok := decodeHARBase64(content.RawBody); ok {
			return decoded, true
		}
	}
	if content.Text != "" {
		if strings.EqualFold(strings.TrimSpace(content.Encoding), "base64") {
			if decoded, ok := decodeHARBase64(content.Text); ok {
				return decoded, false
			}
		}
		return []byte(content.Text), false
	}
	return nil, false
}

func parseHARStartedAt(value string) int64 {
	value = strings.TrimSpace(value)
	if value != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return parsed.UnixMilli()
		}
		if parsed, err := time.Parse(time.RFC3339, value); err == nil {
			return parsed.UnixMilli()
		}
	}
	return time.Now().UnixMilli()
}

func harTimingValue(value *float64) int64 {
	if value == nil || math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0 {
		return -1
	}
	return int64(math.Round(*value))
}

func convertHARTimings(raw *harImportTimings) *ExchangeTimings {
	if raw == nil {
		return nil
	}
	dns := harTimingValue(raw.DNS)
	connect := harTimingValue(raw.Connect)
	ssl := harTimingValue(raw.SSL)
	send := harTimingValue(raw.Send)
	wait := harTimingValue(raw.Wait)
	receive := harTimingValue(raw.Receive)
	if dns < 0 && connect < 0 && ssl < 0 && send < 0 && wait < 0 && receive < 0 {
		return nil
	}
	// HAR 1.2 includes SSL duration inside connect; separate it to match ExchangeTimings.
	if ssl >= 0 && connect >= ssl {
		connect -= ssl
	}
	return &ExchangeTimings{
		DNSMS:     dns,
		ConnectMS: connect,
		TLSMS:     ssl,
		SendMS:    send,
		WaitMS:    wait,
		ReceiveMS: receive,
	}
}
