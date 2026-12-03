package httpdebug

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http/httpguts"
)

const (
	breakpointBodyLimit = 1 << 20
	maxBreakpointRules  = 64
	maxPausedMessages   = 64
)

// A body that has not arrived in this time pauses as a stream that cannot be edited.
var breakpointBodyWait = 5 * time.Second

var errBreakpointAbort = errors.New("HTTP exchange aborted at breakpoint")

// Framing follows the body that is actually forwarded, never an edited header.
var breakpointFramingHeaders = []string{"Content-Length", "Transfer-Encoding", "Trailer", "Content-Encoding"}

type statusRange struct {
	min int
	max int
}

// BreakpointRule selects parsed HTTP messages. URL is a case-insensitive
// substring of the absolute request URL unless Regex is true; an empty value
// matches every URL. Status optionally filters responses (e.g. "404", "5xx",
// "400-499", or comma-separated combinations).
type BreakpointRule struct {
	Enabled  bool   `json:"enabled"`
	URL      string `json:"url,omitempty"`
	Method   string `json:"method,omitempty"`
	Request  bool   `json:"request"`
	Response bool   `json:"response"`
	Regex    bool   `json:"regex,omitempty"`
	Status   string `json:"status,omitempty"`

	urlPattern   *regexp.Regexp
	statusRanges []statusRange
}

// BreakpointConfig lives in process memory only. A restarted process never
// holds traffic for a user who is no longer watching.
type BreakpointConfig struct {
	Enabled bool             `json:"enabled"`
	Rules   []BreakpointRule `json:"rules"`
}

func (c *BreakpointConfig) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return errors.New("breakpoint settings must be an object")
	}
	type plain BreakpointConfig
	var value plain
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	*c = BreakpointConfig(value)
	return c.validate()
}

func parseStatusFilter(raw string) ([]statusRange, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", nil
	}
	parts := strings.Split(trimmed, ",")
	ranges := make([]statusRange, 0, len(parts))
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		token := strings.ToLower(strings.TrimSpace(part))
		if token == "" {
			return nil, "", errors.New("breakpoint status filter is invalid")
		}
		if len(token) == 3 && token[1] == 'x' && token[2] == 'x' && token[0] >= '1' && token[0] <= '5' {
			base := int(token[0]-'0') * 100
			ranges = append(ranges, statusRange{min: base, max: base + 99})
			normalized = append(normalized, token)
			continue
		}
		if minText, maxText, ok := strings.Cut(token, "-"); ok {
			low, errLow := strconv.Atoi(strings.TrimSpace(minText))
			high, errHigh := strconv.Atoi(strings.TrimSpace(maxText))
			if errLow != nil || errHigh != nil || low < 100 || high > 599 || low > high {
				return nil, "", errors.New("breakpoint status filter is invalid")
			}
			ranges = append(ranges, statusRange{min: low, max: high})
			normalized = append(normalized, fmt.Sprintf("%d-%d", low, high))
			continue
		}
		code, err := strconv.Atoi(token)
		if err != nil || code < 100 || code > 599 {
			return nil, "", errors.New("breakpoint status filter is invalid")
		}
		ranges = append(ranges, statusRange{min: code, max: code})
		normalized = append(normalized, strconv.Itoa(code))
	}
	return ranges, strings.Join(normalized, ","), nil
}

func (c *BreakpointConfig) validate() error {
	if c.Rules == nil {
		c.Rules = []BreakpointRule{}
	}
	if len(c.Rules) > maxBreakpointRules {
		return fmt.Errorf("at most %d breakpoint rules are supported", maxBreakpointRules)
	}
	for i := range c.Rules {
		rule := &c.Rules[i]
		rule.URL = strings.TrimSpace(rule.URL)
		rule.Method = strings.ToUpper(strings.TrimSpace(rule.Method))
		rule.urlPattern = nil
		rule.statusRanges = nil
		if len(rule.URL) > 2048 || strings.ContainsFunc(rule.URL, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return errors.New("breakpoint URL filter is invalid")
		}
		if rule.Regex && rule.URL != "" {
			compiled, err := regexp.Compile(rule.URL)
			if err != nil {
				return fmt.Errorf("breakpoint URL regex is invalid: %w", err)
			}
			rule.urlPattern = compiled
		}
		if rule.Method != "" && !httpguts.ValidHeaderFieldName(rule.Method) {
			return errors.New("breakpoint method filter is invalid")
		}
		if !rule.Request && !rule.Response {
			return errors.New("a breakpoint rule must pause requests or responses")
		}
		ranges, normalizedStatus, err := parseStatusFilter(rule.Status)
		if err != nil {
			return err
		}
		if len(ranges) > 0 && !rule.Response {
			return errors.New("breakpoint status filter requires response breakpoints")
		}
		rule.Status = normalizedStatus
		rule.statusRanges = ranges
	}
	return nil
}

func (c *BreakpointConfig) matches(response bool, method, address string) bool {
	return c.matchesStatus(response, method, address, 0)
}

func (c *BreakpointConfig) matchesStatus(response bool, method, address string, status int) bool {
	if c == nil || !c.Enabled {
		return false
	}
	lowerAddress := strings.ToLower(address)
	upperMethod := strings.ToUpper(method)
	for _, rule := range c.Rules {
		if !rule.Enabled || response && !rule.Response || !response && !rule.Request {
			continue
		}
		if rule.Method != "" && rule.Method != upperMethod {
			continue
		}
		if response && len(rule.statusRanges) > 0 {
			matched := false
			for _, span := range rule.statusRanges {
				if status >= span.min && status <= span.max {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if rule.URL == "" {
			return true
		}
		if rule.Regex {
			pattern := rule.urlPattern
			if pattern == nil {
				var err error
				pattern, err = regexp.Compile(rule.URL)
				if err != nil {
					continue
				}
			}
			if pattern.MatchString(address) {
				return true
			}
			continue
		}
		if strings.Contains(lowerAddress, strings.ToLower(rule.URL)) {
			return true
		}
	}
	return false
}

// PausedMessage is one HTTP message held before it is forwarded. Body carries
// the decoded content and is present only in a detail read.
type PausedMessage struct {
	ID            string   `json:"id"`
	ExchangeID    string   `json:"exchangeId,omitempty"`
	Phase         string   `json:"phase"`
	PausedAt      int64    `json:"pausedAt"`
	Method        string   `json:"method"`
	URL           string   `json:"url"`
	Status        int      `json:"status,omitempty"`
	Headers       []Header `json:"headers"`
	BodyEditable  bool     `json:"bodyEditable"`
	BodyBytes     int64    `json:"bodyBytes"`
	ContentLength int64    `json:"contentLength,omitempty"`
	Body          string   `json:"body,omitempty"`
	body          []byte
	decision      chan BreakpointDecision
	ctx           context.Context
}

// BreakpointDecision resumes, responds locally, or aborts a paused message.
// Absent fields keep the paused value; Body is Base64 of the decoded
// replacement content.
type BreakpointDecision struct {
	Action  string    `json:"action"`
	Method  *string   `json:"method,omitempty"`
	URL     *string   `json:"url,omitempty"`
	Status  *int      `json:"status,omitempty"`
	Headers *[]Header `json:"headers,omitempty"`
	Body    *string   `json:"body,omitempty"`
	body    []byte
}

type BreakpointSnapshot struct {
	Config BreakpointConfig `json:"config"`
	Paused []PausedMessage  `json:"paused"`
}

var breakpoints breakpointRegistry

type breakpointRegistry struct {
	config atomic.Pointer[BreakpointConfig]
	mu     sync.Mutex
	paused map[string]*PausedMessage
	order  []string
}

func ValidateBreakpoints(content string) (string, error) {
	var config BreakpointConfig
	if err := json.Unmarshal([]byte(content), &config); err != nil {
		return "", err
	}
	data, err := json.Marshal(config)
	return string(data), err
}

// SetBreakpoints replaces the rules for new messages. Disabling them releases
// every message that is already paused, unchanged.
func SetBreakpoints(content string) (BreakpointSnapshot, error) {
	var config BreakpointConfig
	if err := json.Unmarshal([]byte(content), &config); err != nil {
		return BreakpointSnapshot{}, err
	}
	breakpoints.config.Store(&config)
	if !config.Enabled {
		breakpoints.release()
	}
	return Breakpoints(), nil
}

// ReleaseBreakpoints forwards every currently paused message unchanged without
// disabling breakpoint rules.
func ReleaseBreakpoints() BreakpointSnapshot {
	breakpoints.release()
	return Breakpoints()
}

// release forwards every held message unchanged.
func (r *breakpointRegistry) release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, message := range r.paused {
		select {
		case message.decision <- BreakpointDecision{Action: "continue"}:
		default:
		}
	}
}

func Breakpoints() BreakpointSnapshot {
	snapshot := BreakpointSnapshot{Config: BreakpointConfig{Rules: []BreakpointRule{}}, Paused: []PausedMessage{}}
	if config := breakpoints.config.Load(); config != nil {
		snapshot.Config = BreakpointConfig{Enabled: config.Enabled, Rules: append([]BreakpointRule{}, config.Rules...)}
	}
	breakpoints.mu.Lock()
	defer breakpoints.mu.Unlock()
	for _, id := range breakpoints.order {
		if message := breakpoints.paused[id]; message != nil {
			snapshot.Paused = append(snapshot.Paused, message.public(false))
		}
	}
	return snapshot
}

func ReadPausedMessage(id string) (*PausedMessage, error) {
	breakpoints.mu.Lock()
	defer breakpoints.mu.Unlock()
	message := breakpoints.paused[id]
	if message == nil {
		return nil, errors.New("this message is no longer paused")
	}
	value := message.public(true)
	return &value, nil
}

// ResolveBreakpoint validates against the paused message, so an invalid edit is
// reported to the editor instead of failing the held exchange.
func ResolveBreakpoint(id, content string) error {
	var decision BreakpointDecision
	decoder := json.NewDecoder(strings.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decision); err != nil {
		return err
	}
	breakpoints.mu.Lock()
	defer breakpoints.mu.Unlock()
	message := breakpoints.paused[id]
	// A message whose client has gone is about to leave the list; a decision
	// for it would be reported as applied and then dropped.
	if message == nil || message.ctx != nil && message.ctx.Err() != nil {
		return errors.New("this message is no longer paused")
	}
	if err := decision.validate(message); err != nil {
		return err
	}
	select {
	case message.decision <- decision:
		return nil
	default:
		return errors.New("this message is already being resumed")
	}
}

func (d *BreakpointDecision) validate(message *PausedMessage) error {
	if d.Action == "abort" {
		*d = BreakpointDecision{Action: "abort"}
		return nil
	}
	if d.Action == "respond" {
		if message.Phase != "request" {
			return errors.New("local response is only available at a request breakpoint")
		}
		if d.Method != nil || d.URL != nil {
			return errors.New("method and URL cannot be set for a local response")
		}
		if d.Status != nil && (*d.Status < 200 || *d.Status > 599) {
			return errors.New("status must be between 200 and 599")
		}
		if d.Headers != nil {
			if err := validMessageHeaders(*d.Headers); err != nil {
				return err
			}
		}
		if d.Body != nil {
			body, err := base64.StdEncoding.DecodeString(*d.Body)
			if err != nil {
				return errors.New("invalid Base64 body")
			}
			if len(body) > breakpointBodyLimit {
				return fmt.Errorf("an edited body is limited to %d bytes", breakpointBodyLimit)
			}
			d.body = body
		}
		return nil
	}
	if d.Action != "continue" {
		return errors.New("unknown breakpoint action")
	}
	response := message.Phase == "response"
	if response && (d.Method != nil || d.URL != nil) || !response && d.Status != nil {
		return errors.New("this field cannot be changed in the paused phase")
	}
	if d.Method != nil {
		*d.Method = strings.ToUpper(strings.TrimSpace(*d.Method))
		if !httpguts.ValidHeaderFieldName(*d.Method) || *d.Method == http.MethodConnect {
			return errors.New("unsupported HTTP method")
		}
	}
	if d.URL != nil {
		if _, err := parseRewriteURL(*d.URL); err != nil {
			return errors.New("enter an absolute HTTP(S) URL without credentials or a fragment")
		}
	}
	if d.Status != nil && (*d.Status < 200 || *d.Status > 599) {
		return errors.New("status must be between 200 and 599")
	}
	if d.Headers != nil {
		if err := validMessageHeaders(*d.Headers); err != nil {
			return err
		}
	}
	if d.Body != nil {
		if !message.BodyEditable {
			return errors.New("this body is streamed unchanged and cannot be edited")
		}
		body, err := base64.StdEncoding.DecodeString(*d.Body)
		if err != nil {
			return errors.New("invalid Base64 body")
		}
		if len(body) > breakpointBodyLimit {
			return fmt.Errorf("an edited body is limited to %d bytes", breakpointBodyLimit)
		}
		d.body = body
	}
	return nil
}

func validMessageHeaders(headers []Header) error {
	for _, header := range headers {
		if !httpguts.ValidHeaderFieldName(header.Name) || strings.HasPrefix(header.Name, ":") || !httpguts.ValidHeaderFieldValue(header.Value) {
			return fmt.Errorf("invalid header %q", header.Name)
		}
	}
	return nil
}

func (m *PausedMessage) public(body bool) PausedMessage {
	value := *m
	value.Headers = append([]Header{}, m.Headers...)
	value.body, value.decision, value.ctx = nil, nil, nil
	if body && m.BodyEditable {
		value.Body = base64.StdEncoding.EncodeToString(m.body)
	}
	return value
}

func (r *breakpointRegistry) add(message *PausedMessage) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.paused) >= maxPausedMessages {
		return false
	}
	if r.paused == nil {
		r.paused = make(map[string]*PausedMessage)
	}
	message.ID = rand.Text()
	message.PausedAt = time.Now().UnixMilli()
	message.decision = make(chan BreakpointDecision, 1)
	r.paused[message.ID] = message
	r.order = append(r.order, message.ID)
	return true
}

func (r *breakpointRegistry) remove(message *PausedMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.paused, message.ID)
	for i, id := range r.order {
		if id == message.ID {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
}

func (r *breakpointRegistry) count() (rules, paused int) {
	if config := r.config.Load(); config != nil && config.Enabled {
		for _, rule := range config.Rules {
			if rule.Enabled {
				rules++
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return rules, len(r.paused)
}

// Only a message of a recorded exchange pauses, so the list always shows what
// is being held. Stopping the recording releases it.
func (e *Engine) breakpoint(response bool, request *http.Request, status int, id string) *Config {
	if id == "" {
		return nil
	}
	recording := e.recording.Load()
	if recording == nil {
		return nil
	}
	if !breakpoints.config.Load().matchesStatus(response, request.Method, request.URL.String(), status) {
		return nil
	}
	return recording
}

// hold blocks until the user decides, the client gives up, or this engine ends.
func (e *Engine) hold(request *http.Request, recording *Config, message *PausedMessage, held *heldBody, note func(string)) (BreakpointDecision, bool, error) {
	message.ctx = request.Context()
	if !breakpoints.add(message) {
		note("Breakpoint skipped: too many paused messages")
		return BreakpointDecision{}, false, nil
	}
	defer breakpoints.remove(message)
	// Recording or breakpoints may have been turned off (or restarted) while the
	// body was read; their release ran before this message was listed.
	if config := breakpoints.config.Load(); e.recording.Load() != recording || config == nil || !config.Enabled {
		return BreakpointDecision{}, false, nil
	}
	note("Paused at " + message.Phase + " breakpoint")
	// Only a request watches its body: a response that fails upstream is still
	// forwarded as far as it arrived.
	var lost chan struct{}
	if held != nil && message.Phase == "request" {
		lost = held.lost
	}
	var err error
	select {
	case decision := <-message.decision:
		return decision, true, nil
	case <-request.Context().Done():
		err = request.Context().Err()
	case <-lost:
		err = errors.New("client closed the request at breakpoint")
	case <-e.ctx.Done():
		err = errors.New("local service stopped at breakpoint")
	}
	// A decision that was accepted at the same moment has been reported as applied.
	select {
	case decision := <-message.decision:
		return decision, true, nil
	default:
		return BreakpointDecision{}, false, err
	}
}

// pausedBody returns the decoded body when it can be edited. Any other body
// is left to stream through the returned reader.
func pausedBody(request *http.Request, header http.Header, body *io.ReadCloser, response bool, status int) ([]byte, bool, *heldBody, error) {
	if response && (request.Method == http.MethodHead || status == http.StatusPartialContent) {
		return nil, false, nil, nil
	}
	eligible := bodyEligible(header, func(string) {}, false)
	if response && !eligible {
		// Response breakpoints do not monitor upstream body closure while paused,
		// so keep streaming responses untouched.
		return nil, false, nil, nil
	}
	var held *heldBody
	if *body != nil && *body != http.NoBody {
		held = holdBody(*body, breakpointBodyLimit)
		*body = held
		if eligible {
			wait := time.NewTimer(breakpointBodyWait)
			defer wait.Stop()
			select {
			case <-held.done:
			case <-wait.C:
				eligible = false
			case <-request.Context().Done():
				return nil, false, held, request.Context().Err()
			}
		}
	}
	if !eligible {
		return nil, false, held, nil
	}
	data, editable, err := readRewriteBody(request.Context(), body, contentEncoding(header), breakpointBodyLimit, true, func(string) {})
	return data, editable, held, err
}

func editedHeaders(original http.Header, headers []Header) (http.Header, string) {
	result := make(http.Header, len(headers))
	editedHost := ""
	for _, header := range headers {
		name := http.CanonicalHeaderKey(header.Name)
		if name == "Host" {
			editedHost = strings.TrimSpace(header.Value)
			continue
		}
		result[name] = append(result[name], header.Value)
	}
	for _, name := range breakpointFramingHeaders {
		result.Del(name)
		if values := original.Values(name); len(values) > 0 {
			result[name] = append([]string(nil), values...)
		}
	}
	return result, editedHost
}

func localBreakpointResponse(request *http.Request, decision BreakpointDecision) *http.Response {
	status := http.StatusOK
	if decision.Status != nil {
		status = *decision.Status
	}
	header := make(http.Header)
	if decision.Headers != nil {
		for _, item := range *decision.Headers {
			name := http.CanonicalHeaderKey(item.Name)
			if name == "Host" {
				continue
			}
			header[name] = append(header[name], item.Value)
		}
	}
	normalizeBodyHeaders(header, int64(len(decision.body)))
	var body io.ReadCloser = http.NoBody
	if len(decision.body) > 0 {
		body = io.NopCloser(bytes.NewReader(decision.body))
	}
	response := &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          body,
		ContentLength: int64(len(decision.body)),
		Request:       request,
	}
	normalizeResponseBody(request, response)
	return response
}

// pauseRequest holds the request that would be sent upstream, after profile
// rewrites and scripts. It returns a local response when the user responds
// directly, or reports whether the request was changed.
func (e *Engine) pauseRequest(request *http.Request, id string, note func(string)) (*http.Response, bool, error) {
	recording := e.breakpoint(false, request, 0, id)
	if recording == nil {
		return nil, false, nil
	}
	body, editable, held, err := pausedBody(request, request.Header, &request.Body, false, 0)
	if err != nil {
		return nil, false, err
	}
	headers, _ := captureHeaders(request.Header, request.Host)
	contentLength := int64(0)
	if request.ContentLength > 0 {
		contentLength = request.ContentLength
	}
	message := &PausedMessage{ExchangeID: id, Phase: "request", Method: request.Method, URL: request.URL.String(),
		Headers: headers, BodyEditable: editable, BodyBytes: int64(len(body)), ContentLength: contentLength, body: body}
	decision, decided, err := e.hold(request, recording, message, held, note)
	if err != nil || !decided {
		return nil, false, err
	}
	if decision.Action == "abort" {
		return nil, false, errBreakpointAbort
	}
	if decision.Action == "respond" {
		note("Responded locally at request breakpoint")
		return localBreakpointResponse(request, decision), false, nil
	}
	changed := false
	originalHost := request.Host
	originalURLHost := request.URL.Host
	urlHostChanged := false
	if decision.Method != nil && *decision.Method != request.Method {
		request.Method, changed = *decision.Method, true
	}
	if decision.URL != nil && *decision.URL != request.URL.String() {
		target, err := parseRewriteURL(*decision.URL)
		if err != nil {
			return nil, false, err
		}
		if target.Host != originalURLHost {
			request.Host = target.Host
			urlHostChanged = true
		}
		request.URL, changed = target, true
	}
	if decision.Headers != nil {
		header, editedHost := editedHeaders(request.Header, *decision.Headers)
		request.Header, changed = header, true
		if editedHost != "" && (!urlHostChanged || !strings.EqualFold(editedHost, originalHost)) {
			request.Host = editedHost
		}
	}
	if decision.Body != nil && !bytes.Equal(decision.body, body) {
		replaceRequestBody(request, decision.body)
		changed = true
	}
	if changed {
		if err = validRewriteRequest(request); err != nil {
			return nil, false, err
		}
		note("Request changed at breakpoint")
	}
	return nil, changed, nil
}

// pauseResponse holds the response that would be returned to the client.
func (e *Engine) pauseResponse(request *http.Request, response *http.Response, id string, note func(string)) error {
	if response.StatusCode == http.StatusSwitchingProtocols {
		return nil
	}
	recording := e.breakpoint(true, request, response.StatusCode, id)
	if recording == nil {
		return nil
	}
	body, editable, held, err := pausedBody(request, response.Header, &response.Body, true, response.StatusCode)
	if err != nil {
		return err
	}
	headers, _ := captureHeaders(response.Header, "")
	contentLength := int64(0)
	if response.ContentLength > 0 {
		contentLength = response.ContentLength
	}
	message := &PausedMessage{ExchangeID: id, Phase: "response", Method: request.Method, URL: request.URL.String(),
		Status: response.StatusCode, Headers: headers, BodyEditable: editable, BodyBytes: int64(len(body)), ContentLength: contentLength, body: body}
	decision, decided, err := e.hold(request, recording, message, held, note)
	if err != nil || !decided {
		return err
	}
	if decision.Action == "abort" {
		return errBreakpointAbort
	}
	changed := false
	if decision.Status != nil && *decision.Status != response.StatusCode {
		response.StatusCode, changed = *decision.Status, true
		response.Status = fmt.Sprintf("%d %s", response.StatusCode, http.StatusText(response.StatusCode))
	}
	if decision.Headers != nil {
		header, _ := editedHeaders(response.Header, *decision.Headers)
		response.Header, changed = header, true
	}
	if decision.Body != nil && !bytes.Equal(decision.body, body) {
		replaceResponseBody(response, decision.body)
		changed = true
	}
	if changed {
		normalizeResponseBody(request, response)
		note("Response changed at breakpoint")
	}
	return nil
}
