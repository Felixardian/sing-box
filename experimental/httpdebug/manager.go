package httpdebug

import (
	"sync"
	"sync/atomic"
)

var (
	managerMu         sync.Mutex
	active            atomic.Pointer[Engine]
	profileProcessing *PreparedProcessing
	// Script storage outlives one profile activation, like the capture store
	// that used to own it; it is opened once per processing directory.
	scriptStorage          *scriptStore
	scriptStorageDirectory string
)

func Current() *Engine { return active.Load() }

// State is the processing status the platform reads before regenerating the
// MITM CA. Active stays false: traffic recording no longer exists, and the
// field is retained so existing status readers keep working.
type State struct {
	Backend               string `json:"backend"`
	Error                 string `json:"error,omitempty"`
	Active                bool   `json:"active"`
	RewriteActive         bool   `json:"rewriteActive"`
	RewriteRules          int    `json:"rewriteRules"`
	MITMActive            bool   `json:"mitmActive"`
	ScriptsActive         bool   `json:"scriptsActive"`
	ScriptRules           int    `json:"scriptRules"`
	StreamRules           int    `json:"streamRules"`
	CronJobs              int    `json:"cronJobs"`
	EventJobs             int    `json:"eventJobs"`
	GenericJobs           int    `json:"genericJobs"`
	Connections           int    `json:"connections"`
	Skipped               int64  `json:"skipped"`
	TLSOpened             int64  `json:"tlsOpened"`
	TLSFailed             int64  `json:"tlsFailed"`
	TLSNoRequest          int64  `json:"tlsNoRequest"`
	BlockedQUIC           int64  `json:"blockedQUIC"`
	PlaintextConnections  int64  `json:"plaintextConnections"`
	PlaintextBytes        int64  `json:"plaintextBytes"`
	ParsedRequests        int64  `json:"parsedRequests"`
	BodyBudgetReserved    int64  `json:"bodyBudgetReserved"`
	BodyBudgetLimit       int64  `json:"bodyBudgetLimit"`
	HTTPScriptsRunning    int    `json:"httpScriptsRunning"`
	CronScriptsRunning    int    `json:"cronScriptsRunning"`
	EventScriptsRunning   int    `json:"eventScriptsRunning"`
	GenericScriptsRunning int    `json:"genericScriptsRunning"`
	StreamScriptsRunning  int    `json:"streamScriptsRunning"`
}

func Status() State {
	if engine := Current(); engine != nil {
		return engine.processingState()
	}
	return State{Backend: "HTTP"}
}

func (engine *Engine) processingState() State {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	warning := ""
	if value := engine.warning.Load(); value != nil {
		warning = *value
	}
	rules := 0
	if engine.rewrite != nil {
		rules = engine.rewrite.count
	}
	scriptRules, streamRules, cronJobs, eventJobs, genericJobs := 0, 0, 0, 0, 0
	if engine.scripts != nil {
		scriptRules, cronJobs = len(engine.scripts.http), len(engine.scripts.cron)
		streamRules = len(engine.scripts.stream)
		eventJobs, genericJobs = len(engine.scripts.event), len(engine.scripts.generic)
	}
	return State{MITMActive: !engine.closed && engine.mitm.active(), ScriptsActive: !engine.closed && engine.scripts != nil,
		ScriptRules: scriptRules, StreamRules: streamRules, CronJobs: cronJobs, EventJobs: eventJobs, GenericJobs: genericJobs,
		RewriteActive: !engine.closed && engine.rewrite != nil, RewriteRules: rules, Backend: engine.backend(), Error: warning,
		Connections: len(engine.connections) + len(engine.packetConnections) + len(engine.preparing),
		Skipped:     engine.skipped.Load(), TLSFailed: engine.tlsFailed.Load(), BlockedQUIC: engine.blockedQUIC.Load(),
		TLSOpened:            engine.tlsOpened.Load(),
		TLSNoRequest:         engine.tlsNoRequest.Load(),
		PlaintextConnections: engine.plaintextConnections.Load(), PlaintextBytes: engine.plaintextBytes.Load(),
		ParsedRequests:     engine.parsedRequests.Load(),
		BodyBudgetReserved: processingBodies.used.Load(), BodyBudgetLimit: processingBodies.limit,
		HTTPScriptsRunning: int(httpScriptsRunning.Load()), CronScriptsRunning: int(cronScriptsRunning.Load()),
		EventScriptsRunning: int(eventScriptsRunning.Load()), GenericScriptsRunning: int(genericScriptsRunning.Load()),
		StreamScriptsRunning: int(streamScriptsRunning.Load())}
}

func (engine *Engine) backend() string {
	if engine.mitm.active() {
		return "MITM"
	}
	return "HTTP"
}
