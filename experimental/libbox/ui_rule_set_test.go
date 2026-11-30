package libbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func TestUIRuleSetUpdateUsesLiveRulesAndRetainsValidContentOnFailure(t *testing.T) {
	var phase atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch phase.Load() {
		case 0:
			w.Header().Set("ETag", `"old"`)
			fmt.Fprint(w, `{"version":4,"rules":[{"domain":["old.test"]}]}`)
		case 1:
			if r.Header.Get("If-None-Match") != `"old"` {
				t.Error("manual update lost its running rule set's ETag")
			}
			w.Header().Set("ETag", `"new"`)
			fmt.Fprint(w, `{"version":4,"rules":[{"domain":["new.test"]}]}`)
		case 2:
			w.Header().Set("ETag", `"invalid"`)
			fmt.Fprint(w, `{"version":4,"rules":[{"invalid_field":true}]}`)
		case 3:
			if r.Header.Get("If-None-Match") != `"new"` {
				t.Error("a rejected update changed the saved ETag")
			}
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer origin.Close()
	server := uiProcessingTaskTestServer(t)
	profile := fmt.Sprintf(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rule_set":[{"type":"remote","tag":"remote","format":"source","url":%q,"update_interval":"24h"},{"type":"inline","tag":"inline","rules":[{"domain":["inline.test"]}]}],"rules":[{"rule_set":"remote","outbound":"direct"}]}}`, origin.URL)
	if err := server.StartOrReloadService(profile, &OverrideOptions{}); err != nil {
		t.Fatal(err)
	}
	ruleSet, ok := server.Instance().Box().Router().RuleSet("remote")
	if !ok || !ruleSet.Match(&adapter.InboundContext{Domain: "old.test"}) {
		t.Fatal("initial remote rule set was not loaded")
	}
	for _, tag := range []string{"missing", "inline"} {
		if task, err := server.NewUIRuleSetUpdateTask(tag); task != nil || err == nil {
			t.Fatal("admitted a missing or inline rule set", tag)
		}
	}
	update := func() error {
		t.Helper()
		task, err := server.NewUIRuleSetUpdateTask("remote")
		if err != nil {
			t.Fatal(err)
		}
		defer task.Close()
		err = task.Run()
		task.Join()
		if task.Run() == nil {
			t.Error("the binding reused a single update task")
		}
		return err
	}
	phase.Store(1)
	if err := update(); err != nil {
		t.Fatal(err)
	}
	if !ruleSet.Match(&adapter.InboundContext{Domain: "new.test"}) || ruleSet.Match(&adapter.InboundContext{Domain: "old.test"}) {
		t.Fatal("manual update did not replace the live rules")
	}
	phase.Store(2)
	if err := update(); err == nil {
		t.Fatal("malformed remote rules were accepted")
	}
	if !ruleSet.Match(&adapter.InboundContext{Domain: "new.test"}) {
		t.Fatal("failed update removed the last valid rules")
	}
	phase.Store(3)
	if err := update(); err != nil {
		t.Fatal("304 should retain the current rules", err)
	}
}

func TestUIRuleSetUpdateCancellationAndServiceTeardownJoinWorkers(t *testing.T) {
	var tasks uiRuleSetUpdateTasks
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	task := tasks.start(func(ctx context.Context) error {
		close(entered)
		<-ctx.Done()
		close(canceled)
		<-release
		return ctx.Err()
	})
	<-entered
	closed := make(chan struct{})
	go func() { tasks.close(); close(closed) }()
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("service teardown did not cancel the worker")
	}
	select {
	case <-closed:
		t.Fatal("service teardown returned before its worker exited")
	default:
	}
	unblock()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("service teardown did not join the canceled worker")
	}
	if err := task.Run(); !errors.Is(err, context.Canceled) {
		t.Fatal("a canceled binding reported success", err)
	}
	server := uiProcessingTaskTestServer(t)
	if _, err := server.NewUIRuleSetUpdateTask("remote"); err == nil {
		t.Fatal("a stopped service admitted a remote update")
	}
	uiCaptureLifecycle.Lock()
	_, err := server.NewUIRuleSetUpdateTask("remote")
	uiCaptureLifecycle.Unlock()
	if err == nil || !strings.Contains(err.Error(), "changing") {
		t.Fatal("a service writer did not reject stale update admission", err)
	}
}

func TestUIRuleSetUpdateServiceReloadCancelsTheRunningDownload(t *testing.T) {
	var updating atomic.Bool
	entered, canceled := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !updating.Load() {
			fmt.Fprint(w, `{"version":4,"rules":[{"domain":["old.test"]}]}`)
			return
		}
		close(entered)
		<-r.Context().Done()
		close(canceled)
	}))
	defer origin.Close()
	server := uiProcessingTaskTestServer(t)
	profile := fmt.Sprintf(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rule_set":[{"type":"remote","tag":"remote","format":"source","url":%q,"update_interval":"24h"}],"rules":[{"rule_set":"remote","outbound":"direct"}]}}`, origin.URL)
	if err := server.StartOrReloadService(profile, &OverrideOptions{}); err != nil {
		t.Fatal(err)
	}
	updating.Store(true)
	task, err := server.NewUIRuleSetUpdateTask("remote")
	if err != nil {
		t.Fatal(err)
	}
	defer task.Close()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("manual download never started")
	}
	reloaded := make(chan error, 1)
	go func() { reloaded <- server.StartOrReloadService(`{}`, &OverrideOptions{}) }()
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("service reload failed to cancel and join its download")
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("service reload left the old HTTP request running")
	}
	task.Join()
	if err := task.Run(); !errors.Is(err, context.Canceled) {
		t.Fatal("a reloaded download reported success", err)
	}
	if _, found := server.Instance().Box().Router().RuleSet("remote"); found {
		t.Fatal("the new instance retained an old rule set")
	}
}
