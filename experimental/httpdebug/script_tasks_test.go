package httpdebug

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func isolateScriptService(t *testing.T) string {
	t.Helper()
	StopService()
	t.Cleanup(StopService)
	return t.TempDir()
}

func prepareScriptService(t *testing.T, directory string, config *ScriptsConfig) *PreparedProcessing {
	t.Helper()
	prepared, err := PrepareProcessing(directory, nil, nil, config, "", nil, "UTC")
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

func awaitScriptTask(t *testing.T, task *ScriptTask) ScriptRunResult {
	t.Helper()
	finished := make(chan ScriptRunResult, 1)
	go func() { finished <- task.Wait() }()
	select {
	case output := <-finished:
		return output
	case <-time.After(3 * time.Second):
		task.Cancel()
		t.Fatal("script invocation did not finish")
		return ScriptRunResult{}
	}
}

func TestEventAndGenericValidationDoesNotReadOrExecuteSources(t *testing.T) {
	for _, invalid := range []string{
		`{"event":[{"event":"engine-start","source":"$done()"}]}`,
		`{"event":[{"event":"config-reloaded","source":"$done()"}]}`,
		`{"event":[{"source":"$done()"}]}`,
		`{"event":[{"event":"unknown","source":"$done()","disabled":true}]}`,
		`{"event":[{"event":"network-changed","source":"function {","disabled":true}]}`,
		`{"generic":[{"source":"const =","disabled":true}]}`,
		`{"generic":[{"source":"$done()","event":"network-changed"}]}`,
		`{"generic":[{"source":"$done()","cron":"* * * * *"}]}`,
		`{"generic":[{"source":"$done()","script_path":"task.js"}]}`,
		`{"event":[{"event":"profile-reloaded","resource":"missing"}]}`,
		`{"generic":[{"script_path":"../outside.js"}]}`,
		`{"generic":[{"source":"$done()","timeout_ms":-2}]}`,
		`{"event":[{"event":"network-changed","source":"$done()","timeout_ms":-2}]}`,
	} {
		var config ScriptsConfig
		if err := json.Unmarshal([]byte(invalid), &config); err == nil {
			t.Errorf("accepted invalid task configuration: %s", invalid)
		}
	}
	directory := isolateScriptService(t)
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("throw Error('resource executed during validation');"))
	}))
	defer origin.Close()
	content, err := json.Marshal(ScriptsConfig{Enabled: true,
		Event: []EventScript{
			{Event: ScriptEventNetworkChanged, Source: "throw Error('inline event executed during validation');"},
			{Event: ScriptEventEngineStarted, ScriptPath: origin.URL + "/event.js"},
		},
		Generic: []GenericScript{
			{Source: "throw Error('generic executed during validation');"},
			{ScriptPath: "missing-local-task.js"},
			{ScriptPath: origin.URL + "/generic.js"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var config ScriptsConfig
	if err := json.Unmarshal(content, &config); err != nil {
		t.Fatal(err)
	}
	prepared := prepareScriptService(t, directory, &config)
	if prepared.tasks != nil || Current() != nil || requests.Load() != 0 {
		t.Fatal("checking/preparing task scripts activated code or downloaded sources")
	}
}

func TestLifecycleEventsRunOnlyForActivatedProfileAndIgnoreOldCallbacks(t *testing.T) {
	directory := isolateScriptService(t)
	config := &ScriptsConfig{Enabled: true, Generic: []GenericScript{{Source: "console.log('EVENT generic'); $done();"}}}
	for _, event := range []string{ScriptEventEngineStarted, ScriptEventProfileReloaded, ScriptEventNetworkChanged} {
		config.Event = append(config.Event, EventScript{Event: event, Source: fmt.Sprintf(`if(typeof $trigger !== 'undefined' || typeof $request !== 'undefined' || $script.type !== 'event' || $event.name !== %q || Object.keys($event.data).length)throw Error('wrong event'); console.log('EVENT', $event.name); $done();`, event)})
	}
	first := prepareScriptService(t, directory, config)
	events := make(chan string, 8)
	SetLogger(func(_, line string) {
		if marker := strings.Index(line, ": EVENT "); marker >= 0 {
			events <- line[marker+8:]
		}
	})
	awaitEvent := func(want string) {
		t.Helper()
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("got event %s, want %s", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("lifecycle event was not delivered", want)
		}
	}
	ActivateProcessing(first, nil, nil)
	awaitEvent(ScriptEventEngineStarted)
	// Interface callbacks must not join the manager lock used while shutdown
	// waits for existing network and script work to exit.
	managerMu.Lock()
	unlock := sync.OnceFunc(managerMu.Unlock)
	defer unlock()
	notified := make(chan error, 1)
	go func() { notified <- first.NotifyScriptEvent(ScriptEventNetworkChanged) }()
	select {
	case err := <-notified:
		if err != nil {
			unlock()
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		unlock()
		t.Fatal("network callback waited for the shutdown manager lock")
	}
	unlock()
	awaitEvent(ScriptEventNetworkChanged)
	if err := first.NotifyScriptEvent("unknown"); err == nil {
		t.Fatal("unknown event was accepted")
	}
	second := prepareScriptService(t, directory, config)
	ActivateProcessing(second, nil, nil, ScriptEventProfileReloaded)
	awaitEvent(ScriptEventProfileReloaded)
	if err := first.NotifyScriptEvent(ScriptEventNetworkChanged); !errors.Is(err, ErrScriptsInactive) {
		t.Fatal("old network callback notified replacement profile", err)
	}
	StopService()
	if err := second.NotifyScriptEvent(ScriptEventNetworkChanged); !errors.Is(err, ErrScriptsInactive) {
		t.Fatal("stopped profile accepted a network event", err)
	}
	select {
	case got := <-events:
		t.Fatal("generic/reload/stale callback caused an extra automatic invocation", got)
	default:
	}
}

func TestEventGateSkipsRepeatedNotifications(t *testing.T) {
	program, err := CompileScripts(&ScriptsConfig{
		Event: []EventScript{{Event: ScriptEventNetworkChanged, TimeoutMS: -1,
			Source: "$httpClient.get({url:'http://event.test/task',timeout:-1},()=>{$done();});"}},
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 8)
	runner := newScriptTaskRunner(context.Background(), program, scriptEnvironment{dial: func(ctx context.Context, _ string) (net.Conn, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	defer runner.Close()
	if err := runner.notify(ScriptEventNetworkChanged); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("event HTTP worker did not start")
	}
	for range 3 {
		if err := runner.notify(ScriptEventNetworkChanged); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runner.start(context.Background(), program.event[0], nil); !errors.Is(err, ErrScriptBusy) {
		t.Fatal("event task overlapped itself", err)
	}
	select {
	case <-started:
		t.Fatal("repeated event ran while the first was unfinished")
	default:
	}
}

func TestEventTaskStopCancelsAndWaitsForRoutedWorker(t *testing.T) {
	directory := isolateScriptService(t)
	config := &ScriptsConfig{Enabled: true, Event: []EventScript{{Event: ScriptEventNetworkChanged, TimeoutMS: -1,
		Source: "console.log('started'); $httpClient.get({url:'http://task.test/',timeout:-1}, function(){ $done(); });"}}}
	prepared := prepareScriptService(t, directory, config)
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	releaseWorker := sync.OnceFunc(func() { close(release) })
	defer releaseWorker()
	ActivateProcessing(prepared, func(ctx context.Context, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		<-release
		return nil, ctx.Err()
	}, nil, "")
	if err := prepared.NotifyScriptEvent(ScriptEventNetworkChanged); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("routed worker did not start")
	}
	stopped := make(chan struct{})
	go func() { StopService(); close(stopped) }()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("stop did not cancel routed worker")
	}
	select {
	case <-stopped:
		t.Fatal("service returned before cancelled worker exited")
	default:
	}
	releaseWorker()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("service did not wait for routed worker exit")
	}
	if Status().ScriptsActive || eventScriptsRunning.Load() != 0 || processingBodies.used.Load() != 0 {
		t.Fatal("stop retained event task, VM or source/body work")
	}
	if err := prepared.NotifyScriptEvent(ScriptEventNetworkChanged); !errors.Is(err, ErrScriptsInactive) {
		t.Fatal("stopped profile admitted new work", err)
	}
}
