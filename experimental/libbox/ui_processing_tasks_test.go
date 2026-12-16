package libbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/experimental/httpdebug"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service/filemanager"
)

func TestUIProcessingTaskSchemaPreservesEventAndGenericSourceIdentity(t *testing.T) {
	content := `{"outbounds":[{"type":"direct","tag":"kept"}],"experimental":{"scripts":{"enabled":true,"event":[{"name":"same","event":"network-changed","storage_namespace":"events","source":"throw Error('validation must not execute');"},{"event":"engine-started","script_path":"unread.js","disabled":true},{"event":"profile-reloaded","source":"$done();"}],"generic":[{"name":"same","disabled":true,"source":"$done();"},{"name":"same","source":"$done({ok:true});","debug":true,"timeout_ms":-1,"argument":"kept","http_client":{"allowed_origins":[]}}]}}}`
	if err := CheckConfig(content); err != nil {
		t.Fatal(err)
	}
	formatted, err := FormatConfig(content)
	if err != nil {
		t.Fatal(err)
	}
	options, err := parseConfig(baseContext(nil), formatted.Value)
	if err != nil {
		t.Fatal(err)
	}
	scripts := options.Experimental.Scripts
	if len(scripts.Event) != 3 || len(scripts.Generic) != 2 || !scripts.Generic[0].Disable || scripts.Generic[1].Disable ||
		scripts.Generic[0].Name != scripts.Generic[1].Name || scripts.Generic[1].TimeoutMS != -1 || scripts.Generic[1].Argument != "kept" {
		t.Fatal("formatting changed task kinds, array positions or disabled entries")
	}
	schema, err := GenerateConfigSchema()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"event", "generic", "disabled", "storage_namespace", "http_client"} {
		if !strings.Contains(schema.Value, `"`+field+`"`) || !strings.Contains(formatted.Value, `"`+field+`"`) {
			t.Errorf("script field missing from schema or formatting: %s", field)
		}
	}
	for _, invalid := range []string{
		strings.Replace(content, "network-changed", "network-change", 1),
		strings.Replace(content, "engine-started", "engine-start", 1),
		strings.Replace(content, "profile-reloaded", "config-reloaded", 1),
		strings.Replace(content, "unread.js", "../outside.js", 1),
	} {
		if err := CheckConfig(invalid); err == nil {
			t.Fatal("invalid event or resource passed full profile validation", invalid)
		}
	}
}

func TestUIProbeAdmissionRequiresRunningService(t *testing.T) {
	server := &CommandServer{StartedService: daemon.NewStartedService(daemon.ServiceOptions{
		Context: context.Background(), LogMaxLines: 32,
	})}
	t.Cleanup(server.StartedService.Close)
	if _, err := server.newUIServerProbe(); err == nil {
		t.Fatal("probe was admitted without a running service")
	}
}

func TestUIProcessingReloadAndCloseDrainProbes(t *testing.T) {
	httpdebug.StopService()
	t.Cleanup(httpdebug.StopService)
	directory := t.TempDir()
	profile := `{"outbounds":[{"type":"direct","tag":"direct"}],"experimental":{"scripts":{"enabled":true,"event":[{"event":"network-changed","source":"$done();"}]}}}`
	server := uiProcessingTaskTestServer(t)
	overrides := &OverrideOptions{ProcessingDirectory: directory, ScriptTimezone: "UTC"}
	if err := server.StartOrReloadService(profile, overrides); err != nil {
		t.Fatal(err)
	}
	oldInstance, oldPrepared, oldRoutes := server.Instance(), server.uiProcessingState.prepared, server.uiProcessingRoutes
	cancelled, release := uiProcessingTaskTestProbeDrain(t, server)
	reloaded := make(chan error, 1)
	go func() { reloaded <- server.StartOrReloadService(profile, overrides) }()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("real reload did not cancel the prior probe operation")
	}
	select {
	case err := <-reloaded:
		t.Fatal("reload finished before the cancelled probe drained", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("real reload did not join probe cleanup")
	}
	if server.Instance() == oldInstance || server.uiProcessingState.prepared == oldPrepared || oldRoutes.ctx.Err() == nil {
		t.Fatal("reload retained an old instance, processor or routing lifetime")
	}
	cancelled, release = uiProcessingTaskTestProbeDrain(t, server)
	closed := make(chan error, 1)
	go func() { closed <- server.CloseService() }()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("real service close did not cancel probe routing")
	}
	release()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("real service close did not join probe cleanup")
	}
	if _, err := server.newUIServerProbe(); err == nil {
		t.Fatal("stopped service admitted a probe")
	}
}

func uiProcessingTaskTestServer(t *testing.T) *CommandServer {
	t.Helper()
	directory := t.TempDir()
	basePath := sBasePath
	sBasePath = directory
	t.Cleanup(func() { sBasePath = basePath })
	ctx := filemanager.WithDefault(baseContext(nil), directory, directory, os.Getuid(), os.Getgid())
	server := &CommandServer{
		StartedService: daemon.NewStartedService(daemon.ServiceOptions{Context: ctx, LogMaxLines: 32}),
		ctx:            ctx,
		powerManager:   powerreport.NewManager(),
	}
	t.Cleanup(func() {
		if err := server.CloseService(); err != nil {
			t.Error(err)
		}
		server.StartedService.Close()
	})
	return server
}

func uiProcessingTaskTestProbeDrain(t *testing.T, server *CommandServer) (<-chan struct{}, func()) {
	t.Helper()
	probe, err := server.newUIServerProbe()
	if err != nil {
		t.Fatal(err)
	}
	entered, cancelled, release, drained := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	releaseRouting := sync.OnceFunc(func() { close(release) })
	var drainError error
	go func() {
		_, drainError = probe.routes.dial(probe.ctx, func(ctx context.Context) (net.Conn, error) {
			close(entered)
			<-ctx.Done()
			close(cancelled)
			// DNS/dial cleanup can outlive request cancellation. The real service
			// writer must hold the instance until that admitted operation exits.
			<-release
			return nil, ctx.Err()
		})
		close(drained)
	}()
	t.Cleanup(func() {
		releaseRouting()
		probe.Close()
		select {
		case <-drained:
			if !errors.Is(drainError, context.Canceled) {
				t.Error("service teardown did not cancel the admitted probe operation", drainError)
			}
		case <-time.After(3 * time.Second):
			t.Error("cancelled probe operation did not leave its routing lifetime")
		}
	})
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("real probe did not admit its routing operation")
	}
	return cancelled, releaseRouting
}

func TestUIProcessingNetworkEventsStartAfterPublicationAndEndWithLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var events []string
	callback := uiProcessingNetworkCallback(ctx, func(event string) error { events = append(events, event); return nil }, true)
	callback(nil, 0)
	if len(events) != 0 {
		t.Fatal("initial absence was treated as a network change")
	}
	callback(&control.Interface{Name: "wlan0", Index: 1}, 0)
	// A valid same-interface callback represents a confirmed core DNS update.
	callback(&control.Interface{Name: "wlan0", Index: 1}, 0)
	callback(nil, 0)
	callback(nil, 0)
	callback(&control.Interface{Name: "rmnet0", Index: 2}, 0)
	if len(events) != 4 {
		t.Fatal("network return, DNS update, loss or switch event was lost or duplicated", events)
	}
	for _, event := range events {
		if event != httpdebug.ScriptEventNetworkChanged {
			t.Fatal("default-interface callback used a different trigger", event)
		}
	}
	cancel()
	callback(&control.Interface{Name: "late", Index: 3}, 0)
	if len(events) != 4 {
		t.Fatal("a copied monitor callback escaped its closed service lifecycle")
	}
}

func TestUIProcessingBoundNetworkEventsFollowSelectedInterface(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bound := control.Interface{Name: "eth0", Index: 4, MTU: 1500, Flags: net.FlagUp,
		HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}}
	var events []string
	callback := uiProcessingBoundNetworkCallback(ctx, func(event string) error {
		events = append(events, event)
		return nil
	}, bound.Name, []control.Interface{bound})
	changed := func(change func(*control.Interface)) control.Interface {
		value := bound
		change(&value)
		return value
	}
	for _, test := range []struct {
		name       string
		interfaces []control.Interface
		count      int
	}{
		{"unrelated interface returns", []control.Interface{bound, {Name: "wlan0", Index: 8, Flags: net.FlagUp}}, 0},
		{"unrelated interface changes", []control.Interface{{Name: "wlan0", Index: 9, Flags: net.FlagUp}, bound}, 0},
		{"unrelated interface disappears", []control.Interface{bound}, 0},
		{"bound interface down", []control.Interface{changed(func(value *control.Interface) { value.Flags = 0 })}, 1},
		{"bound interface remains down", []control.Interface{changed(func(value *control.Interface) { value.Flags = 0 })}, 1},
		{"bound interface disappears while down", nil, 1},
		{"bound interface returns", []control.Interface{bound}, 2},
		{"bound interface index changes", []control.Interface{changed(func(value *control.Interface) { value.Index++ })}, 3},
		{"bound interface MTU changes", []control.Interface{changed(func(value *control.Interface) { value.Index++; value.MTU-- })}, 4},
		{"bound interface address changes", []control.Interface{changed(func(value *control.Interface) {
			value.Index++
			value.MTU--
			value.Addresses = []netip.Prefix{netip.MustParsePrefix("192.0.2.11/24"), netip.MustParsePrefix("198.51.100.1/24")}
		})}, 5},
		{"address order is unchanged network", []control.Interface{changed(func(value *control.Interface) {
			value.Index++
			value.MTU--
			value.Addresses = []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24"), netip.MustParsePrefix("192.0.2.11/24")}
		})}, 5},
		{"bound name changes", []control.Interface{changed(func(value *control.Interface) { value.Name = "eth1" })}, 6},
		{"bound interface restores", []control.Interface{bound}, 7},
	} {
		t.Run(test.name, func(t *testing.T) {
			callback(test.interfaces)
			if len(events) != test.count {
				t.Fatalf("selected interface event count = %d, want %d", len(events), test.count)
			}
		})
	}
	// Finders may reuse the publication slices. The callback must still compare
	// against the previous network rather than the newly mutated slice.
	bound.Addresses[0] = netip.MustParsePrefix("192.0.2.12/24")
	callback([]control.Interface{bound})
	bound.HardwareAddr[0]++
	callback([]control.Interface{bound})
	callback([]control.Interface{bound})
	if len(events) != 9 {
		t.Fatal("reused interface slices lost changes or repeated an unchanged publication", events)
	}
	for _, event := range events {
		if event != httpdebug.ScriptEventNetworkChanged {
			t.Fatal("bound interface used a different trigger", event)
		}
	}
	cancel()
	callback(nil)
	var replacementEvents []string
	replacement := uiProcessingBoundNetworkCallback(t.Context(), func(event string) error {
		replacementEvents = append(replacementEvents, event)
		return nil
	}, bound.Name, nil)
	replacement(nil)
	replacement([]control.Interface{bound})
	callback([]control.Interface{bound})
	if len(events) != 9 || len(replacementEvents) != 1 {
		t.Fatal("a copied bound callback escaped its old lifecycle or initial absence became an event", events, replacementEvents)
	}
}

func TestUIProcessingNetworkWatchUsesCoreSelectionAndUnregisters(t *testing.T) {
	for _, test := range []struct {
		name       string
		autoDetect bool
		bind       string
		bound      bool
	}{
		{"default monitor", false, "", false},
		{"automatic detection", true, "", false},
		{"explicit interface", false, "eth0", true},
		{"automatic detection takes precedence", true, "eth0", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			finder := control.NewDefaultInterfaceFinder()
			monitor := &uiProcessingNetworkTestMonitor{}
			network := &uiProcessingNetworkTestManager{autoDetect: test.autoDetect, bind: test.bind, finder: finder, monitor: monitor}
			var events []string
			unregister := watchUIProcessingNetwork(ctx, network, func(event string) error {
				events = append(events, event)
				return nil
			})
			if unregister == nil || (monitor.callbacks.Len() == 0) != test.bound {
				t.Fatal("script event registration did not follow the core's interface selection")
			}
			finder.UpdateInterfaces(nil)
			finder.UpdateInterfaces([]control.Interface{{Name: "wlan0", Index: 8, Flags: net.FlagUp}})
			if len(events) != 0 {
				t.Fatal("initial absence or an unrelated interface generated a bound event", events)
			}
			finder.UpdateInterfaces([]control.Interface{{Name: "eth0", Index: 4, Flags: net.FlagUp}})
			want := 0
			if test.bound {
				want = 1
			}
			if len(events) != want {
				t.Fatal("bound publication was not read from the finder", events)
			}
			// Repeated valid default-monitor publications include DNS-only changes.
			monitor.emit(&control.Interface{Name: "wlan0", Index: 8}, 0)
			monitor.emit(&control.Interface{Name: "wlan0", Index: 8}, 0)
			if !test.bound {
				want += 2
			}
			if len(events) != want {
				t.Fatal("default-monitor DNS events were lost or leaked into the bound branch", events)
			}
			copied := monitor.callbacks.Array()
			unregister()
			finder.UpdateInterfaces(nil)
			monitor.emit(nil, 0)
			if monitor.callbacks.Len() != 0 || len(events) != want {
				t.Fatal("network source kept the removed service listener", events)
			}
			cancel()
			for _, callback := range copied {
				callback(nil, 0)
			}
			if len(events) != want {
				t.Fatal("copied monitor callbacks escaped the removed service lifecycle", events)
			}
		})
	}
}

type uiProcessingNetworkTestManager struct {
	adapter.NetworkManager
	autoDetect bool
	bind       string
	finder     control.InterfaceFinder
	monitor    *uiProcessingNetworkTestMonitor
}

func (m *uiProcessingNetworkTestManager) AutoDetectInterface() bool { return m.autoDetect }
func (m *uiProcessingNetworkTestManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{BindInterface: m.bind}
}
func (m *uiProcessingNetworkTestManager) InterfaceFinder() control.InterfaceFinder { return m.finder }
func (m *uiProcessingNetworkTestManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return m.monitor
}
func (m *uiProcessingNetworkTestManager) DefaultNetworkInterface() *adapter.NetworkInterface {
	// A finder callback may precede the core's selected-interface publication.
	return &adapter.NetworkInterface{Interface: control.Interface{Name: "stale-system-default", Index: 99}}
}

type uiProcessingNetworkTestMonitor struct {
	tun.DefaultInterfaceMonitor
	callbacks list.List[tun.DefaultInterfaceUpdateCallback]
}

func (m *uiProcessingNetworkTestMonitor) RegisterCallback(callback tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return m.callbacks.PushBack(callback)
}
func (m *uiProcessingNetworkTestMonitor) UnregisterCallback(element *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.callbacks.Remove(element)
}
func (m *uiProcessingNetworkTestMonitor) emit(networkInterface *control.Interface, flags int) {
	for _, callback := range m.callbacks.Array() {
		callback(networkInterface, flags)
	}
}
