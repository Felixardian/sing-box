package libbox

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func uiProviderFixture() string {
	return `{"log":{"level":"warn"},"dns":{"servers":[{"type":"local","tag":"local"}]},"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"],"use":["one"]},{"type":"urltest","tag":"auto","outbounds":[],"use":["one"]}],"providers":[{"type":"remote","tag":"one","url":"https://fixture.invalid/nodes","user_agent":"custom-agent","auto_update":true,"update_interval":"15m"}],"route":{"final":"proxy"}}`
}

func TestUIProviderCacheNamespacingAndOfflineProjection(t *testing.T) {
	incoming := `[{"type":"socks","tag":"same","server":"127.0.0.1","server_port":1080},{"type":"socks","tag":"chained","server":"127.0.0.1","server_port":1081,"detour":"same"}]`
	update, err := ApplyUIProvider(uiProviderFixture(), "one", incoming, `"revision-1"`, false, 123)
	if err != nil {
		t.Fatal(err)
	}
	stored := uiNodeTestObject(t, update.Config)
	if uiNodeTestTags(stored.list("outbounds")) != "direct,proxy,auto" {
		t.Fatal("provider nodes flattened into local configuration")
	}
	expanded, err := GetUIProviderConfig(update.Config)
	if err != nil {
		t.Fatal(err)
	}
	root := uiNodeTestObject(t, expanded.Value)
	if uiNodeTestTags(root.list("outbounds")) != "direct,proxy,auto,one/same,one/chained" {
		t.Fatal(expanded.Value)
	}
	if root.get("providers") != nil || strings.Contains(expanded.Value, `"use"`) {
		t.Fatal("provider metadata reached runtime")
	}
	if !strings.Contains(expanded.Value, `"detour": "one/same"`) {
		t.Fatal("provider chain was not namespaced")
	}
	stored.set("experimental", uiNodeOf("cache_file", uiNodeOf("enabled", true, "path", filepath.Join(t.TempDir(), "cache.db"))))
	groupConfig, _ := uiNodeEncode(stored, false)
	groups, err := GetUIConfigGroups(groupConfig)
	if err != nil {
		t.Fatal(err)
	}
	if !groups.HasNext() || groups.Next().Tag != "proxy" {
		t.Fatal("stopped groups did not use cache")
	}
	before := stored.object("dns")
	refreshed, err := ApplyUIProvider(update.Config, "one", `[{"type":"socks","tag":"replacement","server":"127.0.0.1","server_port":1082}]`, "", false, 456)
	if err != nil {
		t.Fatal(err)
	}
	after := uiNodeTestObject(t, refreshed.Config)
	if !uiNodeEqual(before, after.object("dns")) || after.object("route").text("final") != "proxy" {
		t.Fatal("profile settings changed")
	}
	if strings.Contains(refreshed.Config, "revision-1") {
		t.Fatal("missing response ETag did not clear old validator")
	}
	if _, err = ApplyUIProvider(refreshed.Config, "one", "", "", true, 789); err == nil {
		t.Fatal("304 accepted without validator")
	}
	conditional, err := ApplyUIProvider(update.Config, "one", "INVALID BODY MUST NOT BE PARSED", `"revision-2"`, true, 789)
	if err != nil || conditional.Tags != update.Tags {
		t.Fatalf("304 lost cache: %v", err)
	}
	for _, invalid := range []string{"{}", `[{"type":"socks","tag":"bad","server_port":-1}]`, `[{"type":"socks","tag":"loop","server":"127.0.0.1","server_port":1080,"detour":"proxy"}]`} {
		if _, err = ApplyUIProvider(update.Config, "one", invalid, "bad-etag", false, 999); err == nil {
			t.Fatal("invalid update accepted")
		}
	}
}

func TestUIProviderMultipleSourcesGroupsAndCollisions(t *testing.T) {
	first, err := ApplyUIProvider(uiProviderFixture(), "one", `[{"type":"socks","tag":"same","server":"127.0.0.1","server_port":1080}]`, "", false, 123)
	if err != nil {
		t.Fatal(err)
	}
	root := uiNodeTestObject(t, first.Config)
	root.set("providers", append(root.list("providers"), uiNodeOf("type", "remote", "tag", "two", "url", "https://fixture.invalid/second")))
	groups := root.list("outbounds")
	groups[1].(*uiNodeObject).set("use", []any{"one", "two"})
	config, _ := uiNodeEncode(root, false)
	second, err := ApplyUIProvider(config, "two", `[{"type":"socks","tag":"same","server":"127.0.0.1","server_port":1081}]`, "", false, 456)
	if err != nil {
		t.Fatal(err)
	}
	expanded, err := GetUIProviderConfig(second.Config)
	if err != nil {
		t.Fatal(err)
	}
	runtime := uiNodeTestObject(t, expanded.Value)
	if !strings.Contains(expanded.Value, "one/same") || !strings.Contains(expanded.Value, "two/same") {
		t.Fatal(expanded.Value)
	}
	auto := runtime.list("outbounds")[2].(*uiNodeObject)
	if uiNodeTestText(auto.list("outbounds")) != `["one/same"]` {
		t.Fatal("source entered unselected group")
	}
	collision := uiNodeTestObject(t, second.Config)
	collision.set("outbounds", append(collision.list("outbounds"), uiNodeOf("type", "direct", "tag", "one/same")))
	invalid, _ := uiNodeEncode(collision, false)
	if err = CheckConfig(invalid); err == nil {
		t.Fatal("name collision accepted")
	}
}

func TestUIProviderHTTPConditionalRequestAndCancellation(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.UserAgent() != "custom-agent" {
			t.Error("custom User-Agent lost")
		}
		if r.URL.Path == "/wait" {
			<-r.Context().Done()
			return
		}
		if r.Header.Get("If-None-Match") == `W/"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `W/"v1"`)
		_, _ = io.WriteString(w, "node-content")
	}))
	defer server.Close()
	result, err := uiProviderGet(context.Background(), server.URL, "custom-agent", "")
	if err != nil || result.Content != "node-content" || result.ETag != `W/"v1"` {
		t.Fatalf("first request: %+v %v", result, err)
	}
	result, err = uiProviderGet(context.Background(), server.URL, "custom-agent", result.ETag)
	if err != nil || !result.NotModified || result.Content != "" || result.ETag != `W/"v1"` {
		t.Fatalf("conditional: %+v %v", result, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := uiProviderGet(ctx, server.URL+"/wait", "custom-agent", ""); done <- err }()
	deadline := time.After(5 * time.Second)
	for calls.Load() < 3 {
		select {
		case <-deadline:
			t.Fatal("request never started")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not reach HTTP")
	}
}
