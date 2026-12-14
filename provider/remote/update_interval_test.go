package remote

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type testHTTPTransport struct {
	http.RoundTripper
}

func (t *testHTTPTransport) CloseIdleConnections() {}
func (t *testHTTPTransport) Reset()                {}

type testHTTPClientManager struct {
	adapter.HTTPClientManager
	transport adapter.HTTPTransport
}

func (m *testHTTPClientManager) DefaultTransport() adapter.HTTPTransport {
	return m.transport
}

func withHTTPClientManager(ctx context.Context, server *httptest.Server) context.Context {
	ctx = service.ContextWith[adapter.HTTPClientManager](ctx, &testHTTPClientManager{
		transport: &testHTTPTransport{RoundTripper: server.Client().Transport},
	})
	return service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
}

func subscriptionUpload(p *ProviderRemote) int64 {
	info, _ := p.SubscriptionInfo()
	return info.Upload
}

func TestNormalizeUpdateInterval(t *testing.T) {
	t.Parallel()
	require.Equal(t, 24*time.Hour, normalizeUpdateInterval(0))
	require.Equal(t, time.Hour, normalizeUpdateInterval(time.Minute))
	require.Equal(t, 2*time.Hour, normalizeUpdateInterval(2*time.Hour))
	require.Negative(t, normalizeUpdateInterval(-time.Second))
	require.Negative(t, normalizeUpdateInterval(-24*time.Hour))
}

// A negative update_interval (the app writes "-1s" to disable automatic
// updates) must parse from JSON, disable the ticker, and still allow the
// initial load plus manual updates. Zero keeps the 24h default.
func TestProviderRemoteNegativeUpdateIntervalDisablesAutoUpdate(t *testing.T) {
	t.Parallel()

	var options option.ProviderRemoteOptions
	require.NoError(t, json.UnmarshalContext(context.Background(),
		[]byte(`{"url":"https://example.com/sub","update_interval":"-1s"}`), &options))
	require.Equal(t, badoption.Duration(-time.Second), options.UpdateInterval)

	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		_, _ = io.WriteString(w, `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`)
	}))
	defer server.Close()

	ctx, _, _ := newTestRemoteProviderEnv(t, nil)
	providerIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:            server.URL,
		UpdateInterval: badoption.Duration(-time.Second),
	})
	require.NoError(t, err)
	provider := providerIface.(*ProviderRemote)
	require.False(t, provider.autoUpdateEnabled())
	require.Nil(t, provider.ticker)

	// Manual update still works with automatic updates disabled.
	provider.httpClient = server.Client()
	require.NoError(t, provider.Update())
	require.Equal(t, int32(1), fetches.Load())
	require.Len(t, provider.Outbounds(), 1)

	// No subscription-userinfo was reported, so the flag must stay false
	// instead of presenting zero usage as real data.
	_, hasSubInfo := provider.SubscriptionInfo()
	require.False(t, hasSubInfo)

	// Omitting update_interval keeps the historical 24h auto-update.
	defaultIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub2", option.ProviderRemoteOptions{
		URL: server.URL,
	})
	require.NoError(t, err)
	defaultProvider := defaultIface.(*ProviderRemote)
	require.True(t, defaultProvider.autoUpdateEnabled())
	require.Equal(t, 24*time.Hour, defaultProvider.updateInterval)
}

// StartContext with automatic updates disabled must not schedule the
// catch-up fetch loopUpdate performs for a stale cache, and must not create
// a ticker; the initial load still happens.
func TestProviderRemoteStartContextWithoutAutoUpdate(t *testing.T) {
	t.Parallel()

	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		_, _ = io.WriteString(w, `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`)
	}))
	defer server.Close()

	ctx, _, _ := newTestRemoteProviderEnv(t, nil)
	ctx = withHTTPClientManager(ctx, server)
	providerIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:            server.URL,
		UpdateInterval: badoption.Duration(-time.Second),
	})
	require.NoError(t, err)
	provider := providerIface.(*ProviderRemote)

	startContext := adapter.NewHTTPStartContext()
	require.NoError(t, provider.StartContext(ctx, startContext))
	startContext.Close()
	defer provider.Close()

	require.Nil(t, provider.ticker)
	// Exactly the initial load; no loopUpdate catch-up fetch.
	require.Equal(t, int32(1), fetches.Load())
	require.Len(t, provider.Outbounds(), 1)
}
