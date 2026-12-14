package daemon

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	providerAdapter "github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestBuildConnectionProtoUsesSniffHost(t *testing.T) {
	metadata := &trafficcontrol.TrackerMetadata{
		Metadata: adapter.InboundContext{
			SniffHost: "sniff.example.com",
		},
		Upload:   new(atomic.Int64),
		Download: new(atomic.Int64),
	}

	require.Equal(t, "sniff.example.com", buildConnectionProto(metadata).Domain)
}

type groupsTestNode struct {
	adapter.Outbound
	tag string
}

func (n *groupsTestNode) Type() string { return "trojan" }
func (n *groupsTestNode) Tag() string  { return n.tag }

type groupsTestGroup struct {
	adapter.OutboundGroup
	access  sync.Mutex
	members []string
}

func (g *groupsTestGroup) Type() string { return "selector" }
func (g *groupsTestGroup) Tag() string  { return "proxy" }
func (g *groupsTestGroup) All() []string {
	g.access.Lock()
	defer g.access.Unlock()
	return append([]string(nil), g.members...)
}
func (g *groupsTestGroup) Selected(string) adapter.Outbound { return nil }
func (g *groupsTestGroup) AttachConnection(io.Closer) func() {
	return func() {}
}

type groupsTestOutboundManager struct {
	adapter.OutboundManager
	group *groupsTestGroup
	node  *groupsTestNode
}

func (m *groupsTestOutboundManager) Outbounds() []adapter.Outbound {
	return []adapter.Outbound{m.group}
}
func (m *groupsTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	if tag == m.node.tag {
		return m.node, true
	}
	return nil, false
}

type groupsTestProvider struct {
	*providerAdapter.Adapter
}

func (p *groupsTestProvider) UpdatedAt() time.Time { return time.Time{} }

type groupsTestProviderManager struct {
	adapter.ProviderManager
	providers []adapter.Provider
}

func (m *groupsTestProviderManager) Providers() []adapter.Provider {
	return m.providers
}

type groupsTestStream struct {
	grpc.ServerStreamingServer[Groups]
	ctx  context.Context
	sent chan *Groups
}

func (s *groupsTestStream) Context() context.Context { return s.ctx }
func (s *groupsTestStream) Send(groups *Groups) error {
	s.sent <- groups
	return nil
}

// Regression test: a provider finishing its initial load (or a later update)
// while the service is running must wake SubscribeGroups, and the pushed
// state must already contain the new nodes. Previously only URL-test history
// and service status changes woke the stream, so with a pure selector binding
// and health checks disabled the nodes never appeared. The daemon registers
// its callback before the group does (as in StartOrReloadService), so this
// also covers the post-callback ordering.
func TestSubscribeGroupsPushesOnProviderUpdate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := NewStartedService(ServiceOptions{Context: ctx})
	defer service.Close()

	factory := log.NewNOPFactory()
	provider := providerAdapter.NewAdapter(ctx, nil, nil, nil, factory, factory.Logger(), "sub", "remote", option.ProviderHealthCheckOptions{})
	group := &groupsTestGroup{}
	node := &groupsTestNode{tag: "sub/node"}
	instance := &Instance{
		ctx:                   ctx,
		urlTestHistoryStorage: urltest.NewHistoryStorage(),
		outboundManager:       &groupsTestOutboundManager{group: group, node: node},
		providerManager:       &groupsTestProviderManager{providers: []adapter.Provider{&groupsTestProvider{Adapter: &provider}}},
	}
	service.instance = instance
	service.serviceStatus = &ServiceStatus{Status: ServiceStatus_STARTED}
	service.watchProviderUpdates(instance)
	// The group applies provider members from its regular callback,
	// registered after the daemon's, like a selector starting after
	// watchProviderUpdates ran.
	provider.RegisterCallback(func(string) error {
		group.access.Lock()
		group.members = []string{node.tag}
		group.access.Unlock()
		return nil
	})

	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	stream := &groupsTestStream{ctx: streamCtx, sent: make(chan *Groups, 4)}
	done := make(chan error, 1)
	go func() {
		done <- service.SubscribeGroups(&emptypb.Empty{}, stream)
	}()

	// Initial push: the group has no members yet and is excluded.
	select {
	case groups := <-stream.sent:
		require.Empty(t, groups.Group)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial groups push")
	}

	// Provider load/update completes; no URL-test or status event follows.
	provider.UpdateGroups()

	select {
	case groups := <-stream.sent:
		require.Len(t, groups.Group, 1)
		require.Equal(t, "proxy", groups.Group[0].Tag)
		require.Len(t, groups.Group[0].Items, 1)
		require.Equal(t, "sub/node", groups.Group[0].Items[0].Tag)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for provider update groups push")
	}

	streamCancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("SubscribeGroups did not return after cancel")
	}
}
