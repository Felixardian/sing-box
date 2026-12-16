package libbox

// uiProbe is the routed/direct HTTP transport WARP registration runs on.
// The dashboard egress-IP lookup that shared it was retired with its UI.
import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// uiProbe owns every request for one registration. Closing it cancels
// in-flight requests, including a router dial waiting for its peer.
type uiProbe struct {
	ctx         context.Context
	cancel      context.CancelFunc
	client      *http.Client
	closeClient func()
	current     func() bool
	onClose     func()
	routes      *uiRouteLifecycle
	once        sync.Once
}

type uiProbeRequestContextKey struct{}

// Creation shares uiCaptureLifecycle; service teardown holds it exclusively.
// Callers can close probes independently, so membership has its own lock.
type uiProbeSet struct {
	access sync.Mutex
	probes map[*uiProbe]struct{}
}

func (s *uiProbeSet) add(probe *uiProbe) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.probes == nil {
		s.probes = make(map[*uiProbe]struct{})
	}
	s.probes[probe] = struct{}{}
	probe.onClose = func() {
		s.access.Lock()
		delete(s.probes, probe)
		s.access.Unlock()
	}
}

func (s *uiProbeSet) close() {
	s.access.Lock()
	probes := make([]*uiProbe, 0, len(s.probes))
	for probe := range s.probes {
		probes = append(probes, probe)
	}
	s.access.Unlock()
	for _, probe := range probes {
		probe.Close()
	}
	for _, probe := range probes {
		// DNS/dial setup must finish before its service instance is closed.
		probe.routes.wait()
	}
}

// newUIDirectProbe uses the device's current network without starting
// sing-box. The Android host permits it only while the local service is stopped.
func newUIDirectProbe() *uiProbe {
	return newUIProbe(func() bool { return true }, nil)
}

func (s *CommandServer) newUIServerProbe() (*uiProbe, error) {
	uiCaptureLifecycle.RLock()
	defer uiCaptureLifecycle.RUnlock()
	instance := s.Instance()
	if instance == nil {
		return nil, fmt.Errorf("service is not running")
	}
	probe := newUIProbe(func() bool { return s.Instance() == instance },
		func(ctx context.Context, conn net.Conn, address string, onClose func(error)) {
			instance.Box().Router().RouteConnectionEx(ctx, conn, adapter.InboundContext{
				Inbound: "b-box-probe", Network: "tcp", Source: M.ParseSocksaddr("127.0.0.1:0"), Destination: M.ParseSocksaddr(address),
			}, onClose)
		})
	s.uiProbes.add(probe)
	return probe, nil
}

func newUIProbe(current func() bool, route func(context.Context, net.Conn, string, func(error))) *uiProbe {
	ctx, cancel := context.WithCancel(context.Background())
	wrapped := NewHTTPClient().(*httpClient)
	wrapped.ModernTLS()
	wrapped.transport.TLSHandshakeTimeout = 0
	wrapped.client.CheckRedirect = uiRedirectLoop
	probe := &uiProbe{
		ctx:         ctx,
		cancel:      cancel,
		client:      &wrapped.client,
		closeClient: wrapped.Close,
		current:     current,
		routes:      newUIRouteLifecycle(ctx),
	}
	// Each request owns its connection and deadline. A pooled connection
	// must not survive the IP race and carry the subsequent quality lookup.
	wrapped.transport.DisableKeepAlives = true
	direct := &net.Dialer{}
	wrapped.transport.DialContext = func(dialContext context.Context, network, address string) (net.Conn, error) {
		if !probe.current() {
			return nil, fmt.Errorf("service changed during probe")
		}
		requestContext, ok := dialContext.Value(uiProbeRequestContextKey{}).(context.Context)
		if !ok {
			return nil, fmt.Errorf("missing probe context")
		}
		if err := requestContext.Err(); err != nil {
			return nil, err
		}
		// Direct is an explicit session mode, never a fallback after route failure.
		if route == nil {
			return direct.DialContext(requestContext, network, address)
		}
		return probe.routes.route(requestContext, func(ctx context.Context, conn net.Conn, onClose func(error)) {
			route(ctx, conn, address, onClose)
		})
	}
	return probe
}

func (p *uiProbe) Close() {
	p.once.Do(func() {
		p.routes.close()
		p.cancel()
		p.closeClient()
		if p.onClose != nil {
			// Android can cancel a probe from the UI thread. Keep it registered
			// until routing exits so concurrent service teardown still waits.
			go func() {
				p.routes.wait()
				p.onClose()
			}()
		}
	})
}
