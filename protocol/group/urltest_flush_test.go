package group

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// Finished nodes must be published while slower nodes are still testing,
// and a failed node must lose its stale delay right away.
func TestURLTestFlushesFinishedNodesBeforeBatchEnds(t *testing.T) {
	previous := urlTestFlushInterval
	urlTestFlushInterval = 10 * time.Millisecond
	defer func() { urlTestFlushInterval = previous }()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	fast := &loadBalanceURLTestOutbound{tag: "fast"}
	release := make(chan struct{})
	slow := &urlTestFlushSlowOutbound{loadBalanceURLTestOutbound: &loadBalanceURLTestOutbound{tag: "slow"}, release: release}
	manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{
		fast.tag: fast,
		slow.tag: slow,
	}}
	history := urltest.NewHistoryStorage()
	// Stale delay on the fast node is replaced; the slow node keeps its
	// old value until its own result lands.
	history.StoreURLTestHistory(slow.tag, &adapter.URLTestHistory{Time: time.Now().Add(-time.Hour), Delay: 999})

	done := make(chan map[string]uint16, 1)
	go func() {
		done <- URLTestOutbounds(context.Background(), manager, history,
			log.NewNOPFactory().Logger(), []adapter.Outbound{fast, slow}, server.URL, time.Hour, true)
	}()

	require.Eventually(t, func() bool {
		return history.LoadURLTestHistory(fast.tag) != nil
	}, 2*time.Second, 5*time.Millisecond, "fast node result was not flushed before the batch ended")
	select {
	case <-done:
		t.Fatal("batch finished while the slow node was still blocked")
	default:
	}
	require.Equal(t, uint16(999), history.LoadURLTestHistory(slow.tag).Delay)

	close(release)
	result := <-done
	require.Contains(t, result, fast.tag)
	// The slow node failed after release, so its stale delay is gone.
	require.Nil(t, history.LoadURLTestHistory(slow.tag))
}

type urlTestFlushSlowOutbound struct {
	*loadBalanceURLTestOutbound
	release <-chan struct{}
}

func (o *urlTestFlushSlowOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	<-o.release
	return nil, errors.New("slow node unavailable")
}
