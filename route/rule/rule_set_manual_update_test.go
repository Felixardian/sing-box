package rule

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service/filemanager"
)

func manualUpdateTestSet(t *testing.T, url string) *RemoteRuleSet {
	t.Helper()
	ctx, cancel := context.WithCancel(filemanager.WithDefault(context.Background(), "", t.TempDir(), os.Getuid(), os.Getgid()))
	s := &RemoteRuleSet{ctx: ctx, cancel: cancel, logger: logger.NOP(), tag: "remote", url: url,
		httpClient: &http.Client{}, options: option.RuleSet{Format: C.RuleSetFormatSource}, updateInterval: time.Hour}
	s.IncRef()
	if err := s.loadBytes([]byte(`{"version":4,"rules":[{"domain":["old.test"]}]}`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestBboxRuleSetManualAndAutomaticUpdatesSerializeAndQueuedCancellationDoesNotFetch(t *testing.T) {
	entered, release := make(chan struct{}, 2), make(chan struct{})
	var count atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		entered <- struct{}{}
		select {
		case <-release:
			w.Write([]byte(`{"version":4,"rules":[{"domain":["new.test"]}]}`))
		case <-r.Context().Done():
		}
	}))
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() { unblock(); origin.Close() }()
	s := manualUpdateTestSet(t, origin.URL)
	manual := make(chan error, 1)
	go func() { manual <- s.Update(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("manual request never started")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Update(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("a canceled queued request was not rejected", err)
	}
	automatic := make(chan struct{})
	automaticStarted := make(chan struct{})
	go func() { close(automaticStarted); s.updateOnce(); close(automatic) }()
	<-automaticStarted
	// The second update cannot enter HTTP while the first holds the fetch gate.
	select {
	case <-entered:
		t.Fatal("concurrent updates reached the same HTTP client")
	case <-time.After(100 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-manual:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("manual update did not finish")
	}
	select {
	case <-automatic:
	case <-time.After(3 * time.Second):
		t.Fatal("automatic update did not finish after the manual request")
	}
	if count.Load() != 2 || !s.Match(&adapter.InboundContext{Domain: "new.test"}) {
		t.Fatal("a queued cancellation fetched or the successful rules were lost")
	}
}

type manualUpdateFailingCache struct{ adapter.CacheFile }

func (*manualUpdateFailingCache) SaveRuleSet(string, *adapter.SavedBinary) error {
	return errors.New("disk full")
}

func TestBboxRuleSetCacheFailureRetainsLiveRulesETagAndTime(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"new"`)
		w.Write([]byte(`{"version":4,"rules":[{"domain":["new.test"]}]}`))
	}))
	defer origin.Close()
	s := manualUpdateTestSet(t, origin.URL)
	s.cacheFile = &manualUpdateFailingCache{}
	s.lastEtag = `"old"`
	s.lastUpdated = time.Unix(123, 0)
	var callbacks atomic.Int32
	s.RegisterCallback(func(adapter.RuleSet) { callbacks.Add(1) })
	if err := s.Update(context.Background()); err == nil || err.Error() != "disk full" {
		t.Fatal("cache failure reported success", err)
	}
	if !s.Match(&adapter.InboundContext{Domain: "old.test"}) || s.Match(&adapter.InboundContext{Domain: "new.test"}) ||
		s.lastEtag != `"old"` || !s.lastUpdated.Equal(time.Unix(123, 0)) || callbacks.Load() != 0 {
		t.Fatal("cache failure published an uncommitted rule set")
	}
}
