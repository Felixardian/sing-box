package libbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUIHTTPTaskCloseCancelsResponseHeadersAndBodies(t *testing.T) {
	for _, headers := range []bool{false, true} {
		for _, profile := range []bool{true} {
			started := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if headers {
					w.(http.Flusher).Flush()
				}
				close(started)
				<-r.Context().Done()
			}))
			task := NewUIHTTPTask()
			finished := make(chan error, 1)
			go func() {
				var err error
				_ = profile
				_, err = task.ProfileGet(server.URL, "SFA test")
				finished <- err
			}()
			<-started
			task.Close()
			select {
			case err := <-finished:
				if !errors.Is(err, context.Canceled) {
					t.Error("task did not propagate cancellation", err)
				}
			case <-time.After(3 * time.Second):
				t.Error("closed task retained a blocked download")
			}
			server.Close()
		}
	}
}
