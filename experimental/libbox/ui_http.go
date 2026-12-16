package libbox

import (
	"context"
	"fmt"
	"net/http"
)

// UIHTTPTask gives the Android coroutine an explicit cancellation handle. Reads
// have no device-independent byte or time ceiling; closing the task stops both
// response headers and body reads through the request context.
type UIHTTPTask struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func NewUIHTTPTask() *UIHTTPTask {
	ctx, cancel := context.WithCancel(context.Background())
	return &UIHTTPTask{ctx: ctx, cancel: cancel}
}

func (t *UIHTTPTask) Close() { t.cancel() }

func uiRedirectLoop(next *http.Request, via []*http.Request) error {
	for _, previous := range via {
		if next.Method == previous.Method && next.URL.String() == previous.URL.String() {
			return fmt.Errorf("HTTP redirect loop")
		}
	}
	return nil
}
