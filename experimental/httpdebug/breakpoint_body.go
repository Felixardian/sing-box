package httpdebug

import (
	"io"
	"sync"
)

// heldBody reads a paused message's body ahead of whoever forwards it. A body
// that is slow or too large to edit then pauses as a stream instead of keeping
// its message out of the paused list, and a request whose sender disappears is
// noticed: net/http reports a closed HTTP/1 connection only once the request
// body has been read to its end.
type heldBody struct {
	source io.ReadCloser
	// done closes when reading ahead ends.
	done chan struct{}
	// lost closes when the source failed before its end.
	lost chan struct{}

	mu      sync.Mutex
	cond    *sync.Cond
	stopped bool
	reading bool
	buf     []byte
	err     error
}

func holdBody(source io.ReadCloser, limit int) *heldBody {
	b := &heldBody{source: source, reading: true, done: make(chan struct{}), lost: make(chan struct{})}
	b.cond = sync.NewCond(&b.mu)
	go func() {
		defer func() {
			b.mu.Lock()
			b.reading = false
			b.cond.Broadcast()
			b.mu.Unlock()
			close(b.done)
		}()
		chunk := make([]byte, 32<<10)
		for {
			b.mu.Lock()
			shouldStop := b.stopped || len(b.buf) > limit
			b.mu.Unlock()
			if shouldStop {
				return
			}
			n, err := source.Read(chunk)
			b.mu.Lock()
			if n > 0 {
				b.buf = append(b.buf, chunk[:n]...)
			}
			if err != nil {
				b.err = err
				if err != io.EOF {
					close(b.lost)
				}
				b.cond.Broadcast()
				b.mu.Unlock()
				return
			}
			if n > 0 {
				b.cond.Broadcast()
			}
			b.mu.Unlock()
		}
	}()
	return b
}

// Read replays any buffered bytes immediately and then continues on the source
// once the read-ahead goroutine hands ownership back.
func (b *heldBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	b.stopped = true
	for {
		if len(b.buf) > 0 {
			n := copy(p, b.buf)
			b.buf = b.buf[n:]
			if len(b.buf) == 0 {
				b.buf = nil
			}
			b.mu.Unlock()
			return n, nil
		}
		if b.err != nil {
			err := b.err
			b.mu.Unlock()
			return 0, err
		}
		if !b.reading {
			b.mu.Unlock()
			return b.source.Read(p)
		}
		b.cond.Wait()
	}
}

func (b *heldBody) Close() error {
	b.mu.Lock()
	b.stopped = true
	b.mu.Unlock()
	return b.source.Close()
}
