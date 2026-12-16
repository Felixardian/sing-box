package libbox

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"unicode/utf8"
)

func (t *UIHTTPTask) ProfileGet(link, userAgent string) (*StringBox, error) {
	return uiProfileGet(t.ctx, link, userAgent)
}

func uiProfileGet(ctx context.Context, link, userAgent string) (*StringBox, error) {
	return uiGetText(ctx, link, userAgent, 0)
}

func uiGetText(ctx context.Context, link, userAgent string, limit int64) (*StringBox, error) {
	root, err := url.Parse(link)
	if err != nil || root == nil || root.Hostname() == "" || (root.Scheme != "http" && root.Scheme != "https") {
		return nil, fmt.Errorf("invalid HTTP or HTTPS subscription address")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, root.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", userAgent)
	client := NewHTTPClient().(*httpClient)
	defer client.Close()
	client.ModernTLS()
	client.transport.TLSHandshakeTimeout = 0
	client.client.CheckRedirect = uiRedirectLoop
	response, err := client.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	// A failed request does not need an error body to report the HTTP status.
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", response.Status)
	}
	var reader io.Reader = response.Body
	if limit > 0 {
		reader = io.LimitReader(reader, limit+1)
	}
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if limit > 0 && (int64(len(content)) > limit || !utf8.Valid(content)) {
		return nil, fmt.Errorf("module must be UTF-8 text no larger than %d bytes", limit)
	}
	return wrapString(string(content)), nil
}
