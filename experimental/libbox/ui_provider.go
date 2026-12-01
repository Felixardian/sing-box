package libbox

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// UIProviderResponse keeps HTTP validators separate from content. A 304 never
// supplies replacement nodes, and callers only persist ETag after validation.
type UIProviderResponse struct {
	Content     string
	ETag        string
	NotModified bool
}

func (t *UIHTTPTask) ProviderGet(link, userAgent, etag string) (*UIProviderResponse, error) {
	return uiProviderGet(t.ctx, link, userAgent, etag)
}

func uiProviderGet(ctx context.Context, link, userAgent, etag string) (*UIProviderResponse, error) {
	root, err := url.Parse(link)
	if err != nil || root == nil || root.Hostname() == "" || (root.Scheme != "http" && root.Scheme != "https") {
		return nil, E.New("invalid HTTP or HTTPS subscription address")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, root.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", userAgent)
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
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
	if response.StatusCode == http.StatusNotModified {
		if etag == "" {
			return nil, E.New("HTTP 304 without a cached provider validator")
		}
		next := response.Header.Get("ETag")
		if next == "" {
			next = etag
		}
		return &UIProviderResponse{ETag: next, NotModified: true}, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", response.Status)
	}
	content, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	return &UIProviderResponse{Content: string(content), ETag: response.Header.Get("ETag")}, nil
}

// ApplyUIProvider updates the source cache without flattening it into the
// user's outbounds. Cached nodes get a provider namespace only at runtime.
func ApplyUIProvider(config, tag, incoming, etag string, notModified bool, updatedAt int64) (*UISubscriptionNodeUpdate, error) {
	root, err := uiNodeDecodeObject(config)
	if err != nil {
		return nil, err
	}
	var provider *uiNodeObject
	for _, item := range root.list("providers") {
		p, _ := item.(*uiNodeObject)
		if p.text("tag") == tag {
			provider = p
			break
		}
	}
	if provider == nil {
		return nil, E.New("provider no longer exists")
	}
	cache := provider.object("cache")
	if notModified {
		if cache == nil || cache.text("etag") == "" || len(cache.list("outbounds"))+len(cache.list("endpoints")) == 0 {
			return nil, E.New("provider has no usable cache for HTTP 304")
		}
		cache.set("etag", etag)
		cache.set("updated_at", uiNodeNumber(fmt.Sprint(updatedAt)))
	} else {
		// Reuse the strict node-only importer, including capability reports and
		// isolated detour validation. Provider nodes cannot bind discarded groups.
		parsed, parseErr := uiApplySubscriptionNodes(`{}`, incoming, nil, false, false)
		if parseErr != nil {
			return nil, parseErr
		}
		cache, err = uiNodeDecodeObject(parsed.Config)
		if err != nil {
			return nil, err
		}
		cache.set("etag", etag)
		cache.set("updated_at", uiNodeNumber(fmt.Sprint(updatedAt)))
		cache.set("skipped", uiNodeNumber(fmt.Sprint(parsed.Skipped)))
		cache.set("warnings", parsed.Warnings)
		provider.set("cache", cache)
	}
	local, marked, err := uiNodeLocalTags(config)
	if err != nil {
		return nil, err
	}
	content, err := uiNodeEncodeConfig(root, local, marked)
	if err != nil {
		return nil, err
	}
	if err = CheckConfig(content); err != nil {
		return nil, err
	}
	tags := make([]any, 0)
	for _, key := range []string{"outbounds", "endpoints"} {
		for _, item := range cache.list(key) {
			node, _ := item.(*uiNodeObject)
			tags = append(tags, tag+"/"+node.text("tag"))
		}
	}
	names, err := uiNodeEncode(tags, false)
	if err != nil {
		return nil, err
	}
	warnings := cache.text("warnings")
	if warnings == "" {
		warnings = "[]"
	}
	var skipped int32
	if n, ok := cache.get("skipped").(uiNodeNumber); ok {
		_, _ = fmt.Sscan(string(n), &skipped)
	}
	return &UISubscriptionNodeUpdate{Config: content, Tags: names, Added: int32(len(tags)), Skipped: skipped, Warnings: warnings}, nil
}

// expandUIProviders is deliberately offline. Startup, complete validation and
// stopped group projection all consume the same committed cache.
func expandUIProviders(ctx context.Context, config string) (string, error) {
	options, err := parseConfig(ctx, config)
	if err != nil {
		return "", err
	}
	if len(options.Providers) == 0 {
		// A removed/unknown provider must never silently disappear from a group.
		for _, outbound := range options.Outbounds {
			switch group := outbound.Options.(type) {
			case *option.SelectorOutboundOptions:
				if len(group.Use) > 0 {
					return "", E.New("group refers to an unknown provider")
				}
			case *option.URLTestOutboundOptions:
				if len(group.Use) > 0 {
					return "", E.New("group refers to an unknown provider")
				}
			}
		}
		return config, nil
	}
	root, err := uiNodeDecodeObject(config)
	if err != nil {
		return "", err
	}
	seen := make(map[string]bool)
	members := make(map[string][]string)
	for _, item := range root.list("providers") {
		p, _ := item.(*uiNodeObject)
		tag := p.text("tag")
		if tag == "" || seen[tag] {
			return "", E.New("missing or duplicate provider tag")
		}
		seen[tag] = true
		if p.text("type") != "remote" {
			return "", E.New("unsupported provider type: ", p.text("type"))
		}
		address, e := url.Parse(p.text("url"))
		if e != nil || address.Hostname() == "" || (address.Scheme != "http" && address.Scheme != "https") {
			return "", E.New("invalid provider URL")
		}
		// Validate interval/headers even for a cache-less source.
		for _, source := range options.Providers {
			if source.Tag == tag && source.AutoUpdate && time.Duration(source.UpdateInterval) < 15*time.Minute {
				return "", E.New("provider update interval must be at least 15 minutes")
			}
		}
		if strings.ContainsAny(p.text("user_agent"), "\r\n\x00") {
			return "", E.New("invalid provider User-Agent")
		}
		cache := p.object("cache")
		members[tag] = nil
		names := make(map[string]string)
		for _, key := range []string{"outbounds", "endpoints"} {
			for _, entry := range cache.list(key) {
				node, _ := entry.(*uiNodeObject)
				name := node.text("tag")
				proxy, _ := uiNodeKind(ctx, node.text("type"))
				if !proxy || name == "" || names[name] != "" {
					return "", E.New("invalid provider cached node")
				}
				names[name] = tag + "/" + name
			}
		}
		for _, key := range []string{"outbounds", "endpoints"} {
			for _, entry := range cache.list(key) {
				node, _ := entry.(*uiNodeObject)
				name := node.text("tag")
				for _, reference := range uiNodeReferences(uiNodeOf("outbounds", []any{node})) {
					replacement := names[reference.tag]
					if replacement == "" {
						return "", E.New("provider node refers outside its source: ", reference.tag)
					}
					if reference.index < 0 {
						reference.holder.set(reference.key, replacement)
					} else {
						reference.holder.list(reference.key)[reference.index] = replacement
					}
				}
				node.set("tag", names[name])
				if _, index := uiNodeFind(root, names[name]); index >= 0 {
					return "", E.New("provider node name collides with configuration: ", names[name])
				}
				root.set(key, append(root.list(key), node))
				members[tag] = append(members[tag], names[name])
			}
		}
	}
	for _, item := range root.list("outbounds") {
		group, _ := item.(*uiNodeObject)
		if !uiNodeIsGroup(group) {
			continue
		}
		use, valid := group.optionalList("use")
		if !valid {
			return "", E.New("provider use must be a list")
		}
		tags := slices.Clone(group.list("outbounds"))
		for _, entry := range use {
			name, valid := entry.(string)
			if !valid || !seen[name] {
				return "", E.New("unknown provider in group ", group.text("tag"))
			}
			for _, member := range members[name] {
				if uiNodeGroupMember(root, member) && !slices.Contains(tags, any(member)) {
					tags = append(tags, member)
				}
			}
		}
		if len(tags) == 0 {
			return "", E.New("provider group has no cached or local members: ", group.text("tag"))
		}
		group.set("outbounds", tags)
		group.remove("use")
	}
	root.remove("providers")
	return uiNodeEncode(root, true)
}

// GetUIProviderConfig is the offline projection used by Android node metadata.
func GetUIProviderConfig(config string) (*StringBox, error) {
	expanded, err := expandUIProviders(baseContext(nil), config)
	if err != nil {
		return nil, err
	}
	return wrapString(expanded), nil
}
