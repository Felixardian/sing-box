package adapter

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/x/list"
)

type Provider interface {
	Type() string
	Tag() string
	Outbounds() []Outbound
	Outbound(tag string) (Outbound, bool)
	UpdatedAt() time.Time
	HealthCheck(ctx context.Context) (map[string]uint16, error)
	RegisterCallback(callback ProviderUpdateCallback) *list.Element[ProviderUpdateCallback]
	UnregisterCallback(element *list.Element[ProviderUpdateCallback])
}

type ProviderUpdater interface {
	Update() error
}

type LocalFileProvider interface {
	WatchPath() string
	ReloadFile()
	ReloadFileIfChanged()
}

// ProviderPostUpdateCallback is an optional provider capability: post
// callbacks run after the regular update callbacks (the groups applying the
// new member list), so observers such as the daemon groups stream always
// read state that already includes the provider update, regardless of
// registration order.
type ProviderPostUpdateCallback interface {
	RegisterPostCallback(callback ProviderUpdateCallback) *list.Element[ProviderUpdateCallback]
	UnregisterPostCallback(element *list.Element[ProviderUpdateCallback])
}

type ProviderSubscriptionInfo interface {
	// SubscriptionInfo returns the subscription usage and whether the
	// provider actually reported any (subscription-userinfo header or
	// equivalent). The boolean is false when no usage data was ever
	// received, so callers must not render the zero values as real usage.
	SubscriptionInfo() (SubscriptionInfo, bool)
}

type ProviderRegistry interface {
	option.ProviderOptionsRegistry
	CreateProvider(ctx context.Context, router Router, logFactory log.Factory, tag string, providerType string, options any) (Provider, error)
}

type ProviderManager interface {
	Lifecycle
	Providers() []Provider
	Get(tag string) (Provider, bool)
	Remove(tag string) error
	Create(ctx context.Context, router Router, logFactory log.Factory, tag string, providerType string, options any) error
}

type SubscriptionInfo struct {
	Upload   int64
	Download int64
	Total    int64
	Expire   int64
}

type ProviderUpdateCallback = func(tag string) error

// ProviderStartNotifier calls each callback once all providers have started,
// or immediately if their initial load has already completed.
type ProviderStartNotifier interface {
	OnProvidersStarted(callback func())
}

// DomainResolverReferenceTracker updates dynamic outbound/endpoint domain
// resolver references when providers add, replace, or remove nodes.
type DomainResolverReferenceTracker interface {
	UpdateDomainResolvers(tag string, isEndpoint bool, options any)
	RemoveDomainResolvers(tag string, isEndpoint bool)
}
