package option

import "github.com/sagernet/sing/common/json/badoption"

// Provider is a B-box subscription source. Cache is committed with the profile,
// so offline startup and backup restore use exactly the last validated nodes.
// Network refresh is owned by the Android profile transaction, not Box.New.
type Provider struct {
	Type           string             `json:"type"`
	Tag            string             `json:"tag"`
	Name           string             `json:"name,omitempty"`
	URL            string             `json:"url"`
	UserAgent      string             `json:"user_agent,omitempty"`
	AutoUpdate     bool               `json:"auto_update,omitempty"`
	UpdateInterval badoption.Duration `json:"update_interval,omitempty"`
	Cache          *ProviderCache     `json:"cache,omitempty"`
}

type ProviderCache struct {
	ETag      string     `json:"etag,omitempty"`
	UpdatedAt int64      `json:"updated_at,omitempty"`
	Outbounds []Outbound `json:"outbounds,omitempty"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	Skipped   int32      `json:"skipped,omitempty"`
	Warnings  string     `json:"warnings,omitempty"`
}
