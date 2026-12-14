package libbox

import (
	"encoding/json"
	"errors"

	"github.com/sagernet/sing-box/adapter"
)

type uiProviderNode struct {
	Tag  string `json:"tag"`
	Type string `json:"type"`
}

type uiProviderInfo struct {
	Tag        string           `json:"tag"`
	Type       string           `json:"type"`
	NodeCount  int              `json:"nodeCount"`
	Nodes      []uiProviderNode `json:"nodes"`
	UpdatedAt  int64  `json:"updatedAt"`
	CanUpdate  bool   `json:"canUpdate"`
	Upload     int64  `json:"upload,omitempty"`
	Download   int64  `json:"download,omitempty"`
	Total      int64  `json:"total,omitempty"`
	Expire     int64  `json:"expire,omitempty"`
	HasSubInfo bool   `json:"hasSubscriptionInfo,omitempty"`
}

type uiProvidersResult struct {
	Providers []uiProviderInfo `json:"providers"`
}

func uiProviderInfoOf(provider adapter.Provider) uiProviderInfo {
	outbounds := provider.Outbounds()
	info := uiProviderInfo{
		Tag:       provider.Tag(),
		Type:      provider.Type(),
		NodeCount: len(outbounds),
		Nodes:     make([]uiProviderNode, 0, len(outbounds)),
	}
	for _, outbound := range outbounds {
		if outbound == nil {
			continue
		}
		info.Nodes = append(info.Nodes, uiProviderNode{Tag: outbound.Tag(), Type: outbound.Type()})
	}
	if updatedAt := provider.UpdatedAt(); !updatedAt.IsZero() {
		info.UpdatedAt = updatedAt.UnixMilli()
	}
	_, info.CanUpdate = provider.(adapter.ProviderUpdater)
	if subscription, ok := provider.(adapter.ProviderSubscriptionInfo); ok {
		// Only claim subscription info when the provider actually received
		// subscription-userinfo data; otherwise the app would render the
		// zero values as real usage.
		if subInfo, hasSubInfo := subscription.SubscriptionInfo(); hasSubInfo {
			info.Upload = subInfo.Upload
			info.Download = subInfo.Download
			info.Total = subInfo.Total
			info.Expire = subInfo.Expire
			info.HasSubInfo = true
		}
	}
	return info
}

// ListUIProviders returns the running core's providers as JSON for the
// providers tab: type, node count, last update and subscription usage.
func (s *CommandServer) ListUIProviders() (string, error) {
	if !uiCaptureLifecycle.TryRLock() {
		return "", errors.New("local service is changing")
	}
	defer uiCaptureLifecycle.RUnlock()
	if s.StartedService == nil {
		return "", errors.New("local service is not running")
	}
	instance := s.Instance()
	if instance == nil || instance.Box() == nil {
		return "", errors.New("local service is not running")
	}
	result := uiProvidersResult{Providers: []uiProviderInfo{}}
	for _, provider := range instance.Box().Provider().Providers() {
		result.Providers = append(result.Providers, uiProviderInfoOf(provider))
	}
	content, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(content), nil
}

// UpdateUIProvider triggers an immediate refresh of one remote provider in
// the running core, equivalent to the Clash API provider update.
func (s *CommandServer) UpdateUIProvider(tag string) error {
	if !uiCaptureLifecycle.TryRLock() {
		return errors.New("local service is changing")
	}
	defer uiCaptureLifecycle.RUnlock()
	if s.StartedService == nil {
		return errors.New("local service is not running")
	}
	instance := s.Instance()
	if instance == nil || instance.Box() == nil {
		return errors.New("local service is not running")
	}
	provider, loaded := instance.Box().Provider().Get(tag)
	if !loaded {
		return errors.New("provider not found: " + tag)
	}
	updater, isUpdater := provider.(adapter.ProviderUpdater)
	if !isUpdater {
		return errors.New("provider does not support manual update: " + tag)
	}
	return updater.Update()
}

// --- Configuration editing -------------------------------------------------
//
// The app stores node subscriptions as kernel provider references: importing
// a subscription writes one providers entry into the profile JSON and adds
// the provider tag to the "providers" list of exactly the groups the user
// checked. These helpers edit the ordered document so unknown fields and key
// order survive, and validate the result with CheckConfig before returning.

func uiProviderGroupType(outboundType string) bool {
	switch outboundType {
	case "selector", "urltest", "loadbalance":
		return true
	}
	return false
}

func uiProviderStringList(value any) []string {
	list, _ := value.([]any)
	result := make([]string, 0, len(list))
	for _, item := range list {
		if text, ok := item.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

func uiProviderAnyList(values []string) []any {
	result := make([]any, len(values))
	for index, value := range values {
		result[index] = value
	}
	return result
}

// Optional provider fields owned by the subscription form. Clearing one in
// the form removes it from the entry instead of keeping the previous value.
var uiProviderManagedKeys = map[string]bool{
	"url": true, "update_interval": true, "health_check": true,
	"include": true, "exclude": true, "user_agent": true,
	"http_client": true, "download_detour": true,
	"override_dialer": true, "override_tls": true,
	"override_anytls": true, "override_endpoint": true,
}

// ApplyUIProviderSubscription upserts one provider entry and rewrites group
// references: groups named in groupsJSON reference the provider, every other
// group stops referencing it. use_all_providers is left untouched.
func ApplyUIProviderSubscription(config string, providerJSON string, groupsJSON string) (string, error) {
	root, err := uiNodeDecodeObject(config)
	if err != nil {
		return "", err
	}
	provider, err := uiNodeDecodeObject(providerJSON)
	if err != nil {
		return "", err
	}
	tag := provider.text("tag")
	if tag == "" || provider.text("type") == "" {
		return "", errors.New("provider type and tag are required")
	}
	var groups []string
	if err := json.Unmarshal([]byte(groupsJSON), &groups); err != nil {
		return "", err
	}
	selected := make(map[string]bool, len(groups))
	for _, group := range groups {
		selected[group] = true
	}
	providers, valid := root.optionalList("providers")
	if !valid {
		return "", errors.New("providers must be a JSON array")
	}
	replaced := false
	for index, item := range providers {
		entry, isObject := item.(*uiNodeObject)
		if isObject && entry.text("tag") == tag {
			// Keep fields the app does not manage (path, initial_path, ...).
			// Managed optional fields absent from the new entry were cleared
			// in the subscription form, so they must not survive the edit.
			for _, key := range entry.keys {
				if provider.get(key) == nil && !uiProviderManagedKeys[key] {
					provider.set(key, entry.get(key))
				}
			}
			providers[index] = provider
			replaced = true
			break
		}
	}
	if !replaced {
		providers = append(providers, provider)
	}
	root.set("providers", providers)
	outbounds, valid := root.optionalList("outbounds")
	if !valid {
		return "", errors.New("outbounds must be a JSON array")
	}
	for _, item := range outbounds {
		group, isObject := item.(*uiNodeObject)
		if !isObject || !uiProviderGroupType(group.text("type")) {
			continue
		}
		refs := uiProviderStringList(group.get("providers"))
		kept := refs[:0]
		for _, ref := range refs {
			if ref != tag {
				kept = append(kept, ref)
			}
		}
		if selected[group.text("tag")] {
			kept = append(kept, tag)
		}
		if len(kept) == 0 {
			group.remove("providers")
		} else {
			group.set("providers", uiProviderAnyList(kept))
		}
	}
	return uiProviderEncodeChecked(root)
}

// RemoveUIProviderSubscription deletes one provider entry and every group
// reference to it.
func RemoveUIProviderSubscription(config string, tag string) (string, error) {
	root, err := uiNodeDecodeObject(config)
	if err != nil {
		return "", err
	}
	providers, valid := root.optionalList("providers")
	if !valid {
		return "", errors.New("providers must be a JSON array")
	}
	kept := providers[:0]
	for _, item := range providers {
		entry, isObject := item.(*uiNodeObject)
		if isObject && entry.text("tag") == tag {
			continue
		}
		kept = append(kept, item)
	}
	if len(kept) == 0 {
		root.remove("providers")
	} else {
		root.set("providers", kept)
	}
	outbounds, valid := root.optionalList("outbounds")
	if !valid {
		return "", errors.New("outbounds must be a JSON array")
	}
	for _, item := range outbounds {
		group, isObject := item.(*uiNodeObject)
		if !isObject || !uiProviderGroupType(group.text("type")) {
			continue
		}
		refs := uiProviderStringList(group.get("providers"))
		remaining := refs[:0]
		for _, ref := range refs {
			if ref != tag {
				remaining = append(remaining, ref)
			}
		}
		if len(remaining) == 0 {
			group.remove("providers")
		} else {
			group.set("providers", uiProviderAnyList(remaining))
		}
	}
	return uiProviderEncodeChecked(root)
}

func uiProviderEncodeChecked(root *uiNodeObject) (string, error) {
	content, err := uiNodeEncode(root, true)
	if err != nil {
		return "", err
	}
	if err := CheckConfig(content); err != nil {
		return "", err
	}
	return content, nil
}

type uiConfigProvider struct {
	Tag                string   `json:"tag"`
	Type               string   `json:"type"`
	URL                string   `json:"url,omitempty"`
	UpdateInterval     string   `json:"updateInterval,omitempty"`
	HealthCheckEnabled bool     `json:"healthCheckEnabled,omitempty"`
	Groups             []string `json:"groups"`
	UseAllGroups       []string `json:"useAllGroups"`
}

type uiConfigGroup struct {
	Tag       string   `json:"tag"`
	Type      string   `json:"type"`
	Providers []string `json:"providers"`
	UseAll    bool     `json:"useAllProviders,omitempty"`
}

type uiConfigProvidersResult struct {
	Providers []uiConfigProvider `json:"providers"`
	Groups    []uiConfigGroup    `json:"groups"`
}

// ListUIConfigProviders reads providers and group references straight from a
// profile JSON document, so the subscription form and the providers tab
// reflect manual edits. It works while the service is stopped.
func ListUIConfigProviders(config string) (string, error) {
	root, err := uiNodeDecodeObject(config)
	if err != nil {
		return "", err
	}
	result := uiConfigProvidersResult{Providers: []uiConfigProvider{}, Groups: []uiConfigGroup{}}
	outbounds, valid := root.optionalList("outbounds")
	if !valid {
		return "", errors.New("outbounds must be a JSON array")
	}
	for _, item := range outbounds {
		group, isObject := item.(*uiNodeObject)
		if !isObject || !uiProviderGroupType(group.text("type")) {
			continue
		}
		result.Groups = append(result.Groups, uiConfigGroup{
			Tag:       group.text("tag"),
			Type:      group.text("type"),
			Providers: uiProviderStringList(group.get("providers")),
			UseAll:    group.get("use_all_providers") == true,
		})
	}
	providers, valid := root.optionalList("providers")
	if !valid {
		return "", errors.New("providers must be a JSON array")
	}
	for _, item := range providers {
		entry, isObject := item.(*uiNodeObject)
		if !isObject {
			continue
		}
		info := uiConfigProvider{
			Tag:            entry.text("tag"),
			Type:           entry.text("type"),
			URL:            entry.text("url"),
			UpdateInterval: entry.text("update_interval"),
			Groups:         []string{},
			UseAllGroups:   []string{},
		}
		if healthCheck := entry.object("health_check"); healthCheck != nil {
			info.HealthCheckEnabled = healthCheck.get("enabled") == true
		}
		for _, group := range result.Groups {
			for _, ref := range group.Providers {
				if ref == info.Tag {
					info.Groups = append(info.Groups, group.Tag)
				}
			}
			if group.UseAll {
				info.UseAllGroups = append(info.UseAllGroups, group.Tag)
			}
		}
		result.Providers = append(result.Providers, info)
	}
	content, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(content), nil
}
