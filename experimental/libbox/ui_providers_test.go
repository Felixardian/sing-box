package libbox

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/x/list"
)

type uiProviderStub struct {
	updatedAt  time.Time
	hasSubInfo bool
}

func (s *uiProviderStub) Type() string { return "remote" }
func (s *uiProviderStub) Tag() string  { return "airport" }
type uiProviderNodeStub struct{ adapter.Outbound }

func (n uiProviderNodeStub) Type() string { return "vless" }
func (n uiProviderNodeStub) Tag() string  { return "airport/HK 01" }

func (s *uiProviderStub) Outbounds() []adapter.Outbound {
	return []adapter.Outbound{uiProviderNodeStub{}, nil}
}
func (s *uiProviderStub) Outbound(tag string) (adapter.Outbound, bool) { return nil, false }
func (s *uiProviderStub) UpdatedAt() time.Time                         { return s.updatedAt }
func (s *uiProviderStub) HealthCheck(ctx context.Context) (map[string]uint16, error) {
	return nil, nil
}
func (s *uiProviderStub) RegisterCallback(adapter.ProviderUpdateCallback) *list.Element[adapter.ProviderUpdateCallback] {
	return nil
}
func (s *uiProviderStub) UnregisterCallback(*list.Element[adapter.ProviderUpdateCallback]) {}
func (s *uiProviderStub) Update() error                                                    { return nil }
func (s *uiProviderStub) SubscriptionInfo() (adapter.SubscriptionInfo, bool) {
	return adapter.SubscriptionInfo{Upload: 1, Download: 2, Total: 3, Expire: 4}, s.hasSubInfo
}

func TestUIProviderInfoOf(t *testing.T) {
	updatedAt := time.UnixMilli(1700000000000)
	info := uiProviderInfoOf(&uiProviderStub{updatedAt: updatedAt, hasSubInfo: true})
	if info.Tag != "airport" || info.Type != "remote" || info.NodeCount != 2 {
		t.Fatalf("unexpected info: %+v", info)
	}
	if info.UpdatedAt != updatedAt.UnixMilli() || !info.CanUpdate || !info.HasSubInfo {
		t.Fatalf("unexpected status: %+v", info)
	}
	if len(info.Nodes) != 1 || info.Nodes[0].Tag != "airport/HK 01" || info.Nodes[0].Type != "vless" {
		t.Fatalf("unexpected nodes: %+v", info.Nodes)
	}
	if info.Upload != 1 || info.Download != 2 || info.Total != 3 || info.Expire != 4 {
		t.Fatalf("unexpected subscription info: %+v", info)
	}
	// Without subscription-userinfo data the flag must stay false and the
	// zero values must not be presented as real usage.
	noInfo := uiProviderInfoOf(&uiProviderStub{updatedAt: updatedAt})
	if noInfo.HasSubInfo || noInfo.Upload != 0 || noInfo.Download != 0 || noInfo.Total != 0 || noInfo.Expire != 0 {
		t.Fatalf("unexpected info without subscription data: %+v", noInfo)
	}
}

func TestUIProvidersStopped(t *testing.T) {
	server := &CommandServer{}
	if _, err := server.ListUIProviders(); err == nil {
		t.Fatal("expected error when service is not running")
	}
	if err := server.UpdateUIProvider("airport"); err == nil {
		t.Fatal("expected error when service is not running")
	}
}

const uiProviderTestConfig = `{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "selector", "tag": "国外代理", "outbounds": ["direct"]},
    {"type": "selector", "tag": "wifi代理", "outbounds": ["direct"], "use_all_providers": true},
    {"type": "urltest", "tag": "auto", "outbounds": ["direct"]}
  ],
  "route": {"final": "国外代理"}
}`

const uiProviderTestEntry = `{"type":"remote","tag":"airport","url":"https://example.com/sub","update_interval":"1h","health_check":{"enabled":true,"url":"https://www.gstatic.com/generate_204","interval":"10m"}}`

func TestApplyUIProviderSubscription(t *testing.T) {
	// Default: no group checked, no group is modified.
	content, err := ApplyUIProviderSubscription(uiProviderTestConfig, uiProviderTestEntry, `[]`)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := ListUIConfigProviders(content)
	if err != nil {
		t.Fatal(err)
	}
	if !containsAll(listed, `"tag":"airport"`, `"groups":[]`, `"useAllGroups":["wifi代理"]`) {
		t.Fatalf("unexpected listing: %s", listed)
	}
	// Checking one custom group references only that group.
	content, err = ApplyUIProviderSubscription(content, uiProviderTestEntry, `["国外代理"]`)
	if err != nil {
		t.Fatal(err)
	}
	listed, err = ListUIConfigProviders(content)
	if err != nil {
		t.Fatal(err)
	}
	if !containsAll(listed, `"groups":["国外代理"]`) {
		t.Fatalf("unexpected listing after check: %s", listed)
	}
	// Unchecking removes the reference again.
	content, err = ApplyUIProviderSubscription(content, uiProviderTestEntry, `[]`)
	if err != nil {
		t.Fatal(err)
	}
	listed, err = ListUIConfigProviders(content)
	if err != nil {
		t.Fatal(err)
	}
	if !containsAll(listed, `"groups":[]`) {
		t.Fatalf("unexpected listing after uncheck: %s", listed)
	}
	// Clearing managed optional fields removes them; unmanaged fields stay.
	withOptions := `{"type":"remote","tag":"airport","url":"https://example.com/sub","path":"cache.db","include":"HK","health_check":{"enabled":true}}`
	content, err = ApplyUIProviderSubscription(content, withOptions, `[]`)
	if err != nil {
		t.Fatal(err)
	}
	if !containsAll(content, `"include"`, `"health_check"`, `"path"`) {
		t.Fatalf("options not applied: %s", content)
	}
	content, err = ApplyUIProviderSubscription(content, uiProviderTestEntry, `[]`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(content, `"include"`) {
		t.Fatalf("cleared include survived edit: %s", content)
	}
	if !containsAll(content, `"path"`) {
		t.Fatalf("unmanaged path dropped: %s", content)
	}
	// Removing the subscription drops the entry.
	content, err = RemoveUIProviderSubscription(content, "airport")
	if err != nil {
		t.Fatal(err)
	}
	listed, err = ListUIConfigProviders(content)
	if err != nil {
		t.Fatal(err)
	}
	if !containsAll(listed, `"providers":[]`) {
		t.Fatalf("unexpected listing after remove: %s", listed)
	}
}

func containsAll(content string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(content, part) {
			return false
		}
	}
	return true
}
