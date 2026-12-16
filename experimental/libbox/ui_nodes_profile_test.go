package libbox

import (
	"slices"
	"strings"
	"testing"
)

func uiNodeTestLocal(t *testing.T, config string, want ...string) {
	t.Helper()
	tags, marked, err := uiNodeLocalTags(config)
	if err != nil || !marked || !slices.Equal(tags, want) {
		t.Errorf("local names %v, marked %v, error %v; want %v", tags, marked, err, want)
	}
}

func TestUINodeConfigAppend(t *testing.T) {
	current := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]},` +
		uiNodeTestNode("Exit", "198.51.100.9") + `],"route":{"final":"proxy"}}`
	nodes := "[" + uiNodeTestVia("Hop", "198.51.100.1", "Exit") + "," + uiNodeTestNode("Exit", "198.51.100.2") + "]"
	update, err := AddUIConfigNodes(current, nodes, false)
	if err != nil {
		t.Fatal(err)
	}
	root := uiNodeTestObject(t, update.Config)
	if update.Added != 2 || update.Skipped != 0 || uiNodeTestTags(root.list("outbounds")) != "direct,proxy,Exit,Hop,Exit 2" ||
		uiNodeTestFind(root.list("outbounds"), "Hop").text("detour") != "Exit 2" || uiNodeTestMembers(root, "proxy") != "direct,Hop,Exit 2" {
		t.Errorf("append returned %+v", update)
	}
	uiNodeTestLocal(t, update.Config, "Hop", "Exit 2")
	if err := CheckConfig(update.Config); err != nil {
		t.Errorf("appended configuration: %v", err)
	}
	repeated, err := AddUIConfigNodes(update.Config, nodes, false)
	if err != nil {
		t.Fatal(err)
	}
	if repeated.Added != 0 || repeated.Skipped != 2 || repeated.Config != update.Config {
		t.Errorf("repeated import changed the configuration: %+v", repeated)
	}
	parsed, err := ParseUINodes(uiNodeTestList)
	if err != nil {
		t.Fatal(err)
	}
	update, err = AddUIConfigNodes(`{}`, parsed.Value, false)
	if err != nil || update.Added != 3 || update.Skipped != 0 {
		t.Errorf("parsed result append: %+v, %v", update, err)
	}
}

func TestUINodeConfigAppendRefusals(t *testing.T) {
	const secret = `"password":"SECRETSECRET"`
	for _, item := range []struct{ name, node, reason string }{
		{"no name", `{"type":"shadowsocks","server":"198.51.100.1","server_port":8388,"method":"aes-256-gcm",` + secret + `}`, "a node needs a name"},
		{"group", `{"type":"selector","tag":"Group","outbounds":["a"]}`, "Group: selector is not a proxy node type"},
		{"direct", `{"type":"direct","tag":"Direct"}`, "Direct: direct is not a proxy node type"},
		{"unknown type", `{"type":"nonesuch","tag":"Odd",` + secret + `}`, "Odd: nonesuch is not a proxy node type"},
		{"unknown option", `{"type":"shadowsocks","tag":"Option","server":"198.51.100.1","server_port":8388,"method":"aes-256-gcm","nonesuch":true,` + secret + `}`, "Option: "},
		{"unknown cipher", `{"type":"shadowsocks","tag":"Cipher","server":"198.51.100.1","server_port":8388,"method":"nonesuch",` + secret + `}`, "Cipher: "},
	} {
		_, err := AddUIConfigNodes(`{}`, "["+uiNodeTestNode("Fine", "198.51.100.1")+","+item.node+"]", false)
		exact := !strings.HasSuffix(item.reason, ": ")
		if err == nil {
			t.Errorf("%s: the node was accepted", item.name)
		} else if reason := err.Error(); exact && reason != item.reason ||
			!exact && (!strings.HasPrefix(reason, item.reason) || reason == item.reason) ||
			strings.Contains(reason, "SECRET") || strings.Contains(reason, "node-") {
			t.Errorf("%s: refused with %q, want %q", item.name, reason, item.reason)
		}
	}
	_, err := AddUIConfigNodes(`{"outbounds":{}}`, `[]`, false)
	uiNodeTestFails(t, "non-list outbounds", err, "outbounds must be a JSON array")
}

func TestUINodeConfigAppendEndpoint(t *testing.T) {
	parsed := uiNodeTestParse(t, uiNodeTestWireGuard(""))
	if len(parsed.list("nodes")) == 0 {
		t.Skip("this core build does not include WireGuard")
	}
	update, err := AddUIConfigNodes(`{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["direct"]},{"type":"direct","tag":"direct"}]}`, uiNodeTestText(parsed), false)
	if err != nil {
		t.Fatal(err)
	}
	root := uiNodeTestObject(t, update.Config)
	if len(root.list("endpoints")) != 1 || len(root.list("outbounds")) != 2 || uiNodeTestMembers(root, "proxy") != "direct,wg.example.com:51820" {
		t.Errorf("WireGuard was appended to %s", update.Config)
	}
}

func TestUINodeConfigLocalEditing(t *testing.T) {
	update, err := AddUIConfigNodes(`{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["direct"]},{"type":"direct","tag":"direct"}]}`, "["+uiNodeTestNode("Local", "198.51.100.1")+"]", false)
	if err != nil {
		t.Fatal(err)
	}
	renamed, err := SetUIConfigNode(update.Config, "Local", uiNodeTestNode("Renamed", "198.51.100.2"))
	config := uiNodeTestValue(t, "rename local node", renamed, err)
	uiNodeTestLocal(t, config, "Renamed")
	if group := uiNodeTestMembers(uiNodeTestObject(t, config), "proxy"); group != "direct,Renamed" {
		t.Errorf("rename left group %s", group)
	}
	// Platform JSON edits strip comments; saving recovers only surviving names.
	raw := uiNodeTestText(uiNodeTestObject(t, config))
	preserved, err := PreserveUIConfigNodes(config, raw)
	config = uiNodeTestValue(t, "platform JSON edit", preserved, err)
	uiNodeTestLocal(t, config, "Renamed")
	formatted, err := FormatConfig(config)
	config = uiNodeTestValue(t, "format local node", formatted, err)
	uiNodeTestLocal(t, config, "Renamed")
	removed, err := RemoveUIConfigNodes(config, `["Renamed"]`, false)
	config = uiNodeTestValue(t, "remove local node", removed, err)
	uiNodeTestLocal(t, config)
}

func TestUINodeConfigWriterKeepsValues(t *testing.T) {
	config := `{"outbounds":[],"future":{"integer":12345678901234567890123,"text":"<node>"}}`
	update, err := AddUIConfigNodes(config, "["+uiNodeTestNode("Local", "198.51.100.1")+"]", false)
	if err != nil {
		t.Fatal(err)
	}
	root := uiNodeTestObject(t, update.Config)
	if got := uiNodeTestText(root.object("future")); got != `{"integer":12345678901234567890123,"text":"<node>"}` ||
		strings.Join(root.keys, ",") != "outbounds,future" {
		t.Errorf("append changed unrelated fields: %s", update.Config)
	}
}
