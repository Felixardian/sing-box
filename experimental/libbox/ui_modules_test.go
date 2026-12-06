package libbox

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func nativeModuleTestJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func nativeModuleTestSource(t *testing.T, id string, contributions moduleObject) option.ModuleOptions {
	t.Helper()
	contributions["format"], contributions["version"] = "b-box-module", 1
	return option.ModuleOptions{ID: id, Enabled: true, Content: nativeModuleTestJSON(t, contributions)}
}

func TestUINativeModuleLifecycle(t *testing.T) {
	module := nativeModuleTestSource(t, "native", moduleObject{
		"name": "Native example", "description": "Uses existing profile capabilities",
		"dns":          moduleObject{"rules": []any{moduleObject{"domain": "native.test", "action": "predefined", "answer": "native.test. 60 IN A 192.0.2.1"}}},
		"route":        moduleObject{"rules": []any{moduleObject{"domain": "native.test", "outbound": "local"}}},
		"mitm":         moduleObject{"hosts": []string{"native.test"}},
		"http_rewrite": moduleObject{"url_rewrite": []any{moduleObject{"pattern": "^https://native.test/", "action": "reject"}}},
		"scripts":      moduleObject{"generic": []any{moduleObject{"name": "helper", "source": "$done();"}}},
	})
	profile := nativeModuleTestJSON(t, moduleObject{
		"outbounds": []any{moduleObject{"type": "direct", "tag": "local"}},
		"route":     moduleObject{"rules": []any{moduleObject{"domain": "base.test", "action": "reject"}}},
		"experimental": moduleObject{
			"modules":      []option.ModuleOptions{module},
			"mitm":         moduleObject{"hosts": []string{"base.test"}},
			"scripts":      moduleObject{"generic": []any{moduleObject{"name": "base", "source": "$done();"}}},
			"http_rewrite": moduleObject{"max_body_bytes": int64(9007199254740993)},
		},
	})
	if err := CheckConfig(profile); err != nil {
		t.Fatal(err)
	}
	formatted, err := FormatConfig(profile)
	if err != nil || !strings.Contains(formatted.Value, `"modules"`) {
		t.Fatal(formatted, err)
	}
	stored, err := parseConfig(baseContext(nil), formatted.Value)
	if err != nil || len(stored.Route.Rules) != 1 || stored.Experimental.Modules[0].Content != module.Content {
		t.Fatal(formatted, err)
	}
	expanded, err := effectiveModuleConfig(baseContext(nil), formatted.Value)
	if err != nil {
		t.Fatal(err)
	}
	options, err := parseConfig(baseContext(nil), expanded)
	if err != nil {
		t.Fatal(err)
	}
	if len(options.Route.Rules) != 2 || len(options.Outbounds) != 1 || options.Route.Rules[0].DefaultOptions.RouteOptions.Outbound != "local" || len(options.DNS.Rules) != 1 {
		t.Fatal(expanded)
	}
	if options.Experimental.Scripts.Enabled || options.Experimental.HTTPRewrite.Enabled || options.Experimental.MITM.Enabled || options.Experimental.HTTPRewrite.MaxBodyBytes != 9007199254740993 {
		t.Fatal(expanded)
	}
	if !slices.Equal(options.Experimental.MITM.Hosts, []string{"native.test", "base.test"}) || len(options.Experimental.Scripts.Generic) != 2 || options.Experimental.Scripts.Generic[0].Name != "base" {
		t.Fatal(expanded)
	}
	again, err := effectiveModuleConfig(baseContext(nil), expanded)
	if err != nil || expanded != again {
		t.Fatal("expansion was not idempotent", err)
	}
	parsed := readModule(module)
	if !parsed.Supported || parsed.Error != "" || !parsed.HasScripts || parsed.Name != "Native example" || len(parsed.Lines["dns rules"]) != 1 || len(parsed.Lines["rule"]) != 1 {
		t.Fatal(parsed)
	}
}

func TestUINativeModulePanelsAndTaskIndices(t *testing.T) {
	module := nativeModuleTestSource(t, "panels", moduleObject{
		"scripts": moduleObject{"generic": []any{
			moduleObject{"name": "off", "source": "$done();", "disabled": true},
			moduleObject{"name": "helper", "source": "$done();"},
		}},
		"panels": []any{
			moduleObject{"name": "Static", "title": "Title, text", "content": "One\nTwo", "style": "info"},
			moduleObject{"name": "Dynamic", "script": "helper", "update_interval": 60},
			moduleObject{"name": "Disabled", "script": "off", "update_interval": 60},
		},
	})
	prior := nativeModuleTestSource(t, "prior", moduleObject{"scripts": moduleObject{"generic": []any{moduleObject{"name": "prior", "source": "$done();"}}}})
	disabled := prior
	disabled.ID, disabled.Enabled = "disabled", false
	base := moduleObject{"generic": []any{moduleObject{"name": "base", "source": "$done();"}, moduleObject{"name": "base-off", "source": "$done();", "disabled": true}}}
	profile := func(target option.ModuleOptions) string {
		return nativeModuleTestJSON(t, moduleObject{"experimental": moduleObject{"scripts": base, "modules": []option.ModuleOptions{prior, disabled, target}}})
	}
	details, err := DescribeProfileModule(profile(module), module.ID)
	var parsed moduleDescription
	if err != nil || json.Unmarshal([]byte(details), &parsed) != nil || len(parsed.Panels) != 3 || parsed.Panels[0].Index != -1 || parsed.Panels[1].Index != 4 || parsed.Panels[1].UpdateInterval != 60 {
		t.Fatal(details, err)
	}
	if parsed.Lines["script"][0].Index != 3 || parsed.Lines["script"][1].Index != 4 || !parsed.Lines["script"][0].Disabled || parsed.Lines["script"][1].Disabled || !parsed.Panels[2].Disabled || parsed.Panels[2].Index != 3 || parsed.Panels[1].Disabled {
		t.Fatal(details)
	}
	list, err := DescribeProfileModulePanels(profile(module))
	var panels []modulePanel
	if err != nil || json.Unmarshal([]byte(list), &panels) != nil || len(panels) != 3 || panels[1].Index != 4 || panels[1].ModuleID != module.ID || panels[1].Disabled || !panels[2].Disabled || panels[2].Index != 3 {
		t.Fatal(list, err)
	}
	module.Enabled = false
	details, err = DescribeProfileModule(profile(module), module.ID)
	if err != nil || json.Unmarshal([]byte(details), &parsed) != nil || parsed.Panels[1].Index != 4 {
		t.Fatal(details, err)
	}
	list, err = DescribeProfileModulePanels(profile(module))
	if err != nil || list != "[]" {
		t.Fatal(list, err)
	}
}

func TestUINativeModuleResourcesAreIsolated(t *testing.T) {
	module := func(id, value string) option.ModuleOptions {
		return nativeModuleTestSource(t, id, moduleObject{
			"scripts": moduleObject{
				"resources": moduleObject{"payload": moduleObject{"data_type": "text", "data": "$done();"}},
				"generic":   []any{moduleObject{"name": "helper", "resource": "payload"}},
			},
			"http_rewrite": moduleObject{
				"resources": moduleObject{"payload": moduleObject{"data_type": "text", "data": value}},
				"map_local": []any{moduleObject{"pattern": "^https://" + id + ".test/", "resource": "payload"}},
			},
		})
	}
	profile := nativeModuleTestJSON(t, moduleObject{"experimental": moduleObject{
		"modules":      []option.ModuleOptions{module("one", "first"), module("two", "second")},
		"scripts":      moduleObject{"resources": moduleObject{"payload": moduleObject{"data": "$done();"}}, "generic": []any{moduleObject{"name": "base", "resource": "payload"}}},
		"http_rewrite": moduleObject{"resources": moduleObject{"payload": moduleObject{"data": "base"}}, "map_local": []any{moduleObject{"pattern": "^https://base.test/", "resource": "payload"}}},
	}})
	expanded, err := effectiveModuleConfig(baseContext(nil), profile)
	if err != nil {
		t.Fatal(err)
	}
	options, err := parseConfig(baseContext(nil), expanded)
	if err != nil {
		t.Fatal(err)
	}
	scripts, rewrite := options.Experimental.Scripts, options.Experimental.HTTPRewrite
	if len(scripts.Resources) != 3 || len(rewrite.Resources) != 3 || scripts.Generic[0].Resource != "payload" || scripts.Generic[1].Resource == scripts.Generic[2].Resource || scripts.Generic[1].Resource == rewrite.MapLocal[0].Resource {
		t.Fatal(expanded)
	}
	if rewrite.Resources[rewrite.MapLocal[0].Resource].Data != "first" || rewrite.Resources[rewrite.MapLocal[1].Resource].Data != "second" || rewrite.MapLocal[2].Resource != "payload" {
		t.Fatal(expanded)
	}
}

func TestUINativeModuleAttachmentsAndRemotePaths(t *testing.T) {
	source := nativeModuleTestSource(t, "attachments", moduleObject{
		"scripts": moduleObject{"generic": []any{moduleObject{"name": "helper", "script_path": "helper.js", "script_update_interval": 60}}},
		"http_rewrite": moduleObject{
			"resources": moduleObject{"asset": moduleObject{"data_type": "file", "data": "asset.bin", "update_interval": 60}},
			"map_local": []any{moduleObject{"pattern": "^https://one.test/", "data_type": "file", "data": "asset.bin"}, moduleObject{"pattern": "^https://two.test/", "resource": "asset"}},
		},
	})
	source.Attachments = map[string]string{"helper.js": base64.StdEncoding.EncodeToString([]byte("$done();")), "asset.bin": base64.StdEncoding.EncodeToString([]byte{0, 255, 128})}
	parsed := readModule(source)
	if parsed.Error != "" || parsed.values["scripts.generic"][0].(moduleObject)["source"] != "$done();" || parsed.values["http_rewrite.map_local"][0].(moduleObject)["data_type"] != "base64" {
		t.Fatal(parsed)
	}
	source.URL, source.Attachments = "https://example.test/modules/example.bbmd", nil
	parsed = readModule(source)
	if parsed.Error != "" || parsed.values["scripts.generic"][0].(moduleObject)["script_path"] != "https://example.test/modules/helper.js" || parsed.values["http_rewrite.map_local"][0].(moduleObject)["data"] != "https://example.test/modules/asset.bin" {
		t.Fatal(parsed)
	}
	source.URL = ""
	if parsed := readModule(source); parsed.Error == "" || len(parsed.values) != 0 {
		t.Fatal("local module read arbitrary profile file", parsed)
	}
	for _, name := range []string{"../helper.js", "/helper.js", "file:///helper.js"} {
		source.Attachments = map[string]string{name: base64.StdEncoding.EncodeToString([]byte("$done();"))}
		if _, _, err := moduleResource(source, name); err == nil {
			t.Fatal("unsafe attachment path accepted", name)
		}
	}
}

func TestUINativeModuleRejectsWholeInvalidContribution(t *testing.T) {
	for _, extra := range []string{
		`"version":2`, `"arguments":{"site":"native.test"}`, `"unknown":true`,
		`"mitm":{"enabled":true,"hosts":["native.test"]}`, `"mitm":{"hosts":["native.test","broken.test/path"]}`,
		`"dns":{"final":"override"}`, `"dns":{"rules":["DOMAIN,native.test,REJECT"]}`, `"dns":{"servers":[{"type":"imaginary","tag":"dns"}]}`,
		`"route":{"rules":[{"domain":"native.test","action":"unknown"}]}`, `"route":{"rule_set":[{"type":"local","tag":"set","path":"private.json"}]}`,
		`"http_rewrite":{"enabled":true}`, `"http_rewrite":{"url_rewrite":["^https://native.test/ - reject"]}`, `"http_rewrite":{"map_local":[{"pattern":"native","resource":"absent"}]}`,
		`"scripts":{"generic":[{"name":"off","disabled":true,"source":"$done();","timeout_ms":-2}]}`,
		`"scripts":{"generic":[{"name":"helper","script_path":"helper.js","source":"$done();"}]}`,
		`"scripts":{"generic":[{"name":"helper","script_path":"helper.js","script_update_interval":-1}]}`,
		`"panels":[{"name":"Panel","title":"x","icon":"network"}]`, `"panels":[{"name":"Panel","script":"absent"}]`,
		`"panels":[{"name":"Panel","title":"x","update_interval":60}]`, `"panels":[{"name":"Panel","title":"x","style":"unsupported"}]`,
	} {
		t.Run(extra, func(t *testing.T) {
			version := `"version":1,`
			if strings.HasPrefix(extra, `"version"`) {
				version = ""
			}
			source := option.ModuleOptions{ID: "invalid", Enabled: true, Content: `{"format":"b-box-module",` + version + `"name":"Invalid",` + extra + `}`, Attachments: map[string]string{"helper.js": "JGRvbmUoKTs="}}
			parsed := readModule(source)
			if !parsed.Supported || parsed.Error == "" || parsed.HasScripts || len(parsed.Lines) != 0 || len(parsed.values) != 0 {
				t.Fatal("invalid module was partially admitted", parsed)
			}
			profile := nativeModuleTestJSON(t, moduleObject{"experimental": moduleObject{"modules": []option.ModuleOptions{source}}})
			if _, err := effectiveModuleConfig(baseContext(nil), profile); err == nil {
				t.Fatal("enabled invalid module admitted", profile)
			}
			source.Enabled = false
			profile = nativeModuleTestJSON(t, moduleObject{"experimental": moduleObject{"modules": []option.ModuleOptions{source}}})
			if _, err := effectiveModuleConfig(baseContext(nil), profile); err != nil {
				t.Fatal("disabled invalid module prevented recovery", err)
			}
		})
	}
}

func TestUINativeModuleStrictJSON(t *testing.T) {
	for _, content := range []string{
		`{"format":"b-box-module","version":1,"version":1}`,
		`{"format":"b-box-module","version":1} {}`,
		`{"format":"b-box-module","version":1,/* comment */"name":"x"}`,
		`{"format":"b-box-module","version":1,"scripts":null}`,
		`{"format":"b-box-module","version":1,"route":{"rules":null}}`,
		`{"format":"b-box-module","version":1.0}`,
	} {
		parsed := readModule(option.ModuleOptions{Content: content})
		if parsed.Error == "" || len(parsed.Lines) != 0 {
			t.Fatal(content, parsed)
		}
	}
}

func TestUINativeModuleRejectsUnsupportedContentAndArguments(t *testing.T) {
	for _, content := range []string{"[Rule]\nDOMAIN,example.test,DIRECT", "#!name=Old\n[MITM]\nhostname = *", `{"format":"other-module","version":1}`, `[]`} {
		source := option.ModuleOptions{ID: "unsupported", Enabled: true, Content: content}
		parsed := readModule(source)
		if parsed.Error == "" || parsed.HasScripts || len(parsed.Lines) != 0 || len(parsed.Panels) != 0 {
			t.Fatal("unsupported module admitted", parsed)
		}
		profile := nativeModuleTestJSON(t, moduleObject{"experimental": moduleObject{"modules": []option.ModuleOptions{source}}})
		if err := CheckConfig(profile); err == nil {
			t.Fatal("unsupported module enabled", content)
		}
		if _, err := DescribeProfileModulePanels(profile); err == nil {
			t.Fatal("unsupported module panels admitted", content)
		}
	}
	storage := `{"id":"arguments","content":"{}","arguments":{"site":"example.test"}}`
	if _, err := DescribeModule(storage); err == nil {
		t.Fatal("obsolete storage arguments accepted")
	}
	profile := `{"experimental":{"modules":[` + storage + `]}}`
	if err := CheckConfig(profile); err == nil {
		t.Fatal("obsolete profile arguments accepted")
	}
	if _, err := FormatConfig(profile); err == nil {
		t.Fatal("obsolete profile arguments formatted")
	}
}

func TestUINativeModuleNeverCreatesImplicitDirectOutbound(t *testing.T) {
	source := nativeModuleTestSource(t, "explicit", moduleObject{"route": moduleObject{"rules": []any{moduleObject{"domain": "native.test", "outbound": "DIRECT"}}}})
	profile := nativeModuleTestJSON(t, moduleObject{"experimental": moduleObject{"modules": []option.ModuleOptions{source}}})
	expanded, err := effectiveModuleConfig(baseContext(nil), profile)
	if err != nil || strings.Contains(expanded, `"outbounds"`) || !strings.Contains(expanded, `"outbound":"DIRECT"`) {
		t.Fatal(expanded, err)
	}
	if err := CheckConfig(profile); err == nil {
		t.Fatal("undefined outbound admitted")
	}
}

func TestUINativeModuleRuleSetAndServerAppendOrder(t *testing.T) {
	source := nativeModuleTestSource(t, "append", moduleObject{
		"dns":   moduleObject{"servers": []any{moduleObject{"type": "local", "tag": "module-dns"}}, "rules": []any{moduleObject{"domain": "module.test", "server": "module-dns"}}},
		"route": moduleObject{"rule_set": []any{moduleObject{"tag": "module-set", "rules": []any{moduleObject{"domain": "module.test"}}}}, "rules": []any{moduleObject{"rule_set": "module-set", "action": "reject"}}},
	})
	profile := nativeModuleTestJSON(t, moduleObject{
		"dns":          moduleObject{"servers": []any{moduleObject{"type": "local", "tag": "base-dns"}}, "rules": []any{moduleObject{"domain": "base.test", "server": "base-dns"}}},
		"route":        moduleObject{"rule_set": []any{moduleObject{"tag": "base-set", "rules": []any{moduleObject{"domain": "base.test"}}}}, "rules": []any{moduleObject{"rule_set": "base-set", "action": "reject"}}},
		"experimental": moduleObject{"modules": []option.ModuleOptions{source}},
	})
	expanded, err := effectiveModuleConfig(baseContext(nil), profile)
	if err != nil {
		t.Fatal(err)
	}
	options, err := parseConfig(baseContext(nil), expanded)
	if err != nil || options.DNS.Servers[0].Tag != "base-dns" || options.DNS.Servers[1].Tag != "module-dns" || options.DNS.Rules[0].DefaultOptions.RouteOptions.Server != "module-dns" || options.Route.RuleSet[0].Tag[0] != "base-set" || options.Route.RuleSet[1].Tag[0] != "module-set" {
		t.Fatal(expanded, err)
	}
	if err := CheckConfig(profile); err != nil {
		t.Fatal(err)
	}
}

func TestUINativeModuleScriptOrdering(t *testing.T) {
	scripts := func(name string) moduleObject {
		return moduleObject{
			"http":    []any{moduleObject{"name": name, "pattern": "^https://example.test/", "phase": "request", "source": "$done();"}},
			"stream":  []any{moduleObject{"name": name, "type": "websocket", "source": "$done();"}},
			"cron":    []any{moduleObject{"name": name, "cron": "* * * * *", "source": "$done();"}},
			"event":   []any{moduleObject{"name": name, "event": "engine-started", "source": "$done();"}},
			"generic": []any{moduleObject{"name": name, "source": "$done();"}},
		}
	}
	first := nativeModuleTestSource(t, "first", moduleObject{"scripts": scripts("first")})
	second := nativeModuleTestSource(t, "second", moduleObject{"scripts": scripts("second")})
	profile := nativeModuleTestJSON(t, moduleObject{"experimental": moduleObject{"scripts": scripts("base"), "modules": []option.ModuleOptions{first, second}}})
	expanded, err := effectiveModuleConfig(baseContext(nil), profile)
	if err != nil {
		t.Fatal(err)
	}
	options, err := parseConfig(baseContext(nil), expanded)
	if err != nil {
		t.Fatal(err)
	}
	value := options.Experimental.Scripts
	for kind, names := range map[string][]string{
		"http":    {value.HTTP[0].Name, value.HTTP[1].Name, value.HTTP[2].Name},
		"stream":  {value.Stream[0].Name, value.Stream[1].Name, value.Stream[2].Name},
		"cron":    {value.Cron[0].Name, value.Cron[1].Name, value.Cron[2].Name},
		"event":   {value.Event[0].Name, value.Event[1].Name, value.Event[2].Name},
		"generic": {value.Generic[0].Name, value.Generic[1].Name, value.Generic[2].Name},
	} {
		want := []string{"base", "first", "second"}
		if kind == "http" || kind == "stream" {
			want = []string{"first", "second", "base"}
		}
		if !slices.Equal(names, want) {
			t.Fatal(kind, names)
		}
	}
	if value.Generic[0].StorageNamespace != "" || value.Generic[1].StorageNamespace == "" || value.Generic[2].StorageNamespace == "" || value.Generic[1].StorageNamespace == value.Generic[2].StorageNamespace {
		t.Fatalf("module script storage namespaces were not isolated: %+v", value.Generic)
	}
	details, err := DescribeProfileModule(profile, "second")
	var description moduleDescription
	if err != nil || json.Unmarshal([]byte(details), &description) != nil {
		t.Fatal(details, err)
	}
	for _, line := range description.Lines["script"] {
		if line.Kind == "cron" || line.Kind == "event" || line.Kind == "generic" {
			if line.Index != 2 {
				t.Fatal(details)
			}
		}
	}
}

func TestUINativeModuleDescriptionsSerializeZeroTaskIndex(t *testing.T) {
	source := nativeModuleTestSource(t, "zero", moduleObject{"scripts": moduleObject{
		"cron":    []any{moduleObject{"name": "cron", "cron": "* * * * *", "source": "$done();"}},
		"event":   []any{moduleObject{"name": "event", "event": "engine-started", "source": "$done();"}},
		"generic": []any{moduleObject{"name": "generic", "source": "$done();"}},
	}})
	profile := nativeModuleTestJSON(t, moduleObject{"experimental": moduleObject{"modules": []option.ModuleOptions{source}}})
	for name, describe := range map[string]func() (string, error){
		"standalone": func() (string, error) { return DescribeModule(nativeModuleTestJSON(t, source)) },
		"profile":    func() (string, error) { return DescribeProfileModule(profile, source.ID) },
	} {
		t.Run(name, func(t *testing.T) {
			text, err := describe()
			if err != nil {
				t.Fatal(err)
			}
			var description struct {
				Lines map[string][]map[string]json.RawMessage `json:"lines"`
			}
			if err := json.Unmarshal([]byte(text), &description); err != nil {
				t.Fatal(err)
			}
			lines := description.Lines["script"]
			if len(lines) != 3 {
				t.Fatal(text)
			}
			for _, line := range lines {
				index, exists := line["index"]
				if !exists || string(index) != "0" {
					t.Fatalf("zero task index absent or changed for %s: %s", line["kind"], text)
				}
			}
		})
	}
}

func TestUINativeModuleRejectsCredentialedURL(t *testing.T) {
	source := nativeModuleTestSource(t, "cred", moduleObject{"mitm": moduleObject{"hosts": []string{"cred.test"}}})
	source.URL = "https://user:pass@example.test/mod.bbmd"
	if parsed := readModule(source); parsed.Error == "" {
		t.Fatal("credentialed remote module URL was accepted")
	}
	task := NewUIHTTPTask()
	defer task.Close()
	if _, err := task.ModuleGet(source.URL, "B-box"); err == nil {
		t.Fatal("ModuleGet accepted credentialed URL")
	}
}

func TestUINativeModuleRetainsJSONDecoderDepthValidation(t *testing.T) {
	data := []byte(strings.Repeat("[", 10001) + "0" + strings.Repeat("]", 10001))
	var raw json.RawMessage
	standardError := json.Unmarshal(data, &raw)
	if standardError == nil {
		t.Fatal("regression input did not exceed the native JSON decoder depth")
	}
	_, err := decodeModuleJSON(data)
	if err == nil || err.Error() != standardError.Error() {
		t.Fatalf("module decoding did not retain the native JSON syntax error: %v; expected %v", err, standardError)
	}
	parsed := readModule(option.ModuleOptions{Content: string(data)})
	if parsed.Error == "" || len(parsed.Lines) != 0 || len(parsed.values) != 0 {
		t.Fatal("over-depth module content admitted", parsed)
	}
}
