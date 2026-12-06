package libbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sagernet/sing-box/experimental/httpdebug"
	"github.com/sagernet/sing-box/option"
)

type moduleObject = map[string]any

type moduleLine struct {
	Text     string `json:"text"`
	Issue    string `json:"issue,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Index    int    `json:"index"`
	Disabled bool   `json:"disabled,omitempty"`
}

type moduleDescription struct {
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	Supported   bool                    `json:"supported"`
	Error       string                  `json:"error,omitempty"`
	Lines       map[string][]moduleLine `json:"lines"`
	HasScripts  bool                    `json:"hasScripts"`
	Panels      []modulePanel           `json:"panels,omitempty"`
	values      map[string][]any
	resources   map[string]moduleObject
	hosts       []string
	invalid     error
}

const moduleFormatError = "B-box modules must be JSON documents with format b-box-module and version 1 (.bbmd)."

// Decode with UseNumber throughout and reject duplicate keys and trailing JSON
// before native option decoders receive a contribution.
func decodeModuleJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("module JSON must be UTF-8")
	}
	// Token walks delimiters without the standard scanner's nesting check.
	// Validate the full document first to retain encoding/json syntax bounds.
	if !json.Valid(data) {
		var raw json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("invalid module JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value func() (any, error)
	value = func() (any, error) {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		switch token {
		case json.Delim('{'):
			object := moduleObject{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("invalid module JSON object key")
				}
				if _, exists := object[key]; exists {
					return nil, fmt.Errorf("duplicate module JSON key: %s", key)
				}
				object[key], err = value()
				if err != nil {
					return nil, err
				}
			}
			_, err := decoder.Token()
			return object, err
		case json.Delim('['):
			items := []any{}
			for decoder.More() {
				item, err := value()
				if err != nil {
					return nil, err
				}
				items = append(items, item)
			}
			_, err := decoder.Token()
			return items, err
		default:
			if _, delimiter := token.(json.Delim); delimiter {
				return nil, fmt.Errorf("invalid module JSON delimiter")
			}
			return token, nil
		}
	}
	result, err := value()
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("unexpected trailing module JSON")
		}
		return nil, err
	}
	return result, nil
}

func moduleKeys(object moduleObject, location string, allowed ...string) error {
	for key := range object {
		if !slices.Contains(allowed, key) {
			return fmt.Errorf("unsupported %s field: %s", location, key)
		}
	}
	return nil
}

func moduleText(object moduleObject, key string) (string, error) {
	if value, exists := object[key]; exists {
		text, ok := value.(string)
		if !ok {
			return "", fmt.Errorf("%s must be a string", key)
		}
		return text, nil
	}
	return "", nil
}

func moduleResource(source option.ModuleOptions, name string) (remote, encoded string, err error) {
	if name == "" || strings.ContainsAny(name, "\r\n\x00") {
		return "", "", fmt.Errorf("invalid module resource path")
	}
	ref, err := url.Parse(name)
	if err != nil {
		return "", "", fmt.Errorf("invalid module resource path")
	}
	if source.URL != "" {
		base, err := url.Parse(source.URL)
		if err != nil || base.Hostname() == "" || base.Scheme != "https" && base.Scheme != "http" || base.User != nil {
			return "", "", fmt.Errorf("invalid module URL")
		}
		ref = base.ResolveReference(ref)
	}
	if (ref.Scheme == "http" || ref.Scheme == "https") && ref.Hostname() != "" && ref.User == nil {
		return ref.String(), "", nil
	}
	if source.URL == "" && ref.Scheme == "" && ref.Host == "" && ref.RawQuery == "" && ref.Fragment == "" && !path.IsAbs(name) && path.Clean(name) == name && name != "." && !strings.HasPrefix(name, "../") {
		if data, ok := source.Attachments[name]; ok {
			if _, err := base64.StdEncoding.DecodeString(data); err != nil {
				return "", "", fmt.Errorf("invalid base64 module attachment: %s", name)
			}
			return "", data, nil
		}
	}
	return "", "", fmt.Errorf("missing module attachment or unsupported URL: %s", name)
}

func moduleInterval(entry moduleObject, key string) error {
	if value, exists := entry[key]; exists {
		number, ok := value.(json.Number)
		seconds, err := number.Int64()
		if !ok || err != nil || seconds < 0 || seconds > int64((1<<63-1)/time.Second) {
			return fmt.Errorf("%s must be a non-negative integer representable as a duration", key)
		}
	}
	return nil
}

func resolveModuleFile(source option.ModuleOptions, entry moduleObject) error {
	if err := moduleInterval(entry, "update_interval"); err != nil {
		return err
	}
	if entry["data_type"] != "file" {
		return nil
	}
	name, err := moduleText(entry, "data")
	if err != nil {
		return err
	}
	remote, data, err := moduleResource(source, name)
	if err != nil {
		return err
	}
	if remote != "" {
		entry["data"] = remote
	} else {
		entry["data_type"], entry["data"] = "base64", data
		delete(entry, "update_interval")
	}
	return nil
}

func resolveModuleScript(source option.ModuleOptions, entry moduleObject) error {
	if err := moduleInterval(entry, "script_update_interval"); err != nil {
		return err
	}
	name, err := moduleText(entry, "script_path")
	if err != nil || name == "" {
		return err
	}
	// Check the native source choice before embedding an attachment so that a
	// source/script_path combination cannot be silently accepted after rewriting.
	for _, key := range []string{"source", "resource"} {
		value, err := moduleText(entry, key)
		if err != nil {
			return err
		}
		if value != "" {
			return fmt.Errorf("use source, script_path or resource, not multiple sources")
		}
	}
	remote, data, err := moduleResource(source, name)
	if err != nil {
		return err
	}
	if remote != "" {
		entry["script_path"] = remote
	} else {
		body, err := base64.StdEncoding.DecodeString(data)
		if err != nil || !utf8.Valid(body) {
			return fmt.Errorf("invalid UTF-8 script attachment: %s", name)
		}
		entry["source"] = string(body)
		delete(entry, "script_path")
		delete(entry, "script_update_interval")
	}
	return nil
}

func readModule(source option.ModuleOptions) moduleDescription {
	return readModuleContext(baseContext(nil), source)
}

func readModuleContext(ctx context.Context, source option.ModuleOptions) (result moduleDescription) {
	result = moduleDescription{Name: source.Name, Lines: map[string][]moduleLine{}, values: map[string][]any{}, resources: map[string]moduleObject{}}
	content := strings.TrimSpace(strings.TrimPrefix(source.Content, "\ufeff"))
	fail := func(err error) moduleDescription {
		result.Error, result.invalid = err.Error(), err
		result.Lines, result.values = map[string][]moduleLine{}, map[string][]any{}
		result.resources, result.hosts, result.Panels = nil, nil, nil
		result.HasScripts = false
		return result
	}
	if source.URL != "" {
		base, err := url.Parse(source.URL)
		if err != nil || base.Hostname() == "" || (base.Scheme != "https" && base.Scheme != "http") || base.User != nil {
			return fail(fmt.Errorf("invalid module URL"))
		}
	}
	value, err := decodeModuleJSON([]byte(content))
	if err != nil {
		return fail(fmt.Errorf("invalid B-box module JSON: %w", err))
	}
	document, ok := value.(moduleObject)
	if !ok || document["format"] != "b-box-module" {
		return fail(fmt.Errorf("%s", moduleFormatError))
	}
	result.Supported = true
	version, ok := document["version"].(json.Number)
	versionNumber, versionErr := version.Int64()
	if !ok || versionErr != nil || versionNumber != 1 {
		return fail(fmt.Errorf("unsupported B-box module version; expected version 1"))
	}
	if err := moduleKeys(document, "module", "format", "version", "name", "description", "dns", "route", "mitm", "http_rewrite", "scripts", "panels"); err != nil {
		return fail(err)
	}
	if name, err := moduleText(document, "name"); err != nil {
		return fail(err)
	} else if name != "" {
		result.Name = name
	}
	if result.Description, err = moduleText(document, "description"); err != nil {
		return fail(err)
	}
	contributions := moduleObject{}
	display := map[string][]moduleLine{}
	for _, section := range []string{"dns", "route", "mitm", "http_rewrite", "scripts"} {
		value, exists := document[section]
		if !exists {
			continue
		}
		object, ok := value.(moduleObject)
		if !ok {
			return fail(fmt.Errorf("%s must be an object", section))
		}
		var keys []string
		switch section {
		case "dns":
			keys = []string{"servers", "rules"}
		case "route":
			keys = []string{"rule_set", "rules"}
		case "mitm":
			keys = []string{"hosts"}
		case "http_rewrite":
			keys = []string{"url_rewrite", "header_rewrite", "body_rewrite", "map_local", "map_remote", "resources"}
		case "scripts":
			keys = []string{"http", "stream", "cron", "event", "generic", "resources"}
		}
		if err := moduleKeys(object, section, keys...); err != nil {
			return fail(err)
		}
		for _, key := range keys {
			value, exists := object[key]
			if !exists {
				continue
			}
			if key == "resources" {
				resources, ok := value.(moduleObject)
				if !ok {
					return fail(fmt.Errorf("%s.resources must be an object", section))
				}
				isolated := moduleObject{}
				for name, value := range resources {
					entry, ok := value.(moduleObject)
					if !ok || strings.TrimSpace(name) == "" {
						return fail(fmt.Errorf("%s.resources must contain named resource objects", section))
					}
					if err := moduleKeys(entry, section+".resources", "data_type", "data", "update_interval"); err != nil {
						return fail(err)
					}
					if err := resolveModuleFile(source, entry); err != nil {
						return fail(fmt.Errorf("%s resource %q: %w", section, name, err))
					}
					isolated[moduleResourceName(source.ID, section, name)] = entry
				}
				object[key], result.resources[section] = isolated, isolated
				continue
			}
			items, ok := value.([]any)
			if !ok {
				return fail(fmt.Errorf("%s.%s must be an array", section, key))
			}
			for index, value := range items {
				if section != "mitm" {
					data, _ := json.Marshal(value)
					display[section+"."+key] = append(display[section+"."+key], moduleLine{Text: string(data)})
				}
				if section == "mitm" {
					host, ok := value.(string)
					if !ok {
						return fail(fmt.Errorf("mitm.hosts[%d] must be a string", index))
					}
					normalized, err := httpdebug.NormalizeMITMHost(host)
					if err != nil {
						return fail(fmt.Errorf("mitm.hosts[%d]: %w", index, err))
					}
					items[index] = normalized
					result.hosts = append(result.hosts, normalized)
					continue
				}
				entry, ok := value.(moduleObject)
				if !ok {
					return fail(fmt.Errorf("%s.%s[%d] must be a native JSON object", section, key, index))
				}
				if section == "scripts" {
					if err := resolveModuleScript(source, entry); err != nil {
						return fail(fmt.Errorf("scripts.%s[%d]: %w", key, index, err))
					}
					namespace, err := moduleText(entry, "storage_namespace")
					if err != nil {
						return fail(fmt.Errorf("scripts.%s[%d]: %w", key, index, err))
					}
					if namespace == "" || validModuleStorageNamespace(namespace) {
						entry["storage_namespace"] = moduleStorageNamespace(source.ID, namespace)
					}
				} else if section == "http_rewrite" && key == "map_local" {
					if err := resolveModuleFile(source, entry); err != nil {
						return fail(fmt.Errorf("http_rewrite.map_local[%d]: %w", index, err))
					}
				} else if section == "route" && key == "rule_set" {
					// Disk rule sets are profile-directory resources. Modules do not
					// materialize their attachments into that directory.
					if entry["type"] == "local" || entry["initial_path"] != nil {
						return fail(fmt.Errorf("module rule sets support inline rules or remote URLs; local paths and initial_path are unsupported"))
					}
				}
				if section == "scripts" || section == "http_rewrite" {
					resource, err := moduleText(entry, "resource")
					if err != nil {
						return fail(err)
					}
					if resource != "" {
						declared, ok := object["resources"].(moduleObject)
						if !ok {
							return fail(fmt.Errorf("unknown %s module resource %q", section, resource))
						}
						// Resources may already have been isolated earlier in this
						// loop; inspect both identities without changing the source name.
						_, rawExists := declared[resource]
						_, isolatedExists := declared[moduleResourceName(source.ID, section, resource)]
						if !rawExists && !isolatedExists {
							return fail(fmt.Errorf("unknown %s module resource %q", section, resource))
						}
						entry["resource"] = moduleResourceName(source.ID, section, resource)
					}
				}
			}
			if section != "mitm" {
				result.values[section+"."+key] = items
			}
		}
		if section == "dns" || section == "route" {
			contributions[section] = object
		} else {
			moduleChild(contributions, "experimental")[section] = object
		}
	}
	// Native polymorphic DNS/route decoders use the active core context, and
	// processing decoders compile their real rule/script schema without IO.
	encoded, err := json.Marshal(contributions)
	if err != nil {
		return fail(err)
	}
	if _, err := parseConfig(ctx, string(encoded)); err != nil {
		return fail(fmt.Errorf("invalid module contribution: %w", err))
	}
	if err := result.readPanels(source.ID, document); err != nil {
		return fail(err)
	}
	for _, section := range []string{"dns", "route", "http_rewrite", "scripts"} {
		for _, key := range moduleGroupKeys(section) {
			for index := range result.values[section+"."+key] {
				line := display[section+"."+key][index]
				group := key
				switch section {
				case "dns":
					group = "dns " + key
				case "route":
					if key == "rules" {
						group = "rule"
					} else {
						group = "rule sets"
					}
				case "http_rewrite":
					group = strings.ReplaceAll(key, "_", " ")
				case "scripts":
					group, line.Kind, line.Index = "script", key, index
					entry := result.values[section+"."+key][index].(moduleObject)
					line.Disabled, _ = entry["disabled"].(bool)
					result.HasScripts = true
				}
				result.Lines[group] = append(result.Lines[group], line)
			}
		}
	}
	for _, host := range result.hosts {
		result.Lines["mitm"] = append(result.Lines["mitm"], moduleLine{Text: host})
	}
	return
}

func moduleResourceName(id, section, name string) string {
	hash := sha256.Sum256([]byte(id))
	return fmt.Sprintf("b-box-module:%x:%s:%s", hash, section, name)
}

func validModuleStorageNamespace(namespace string) bool {
	for i, c := range namespace {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return false
	}
	return namespace != ""
}

func moduleStorageNamespace(id, declared string) string {
	hash := sha256.Sum256([]byte(id))
	prefix := fmt.Sprintf("mod_%x", hash[:8])
	if declared == "" {
		return prefix
	}
	return prefix + "." + declared
}

func moduleGroupKeys(section string) []string {
	switch section {
	case "dns":
		return []string{"servers", "rules"}
	case "route":
		return []string{"rule_set", "rules"}
	case "scripts":
		return []string{"http", "stream", "cron", "event", "generic"}
	default:
		return []string{"url_rewrite", "header_rewrite", "body_rewrite", "map_local", "map_remote"}
	}
}

func moduleChild(parent moduleObject, key string) moduleObject {
	child, _ := parent[key].(moduleObject)
	if child == nil {
		child = moduleObject{}
		parent[key] = child
	}
	return child
}

func DescribeModule(moduleJSON string) (string, error) {
	value, err := decodeModuleJSON([]byte(moduleJSON))
	if err != nil {
		return "", err
	}
	if _, ok := value.(moduleObject); !ok {
		return "", fmt.Errorf("module storage must be an object")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	var source option.ModuleOptions
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&source); err != nil {
		return "", err
	}
	data, err := json.Marshal(readModule(source))
	return string(data), err
}

func DescribeProfileModule(content, id string) (string, error) {
	ctx := baseContext(nil)
	stored, err := parseConfig(ctx, content)
	if err != nil {
		return "", err
	}
	offsets := map[string]int{"cron": 0, "event": 0, "generic": 0}
	if stored.Experimental != nil {
		if base := stored.Experimental.Scripts; base != nil {
			offsets["cron"], offsets["event"], offsets["generic"] = len(base.Cron), len(base.Event), len(base.Generic)
		}
		for _, source := range stored.Experimental.Modules {
			if source.ID != id && !source.Enabled {
				continue
			}
			parsed := readModuleContext(ctx, source)
			if source.ID == id {
				parsed.offsetTasks(offsets)
				data, err := json.Marshal(parsed)
				return string(data), err
			}
			if parsed.invalid != nil {
				return "", fmt.Errorf("module %q: %w", source.ID, parsed.invalid)
			}
			for kind := range offsets {
				offsets[kind] += len(parsed.values["scripts."+kind])
			}
		}
	}
	return "", fmt.Errorf("module not found")
}

func (description *moduleDescription) offsetTasks(offsets map[string]int) {
	for index, line := range description.Lines["script"] {
		description.Lines["script"][index].Index += offsets[line.Kind]
	}
	for index := range description.Panels {
		if description.Panels[index].Index >= 0 {
			description.Panels[index].Index += offsets["generic"]
		}
	}
}

func effectiveModuleConfig(ctx context.Context, content string) (string, error) {
	return expandModuleConfig(ctx, content, nil)
}

func expandModuleConfig(ctx context.Context, content string, panels *[]modulePanel) (string, error) {
	if !strings.Contains(content, "modules") && !strings.Contains(content, `\u`) {
		return content, nil
	}
	stored, err := parseConfig(ctx, content)
	if err != nil {
		return "", err
	}
	if stored.Experimental == nil || len(stored.Experimental.Modules) == 0 {
		return content, nil
	}
	modules := stored.Experimental.Modules
	stored.Experimental.Modules = nil
	data, err := stored.MarshalJSONContext(ctx)
	if err != nil {
		return "", err
	}
	value, err := decodeModuleJSON(data)
	if err != nil {
		return "", err
	}
	root := value.(moduleObject)
	experimental := moduleChild(root, "experimental")
	groups := map[string][]any{}
	resources := map[string]moduleObject{}
	var hosts []string
	ids := map[string]bool{}
	genericOffset := 0
	if stored.Experimental.Scripts != nil {
		genericOffset = len(stored.Experimental.Scripts.Generic)
	}
	for _, source := range modules {
		if source.ID == "" || ids[source.ID] {
			return "", fmt.Errorf("each module must have a unique non-empty id")
		}
		ids[source.ID] = true
		if !source.Enabled {
			continue
		}
		parsed := readModuleContext(ctx, source)
		if parsed.invalid != nil {
			return "", fmt.Errorf("module %q: %w", source.ID, parsed.invalid)
		}
		hosts = append(hosts, parsed.hosts...)
		if panels != nil {
			parsed.offsetTasks(map[string]int{"generic": genericOffset})
			*panels = append(*panels, parsed.Panels...)
		}
		genericOffset += len(parsed.values["scripts.generic"])
		for key, values := range parsed.values {
			groups[key] = append(groups[key], values...)
		}
		for section, dictionary := range parsed.resources {
			if resources[section] == nil {
				resources[section] = moduleObject{}
			}
			for name, value := range dictionary {
				resources[section][name] = value
			}
		}
	}
	for _, section := range []string{"dns", "route", "http_rewrite", "scripts"} {
		for _, key := range moduleGroupKeys(section) {
			values := groups[section+"."+key]
			if len(values) == 0 {
				continue
			}
			parent := root
			if section == "http_rewrite" || section == "scripts" {
				parent = experimental
			}
			parent = moduleChild(parent, section)
			existing, _ := parent[key].([]any)
			if section == "dns" && key == "servers" || section == "route" && key == "rule_set" || section == "scripts" && key != "http" && key != "stream" {
				parent[key] = append(existing, values...)
			} else {
				parent[key] = append(values, existing...)
			}
		}
	}
	for section, dictionary := range resources {
		if len(dictionary) == 0 {
			continue
		}
		parent := moduleChild(moduleChild(experimental, section), "resources")
		for name, value := range dictionary {
			if _, exists := parent[name]; exists {
				return "", fmt.Errorf("module resource conflicts with profile resource: %s", name)
			}
			parent[name] = value
		}
	}
	if len(hosts) > 0 {
		mitm := moduleChild(experimental, "mitm")
		existing, _ := mitm["hosts"].([]any)
		merged := make([]any, 0, len(hosts)+len(existing))
		for _, host := range hosts {
			merged = append(merged, host)
		}
		merged = append(merged, existing...)
		mitm["hosts"] = merged
	}
	data, err = json.Marshal(root)
	if err != nil {
		return "", err
	}
	// The caller still performs CheckConfig/box.New to validate references and
	// initialize the complete profile. Expansion itself never runs modules.
	return string(data), nil
}
