package libbox

import (
	"encoding/json"
	"fmt"
	"strings"
)

type modulePanel struct {
	ModuleID       string `json:"moduleId"`
	Name           string `json:"name"`
	Title          string `json:"title,omitempty"`
	Content        string `json:"content,omitempty"`
	Style          string `json:"style,omitempty"`
	Script         string `json:"script,omitempty"`
	Index          int    `json:"index"`
	Disabled       bool   `json:"disabled,omitempty"`
	UpdateInterval int32  `json:"updateInterval,omitempty"`
}

func (description *moduleDescription) readPanels(moduleID string, document moduleObject) error {
	value, exists := document["panels"]
	if !exists {
		return nil
	}
	items, ok := value.([]any)
	if !ok {
		return fmt.Errorf("panels must be an array")
	}
	indices := map[string]int{}
	for index, value := range description.values["scripts.generic"] {
		entry := value.(moduleObject)
		name, _ := entry["name"].(string)
		if name == "" {
			continue
		}
		if _, exists := indices[name]; exists {
			indices[name] = -1
		} else {
			indices[name] = index
		}
	}
	seen := map[string]bool{}
	for index, value := range items {
		entry, ok := value.(moduleObject)
		if !ok {
			return fmt.Errorf("panels[%d] must be an object", index)
		}
		if err := moduleKeys(entry, "panel", "name", "title", "content", "style", "script", "update_interval"); err != nil {
			return err
		}
		panel := modulePanel{ModuleID: moduleID, Index: -1}
		for key, field := range map[string]*string{"name": &panel.Name, "title": &panel.Title, "content": &panel.Content, "style": &panel.Style, "script": &panel.Script} {
			text, err := moduleText(entry, key)
			if err != nil {
				return err
			}
			*field = text
		}
		if strings.TrimSpace(panel.Name) == "" || seen[panel.Name] {
			return fmt.Errorf("panels must have unique non-empty names")
		}
		seen[panel.Name] = true
		if panel.Style != "" && panel.Style != "good" && panel.Style != "info" && panel.Style != "alert" && panel.Style != "error" {
			return fmt.Errorf("invalid panel style: %s", panel.Style)
		}
		if value, exists := entry["update_interval"]; exists {
			number, ok := value.(json.Number)
			seconds, err := number.Int64()
			if !ok || err != nil || seconds < 0 || seconds > 1<<31-1 {
				return fmt.Errorf("panel update_interval must be a non-negative 32-bit integer")
			}
			panel.UpdateInterval = int32(seconds)
		}
		if panel.Title == "" && panel.Content == "" && panel.Script == "" {
			return fmt.Errorf("panel needs a title, content or generic script")
		}
		if panel.Script != "" {
			index, found := indices[panel.Script]
			if !found || index < 0 {
				return fmt.Errorf("missing or ambiguous generic panel script: %s", panel.Script)
			}
			panel.Index = index
			entry := description.values["scripts.generic"][index].(moduleObject)
			panel.Disabled, _ = entry["disabled"].(bool)
		} else if panel.UpdateInterval > 0 {
			return fmt.Errorf("panel update_interval requires a generic script")
		}
		data, _ := json.Marshal(entry)
		description.Lines["panel"] = append(description.Lines["panel"], moduleLine{Text: string(data)})
		description.Panels = append(description.Panels, panel)
	}
	return nil
}

func DescribeProfileModulePanels(content string) (string, error) {
	panels := []modulePanel{}
	_, err := expandModuleConfig(baseContext(nil), content, &panels)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(panels)
	return string(data), err
}
