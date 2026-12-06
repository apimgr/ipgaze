package server

import (
	"encoding/json"
	"testing"

	"github.com/apimgr/ipgaze/src/server/model"
)

func TestValidateHomepageData(t *testing.T) {
	valid := model.HomepageData{
		Title:       "IPGaze",
		Description: "Public IP lookup",
		Actions: []model.HomepageAction{{
			ID:      "json",
			Label:   "JSON",
			URL:     "/json",
			Primary: true,
		}},
		Sections: []model.HomepageSection{{
			ID:          "lookup",
			Title:       "Lookup",
			Description: "Lookup options",
			Items: []model.HomepageItem{{
				ID:          "json",
				Label:       "JSON",
				URL:         homepageURL("/json"),
				Description: "JSON response",
			}},
		}},
	}
	if err := validateHomepageData(valid); err != nil {
		t.Fatalf("valid homepage rejected: %v", err)
	}
	componentHomepage := valid
	componentHomepage.Sections = []model.HomepageSection{{
		ID: "lookup-result", Component: "Public IP lookup",
	}}
	if err := validateHomepageData(componentHomepage); err != nil {
		t.Fatalf("untitled homepage component rejected: %v", err)
	}
	quickStartHomepage := valid
	quickStartHomepage.Sections = []model.HomepageSection{{
		ID: "quick-start", Title: "Quick Start", Commands: []model.HomepageCommand{{
			ID: "curl", Lang: "bash", Command: "curl -q -LSsf /ip",
		}},
	}}
	if err := validateHomepageData(quickStartHomepage); err != nil {
		t.Fatalf("homepage Quick Start rejected: %v", err)
	}
	featureHomepage := valid
	featureHomepage.Sections = append([]model.HomepageSection(nil), valid.Sections...)
	featureHomepage.Sections[0].Items = append([]model.HomepageItem(nil), valid.Sections[0].Items...)
	featureHomepage.Sections[0].Items[0].URL = nil
	if err := validateHomepageData(featureHomepage); err != nil {
		t.Fatalf("homepage feature card without a URL rejected: %v", err)
	}

	tests := []struct {
		name string
		edit func(*model.HomepageData)
	}{
		{
			name: "uppercase section ID",
			edit: func(data *model.HomepageData) { data.Sections[0].ID = "Lookup" },
		},
		{
			name: "duplicate section ID",
			edit: func(data *model.HomepageData) { data.Sections = append(data.Sections, data.Sections[0]) },
		},
		{
			name: "duplicate item ID",
			edit: func(data *model.HomepageData) {
				data.Sections[0].Items = append(data.Sections[0].Items, data.Sections[0].Items[0])
			},
		},
		{
			name: "empty item section title",
			edit: func(data *model.HomepageData) { data.Sections[0].Title = " " },
		},
		{
			name: "component section title",
			edit: func(data *model.HomepageData) {
				data.Sections = []model.HomepageSection{{ID: "lookup-result", Title: "Lookup", Component: "Public IP lookup"}}
			},
		},
		{
			name: "empty item label",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].Label = " " },
		},
		{
			name: "relative item URL",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].URL = homepageURL("json") },
		},
		{
			name: "protocol-relative item URL",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].URL = homepageURL("//example.com") },
		},
		{
			name: "non-HTTPS item URL",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].URL = homepageURL("http://example.com") },
		},
		{
			name: "credentialed item URL",
			edit: func(data *model.HomepageData) {
				data.Sections[0].Items[0].URL = homepageURL("https://user@example.com")
			},
		},
		{
			name: "uppercase action ID",
			edit: func(data *model.HomepageData) { data.Actions[0].ID = "JSON" },
		},
		{
			name: "duplicate action ID",
			edit: func(data *model.HomepageData) { data.Actions = append(data.Actions, data.Actions[0]) },
		},
		{
			name: "more than two actions",
			edit: func(data *model.HomepageData) {
				data.Actions = append(data.Actions, model.HomepageAction{ID: "plain", Label: "Plain", URL: "/ip"}, model.HomepageAction{ID: "docs", Label: "Docs", URL: "/docs"})
			},
		},
		{
			name: "later primary action",
			edit: func(data *model.HomepageData) {
				data.Actions = append(data.Actions, model.HomepageAction{ID: "plain", Label: "Plain", URL: "/ip", Primary: true})
			},
		},
		{
			name: "invalid action URL",
			edit: func(data *model.HomepageData) { data.Actions[0].URL = "http://example.com" },
		},
		{
			name: "unknown component",
			edit: func(data *model.HomepageData) { data.Sections[0].Component = "Unknown component" },
		},
		{
			name: "component and items together",
			edit: func(data *model.HomepageData) { data.Sections[0].Component = "Public IP lookup" },
		},
		{
			name: "component and commands together",
			edit: func(data *model.HomepageData) {
				data.Sections = []model.HomepageSection{{
					ID: "quick-start", Title: "Quick Start", Component: "Public IP lookup",
					Commands: []model.HomepageCommand{{ID: "curl", Lang: "bash", Command: "curl /ip"}},
				}}
			},
		},
		{
			name: "section without content",
			edit: func(data *model.HomepageData) {
				data.Sections = []model.HomepageSection{{ID: "empty", Title: "Empty"}}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := valid
			data.Actions = append([]model.HomepageAction(nil), valid.Actions...)
			data.Sections = append([]model.HomepageSection(nil), valid.Sections...)
			data.Sections[0].Items = append([]model.HomepageItem(nil), valid.Sections[0].Items...)
			test.edit(&data)
			if err := validateHomepageData(data); err == nil {
				t.Fatal("invalid homepage accepted")
			}
		})
	}
}

func TestHomepageItemWithoutURLSerializesNull(t *testing.T) {
	data := model.HomepageData{Sections: []model.HomepageSection{{
		ID: "features", Title: "Features", Items: []model.HomepageItem{{ID: "lookup", Label: "Look up IPs"}},
	}}}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Sections []struct {
			Items []map[string]json.RawMessage `json:"items"`
		} `json:"sections"`
	}
	if err := json.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	if got := string(result.Sections[0].Items[0]["url"]); got != "null" {
		t.Fatalf("item url JSON = %s, want null", got)
	}
	if got := data.Sections[0].Items[0].URLText(); got != "" {
		t.Fatalf("URLText() = %q, want empty string", got)
	}
}
