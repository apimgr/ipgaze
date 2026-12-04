package server

import (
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
				URL:         "/json",
				Description: "JSON response",
			}},
		}},
	}
	if err := validateHomepageData(valid); err != nil {
		t.Fatalf("valid homepage rejected: %v", err)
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
			name: "empty section title",
			edit: func(data *model.HomepageData) { data.Sections[0].Title = " " },
		},
		{
			name: "empty item label",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].Label = " " },
		},
		{
			name: "relative item URL",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].URL = "json" },
		},
		{
			name: "protocol-relative item URL",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].URL = "//example.com" },
		},
		{
			name: "non-HTTPS item URL",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].URL = "http://example.com" },
		},
		{
			name: "credentialed item URL",
			edit: func(data *model.HomepageData) { data.Sections[0].Items[0].URL = "https://user@example.com" },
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
