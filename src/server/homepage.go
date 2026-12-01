package server

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/server/model"
)

var homepageSlugPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func buildHomepageData(locale, projectName string) (model.HomepageData, error) {
	if strings.TrimSpace(projectName) == "" {
		projectName = "IPGaze"
	}
	data := model.HomepageData{
		Title:       i18n.TranslateFormat(locale, "homepage.title", "project_name", projectName),
		Description: i18n.Translate(locale, "homepage.description"),
		Sections: []model.HomepageSection{
			{
				ID:          "lookup",
				Title:       i18n.Translate(locale, "homepage.sections.lookup.title"),
				Description: i18n.Translate(locale, "homepage.sections.lookup.description"),
				Items: []model.HomepageItem{
					{
						ID:          "json",
						Label:       i18n.Translate(locale, "homepage.sections.lookup.items.json.label"),
						URL:         "/json",
						Description: i18n.Translate(locale, "homepage.sections.lookup.items.json.description"),
					},
					{
						ID:          "plain-text",
						Label:       i18n.Translate(locale, "homepage.sections.lookup.items.plain-text.label"),
						URL:         "/ip",
						Description: i18n.Translate(locale, "homepage.sections.lookup.items.plain-text.description"),
					},
					{
						ID:          "api-docs",
						Label:       i18n.Translate(locale, "homepage.sections.lookup.items.api-docs.label"),
						URL:         "/server/docs/swagger",
						Description: i18n.Translate(locale, "homepage.sections.lookup.items.api-docs.description"),
					},
				},
			},
		},
	}
	if err := validateHomepageData(data); err != nil {
		return model.HomepageData{}, err
	}
	return data, nil
}

func validateHomepageData(data model.HomepageData) error {
	if strings.TrimSpace(data.Title) == "" || strings.TrimSpace(data.Description) == "" {
		return fmt.Errorf("homepage title and description are required")
	}
	sectionIDs := make(map[string]struct{}, len(data.Sections))
	for _, section := range data.Sections {
		if !homepageSlugPattern.MatchString(section.ID) {
			return fmt.Errorf("homepage section ID %q is not a lowercase slug", section.ID)
		}
		if _, exists := sectionIDs[section.ID]; exists {
			return fmt.Errorf("homepage section ID %q is duplicated", section.ID)
		}
		sectionIDs[section.ID] = struct{}{}
		itemIDs := make(map[string]struct{}, len(section.Items))
		for _, item := range section.Items {
			if !homepageSlugPattern.MatchString(item.ID) {
				return fmt.Errorf("homepage item ID %q is not a lowercase slug", item.ID)
			}
			if _, exists := itemIDs[item.ID]; exists {
				return fmt.Errorf("homepage item ID %q is duplicated in section %q", item.ID, section.ID)
			}
			itemIDs[item.ID] = struct{}{}
			if err := validateHomepageURL(item.URL); err != nil {
				return fmt.Errorf("homepage item %q URL: %w", item.ID, err)
			}
		}
	}
	return nil
}

func validateHomepageURL(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\\\r\n\x00") {
		return fmt.Errorf("URL is empty or contains invalid whitespace")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") || parsed.IsAbs() || parsed.Host != "" || parsed.User != nil || !strings.HasPrefix(parsed.Path, "/") {
			return fmt.Errorf("local URL must be a same-origin absolute path")
		}
		return nil
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("external URL must use HTTPS and have no credentials")
	}
	return nil
}
