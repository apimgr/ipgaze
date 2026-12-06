package model

// HomepageData is the localized public content shared by the homepage and its API route.
type HomepageData struct {
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	Badge         *HomepageBadge    `json:"badge"`
	LeadComponent *string           `json:"lead_component"`
	Actions       []HomepageAction  `json:"actions"`
	Stats         []HomepageStat    `json:"stats"`
	Sections      []HomepageSection `json:"sections"`
}

// HomepageBadge reports a real homepage status.
type HomepageBadge struct {
	Label  string `json:"label"`
	Status string `json:"status"`
}

// HomepageStat is a real value displayed in the homepage statistics strip.
type HomepageStat struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Value string `json:"value"`
}

// HomepageAction is a localized call to action on the homepage.
type HomepageAction struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	URL     string `json:"url"`
	Primary bool   `json:"primary"`
}

// HomepageSection groups related public links and descriptions.
type HomepageSection struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Items       []HomepageItem    `json:"items,omitempty"`
	Commands    []HomepageCommand `json:"commands,omitempty"`
	Component   string            `json:"component,omitempty"`
}

// HomepageCommand is a command example shown by a Quick Start section.
type HomepageCommand struct {
	ID      string `json:"id"`
	Lang    string `json:"lang"`
	Command string `json:"command"`
}

// HomepageItem is a localized link within a homepage section.
type HomepageItem struct {
	ID          string  `json:"id"`
	Label       string  `json:"label"`
	URL         *string `json:"url"`
	Description string  `json:"description"`
}

// URLText returns the item's URL for templates, or an empty string for a feature card.
func (i HomepageItem) URLText() string {
	if i.URL == nil {
		return ""
	}
	return *i.URL
}

// HomepageEnvelope is the standard success envelope for homepage data.
type HomepageEnvelope struct {
	OK   bool         `json:"ok"`
	Data HomepageData `json:"data"`
}
