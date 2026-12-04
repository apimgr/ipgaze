package model

// HomepageData is the localized public content shared by the homepage and its API route.
type HomepageData struct {
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Actions     []HomepageAction  `json:"actions"`
	Sections    []HomepageSection `json:"sections"`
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
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Items       []HomepageItem `json:"items,omitempty"`
	Component   string         `json:"component,omitempty"`
}

// HomepageItem is a localized link within a homepage section.
type HomepageItem struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

// HomepageEnvelope is the standard success envelope for homepage data.
type HomepageEnvelope struct {
	OK   bool         `json:"ok"`
	Data HomepageData `json:"data"`
}
