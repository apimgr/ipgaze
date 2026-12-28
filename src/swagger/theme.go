package swagger

import (
	"fmt"
	"strings"

	"github.com/apimgr/ipgaze/src/common/theme"
)

// getSwaggerThemeCSS returns Swagger UI styles backed by the shared project
// palette. The root theme classes let the preference control switch in place.
func getSwaggerThemeCSS(_ string) string {
	return strings.NewReplacer(
		"{{dark}}", swaggerPaletteCSS(theme.ThemePaletteDark),
		"{{light}}", swaggerPaletteCSS(theme.ThemePaletteLight),
	).Replace(swaggerThemeCSS)
}

func swaggerPaletteCSS(palette theme.ThemePalette) string {
	return fmt.Sprintf(`--swagger-background: %s;
  --swagger-foreground: %s;
  --swagger-primary: %s;
  --swagger-accent: %s;
  --swagger-success: %s;
  --swagger-warning: %s;
  --swagger-error: %s;
  --swagger-info: %s;
  --swagger-surface: %s;
  --swagger-surface-alt: %s;
  --swagger-border: %s;
  --swagger-muted: %s;`, palette.Background, palette.Foreground, palette.Primary, palette.Accent,
		palette.Success, palette.Warning, palette.Error, palette.Info, palette.Surface,
		palette.SurfaceAlt, palette.Border, palette.Muted)
}

const swaggerThemeCSS = `
html.theme-dark {
  {{dark}}
}

html.theme-light {
  {{light}}
}

html.theme-auto {
  {{dark}}
}

@media (prefers-color-scheme: light) {
  html.theme-auto {
    {{light}}
  }
}

body,
.swagger-ui {
  background: var(--swagger-background);
  color: var(--swagger-foreground);
}

.swagger-ui,
.swagger-ui .wrapper {
  min-width: 0;
  max-width: 100%;
}

.swagger-ui a {
  color: var(--swagger-primary);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.swagger-ui .link,
.swagger-ui .info a.link,
.swagger-ui .opblock-tag a.link,
.swagger-ui .opblock .opblock-external-docs a.link,
.swagger-ui a.nostyle,
.swagger-ui a.nostyle:visited {
  color: var(--swagger-primary);
}

.swagger-ui .info .title,
.swagger-ui .opblock-tag,
.swagger-ui .info .description p,
.swagger-ui .info .description,
.swagger-ui .opblock .opblock-summary-path,
.swagger-ui .opblock .opblock-summary-description,
.swagger-ui .opblock-description-wrapper p,
.swagger-ui .opblock-body pre.microlight,
.swagger-ui .model,
.swagger-ui table thead tr th,
.swagger-ui table thead tr td,
.swagger-ui table tbody tr td,
.swagger-ui .response-col_description,
.swagger-ui .responses-inner h4,
.swagger-ui .responses-inner h5,
.swagger-ui .opblock-tag-section h3,
.swagger-ui .markdown p,
.swagger-ui .markdown li,
.swagger-ui .renderedMarkdown p,
.swagger-ui .response-col_links,
.swagger-ui .version,
.swagger-ui span.url,
pre.version,
.swagger-ui pre.version,
.swagger-ui .info .title small pre.version {
  color: var(--swagger-foreground);
}

.swagger-ui .topbar,
.swagger-ui .opblock-body pre.microlight,
.swagger-ui .markdown code,
.swagger-ui .version {
  background: var(--swagger-surface-alt);
}

.swagger-ui .topbar {
  border-bottom: 1px solid var(--swagger-border);
}

.swagger-ui .info .title small,
.swagger-ui .scheme-container,
.swagger-ui .model-box {
  background: var(--swagger-surface);
  color: var(--swagger-foreground);
}

.swagger-ui section.models h4,
.swagger-ui section.models h4 span,
.swagger-ui section.models .models-control {
  color: var(--swagger-foreground);
}

.swagger-ui .scheme-container,
.swagger-ui input,
.swagger-ui textarea,
.swagger-ui select {
  border: 1px solid var(--swagger-border);
  min-height: 44px;
}

.swagger-ui .opblock.opblock-get,
.swagger-ui .opblock.opblock-post,
.swagger-ui .opblock.opblock-put,
.swagger-ui .opblock.opblock-delete,
.swagger-ui .opblock.opblock-patch {
  background: var(--swagger-surface);
}

.swagger-ui .opblock.opblock-get,
.swagger-ui .opblock.opblock-get .opblock-summary,
.swagger-ui .opblock.opblock-get .opblock-summary-method {
  border-color: var(--swagger-info);
}

.swagger-ui .opblock.opblock-get .opblock-summary-method {
  background: var(--swagger-info);
  color: var(--swagger-background);
}

.swagger-ui .opblock.opblock-post,
.swagger-ui .opblock.opblock-post .opblock-summary,
.swagger-ui .opblock.opblock-post .opblock-summary-method {
  border-color: var(--swagger-success);
}

.swagger-ui .opblock.opblock-post .opblock-summary-method {
  background: var(--swagger-success);
  color: var(--swagger-background);
}

.swagger-ui .opblock.opblock-put,
.swagger-ui .opblock.opblock-put .opblock-summary,
.swagger-ui .opblock.opblock-put .opblock-summary-method {
  border-color: var(--swagger-warning);
}

.swagger-ui .opblock.opblock-put .opblock-summary-method {
  background: var(--swagger-warning);
  color: var(--swagger-background);
}

.swagger-ui .opblock.opblock-delete,
.swagger-ui .opblock.opblock-delete .opblock-summary,
.swagger-ui .opblock.opblock-delete .opblock-summary-method {
  border-color: var(--swagger-error);
}

.swagger-ui .opblock.opblock-delete .opblock-summary-method {
  background: var(--swagger-error);
  color: var(--swagger-background);
}

.swagger-ui .opblock.opblock-patch,
.swagger-ui .opblock.opblock-patch .opblock-summary,
.swagger-ui .opblock.opblock-patch .opblock-summary-method {
  border-color: var(--swagger-accent);
}

.swagger-ui .opblock.opblock-patch .opblock-summary-method {
  background: var(--swagger-accent);
  color: var(--swagger-background);
}

.swagger-ui .parameter__name,
.swagger-ui .execute {
  color: var(--swagger-info);
}

.swagger-ui .parameter__type,
.swagger-ui .prop-type,
.swagger-ui .btn.authorize {
  color: var(--swagger-success);
}

.swagger-ui .parameter__in,
.swagger-ui .prop-format {
  color: var(--swagger-muted);
}

.swagger-ui .response-col_status,
.swagger-ui .model-title,
.swagger-ui .markdown code {
  color: var(--swagger-accent);
}

.swagger-ui section.models,
.swagger-ui section.models h4,
.swagger-ui table thead tr th,
.swagger-ui table thead tr td,
.swagger-ui table tbody tr td {
  border-color: var(--swagger-border);
}

.swagger-ui input,
.swagger-ui textarea,
.swagger-ui select {
  background: var(--swagger-surface);
  color: var(--swagger-foreground);
}

.swagger-ui input:focus,
.swagger-ui textarea:focus,
.swagger-ui select:focus,
.swagger-ui .btn:focus-visible,
.swagger-ui button:focus-visible,
.swagger-ui a:focus-visible {
  outline: 2px solid var(--swagger-primary);
  outline-offset: 2px;
}

.swagger-ui .btn {
  min-height: 44px;
  background: var(--swagger-surface);
  color: var(--swagger-foreground);
  border: 1px solid var(--swagger-border);
}

.swagger-ui .btn.authorize {
  border-color: var(--swagger-success);
}

.swagger-ui .btn.execute {
  background: var(--swagger-success);
  color: var(--swagger-background);
}

.swagger-ui .btn.cancel {
  background: var(--swagger-error);
  color: var(--swagger-background);
}

.swagger-ui .btn:hover {
  background: var(--swagger-surface-alt);
}

.swagger-ui .opblock-control-arrow,
.swagger-ui button,
.swagger-ui [role="button"],
.swagger-ui [role="tab"],
.swagger-ui [role="radio"],
.swagger-ui .authorization__btn,
.swagger-ui .expand-operation,
.swagger-ui .models-control,
.swagger-ui a.nostyle {
  box-sizing: border-box;
  min-width: 44px;
  min-height: 48px;
}

.swagger-ui .opblock .opblock-summary-control,
.swagger-ui .opblock .opblock-summary,
.swagger-ui .opblock-summary-control {
  box-sizing: border-box;
  min-height: 48px;
}

.swagger-ui .errors-wrapper,
.swagger-ui .error-wrapper {
  background: var(--swagger-surface);
  color: var(--swagger-foreground);
  border-color: var(--swagger-border);
}

body .swagger-ui h4.errors__title,
body .swagger-ui .errors-wrapper .errors__title,
body .swagger-ui .error-wrapper h4,
body .swagger-ui .error-wrapper .message {
  color: var(--swagger-foreground);
}

.swagger-ui .errors-wrapper .errors__clear-btn {
  box-sizing: border-box;
  min-width: 48px;
  min-height: 48px;
  background: var(--swagger-surface);
  color: var(--swagger-foreground);
  border: 1px solid var(--swagger-border);
}

.swagger-ui .loading-container .loading::after {
  border-color: var(--swagger-primary) transparent;
}

.swagger-ui .info .title small.version-stamp,
.swagger-ui .pointer {
  color: var(--swagger-foreground);
  overflow-wrap: anywhere;
}
`
