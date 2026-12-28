package graphql

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/apimgr/ipgaze/src/common/theme"
)

// getGraphiQLThemeCSS binds GraphiQL to the shared palette and responsive
// layout. All modes are included so the theme toggle updates without reload.
func getGraphiQLThemeCSS(_ string) string {
	return fmt.Sprintf(`
html.theme-dark .graphiql-container,
html.theme-auto .graphiql-container {
%s}

html.theme-light .graphiql-container {
%s}

@media (prefers-color-scheme: light) {
  html.theme-auto .graphiql-container {
%s  }
}

.graphiql {
  direction: ltr;
  inline-size: 100%%;
  min-inline-size: 0;
  max-inline-size: 100%%;
  contain: inline-size;
}

.graphiql-container {
  direction: ltr;
  inline-size: 100%%;
  min-inline-size: 0;
  max-inline-size: 100%%;
  contain: inline-size;
  block-size: clamp(var(--container-sm), 68dvh, var(--container-lg));
  border: var(--border-width) solid var(--color-border);
  border-radius: var(--radius-lg);
}

.graphiql-container * {
  direction: ltr;
  min-inline-size: 0;
  max-inline-size: 100%%;
}

.graphiql-container .graphiql-editor.hidden {
  position: absolute;
  inset-block-start: 0;
  inset-inline-start: 0;
  inline-size: 100%%;
  min-inline-size: 0;
  max-inline-size: 100%%;
  block-size: 0;
  overflow: hidden;
}

.graphiql-container .graphiql-main,
.graphiql-container .graphiql-sessions,
.graphiql-container .graphiql-session,
.graphiql-container .graphiql-session-header,
.graphiql-container .graphiql-session-header-right,
.graphiql-container .graphiql-query-editor,
.graphiql-container .graphiql-editors,
.graphiql-container .graphiql-editor-tools,
.graphiql-container .graphiql-editor-tool,
.graphiql-container .graphiql-plugin {
  min-inline-size: 0;
  max-inline-size: 100%%;
  flex-shrink: 1;
}

.graphiql-container .graphiql-session,
.graphiql-container .graphiql-session-header,
.graphiql-container .graphiql-session-header-right,
.graphiql-container .graphiql-query-editor,
.graphiql-container .graphiql-editor-tools {
  flex-wrap: wrap;
}

.graphiql-container button.graphiql-un-styled,
.graphiql-container button.graphiql-toolbar-button,
.graphiql-container button.graphiql-execute-button,
.graphiql-container .graphiql-session-header button,
.graphiql-container .graphiql-editor-tools button {
  box-sizing: border-box;
  min-inline-size: var(--tap-target);
  min-block-size: var(--tap-target);
  max-inline-size: 100%%;
  flex-shrink: 0;
}

.graphiql-container .graphiql-session {
  flex-direction: column;
}

.graphiql-container .graphiql-editors,
.graphiql-container .graphiql-plugin {
  box-sizing: border-box;
  flex: 1 1 0;
  inline-size: 100%%;
  min-inline-size: 0;
  max-inline-size: 100%%;
}

.graphiql-container .graphiql-plugin {
  border-inline-start: 0;
  border-block-start: var(--border-width) solid var(--color-border);
}

.graphiql-container .graphiql-toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-2);
  inline-size: 100%%;
}

.graphiql-container .graphiql-toolbar > * + * {
  margin-block-start: 0;
}

@media (min-width: 768px) {
  .graphiql-container .graphiql-session {
    flex-direction: row;
  }

  .graphiql-container .graphiql-query-editor {
    flex-wrap: nowrap;
  }

  .graphiql-container .graphiql-plugin {
    border-block-start: 0;
    border-inline-start: var(--border-width) solid var(--color-border);
  }

  .graphiql-container .graphiql-toolbar {
    display: block;
    inline-size: var(--toolbar-width);
  }

  .graphiql-container .graphiql-toolbar > * + * {
    margin-block-start: var(--space-2);
  }
}

.graphiql .graphiql-logo-link {
  min-inline-size: var(--tap-target);
}

html.theme-light .graphiql-container .CodeMirror .cm-def,
html.theme-light .graphiql-container .CodeMirror .cm-property,
html.theme-light .graphiql-container .CodeMirror .cm-string {
  color: var(--color-text);
}

@media (prefers-color-scheme: light) {
  html.theme-auto .graphiql-container .CodeMirror .cm-def,
  html.theme-auto .graphiql-container .CodeMirror .cm-property,
  html.theme-auto .graphiql-container .CodeMirror .cm-string {
    color: var(--color-text);
  }
}
`, graphiqlPaletteCSS(theme.ThemePaletteDark), graphiqlPaletteCSS(theme.ThemePaletteLight), graphiqlPaletteCSS(theme.ThemePaletteLight))
}

func graphiqlPaletteCSS(p theme.ThemePalette) string {
	return fmt.Sprintf(`  --color-base: %s;
  --color-neutral: %s;
  --color-primary: %s;
  --color-secondary: %s;
  --color-tertiary: %s;
  --color-info: %s;
  --color-success: %s;
  --color-warning: %s;
  --color-error: %s;
`, hexToHSL(p.Background), hexToHSL(p.Foreground), hexToHSL(p.Primary), hexToHSL(p.Secondary), hexToHSL(p.Accent), hexToHSL(p.Info), hexToHSL(p.Success), hexToHSL(p.Warning), hexToHSL(p.Error))
}

func hexToHSL(value string) string {
	value = strings.TrimPrefix(value, "#")
	if len(value) != 6 {
		return "0, 0%, 0%"
	}
	red, redErr := strconv.ParseUint(value[:2], 16, 8)
	green, greenErr := strconv.ParseUint(value[2:4], 16, 8)
	blue, blueErr := strconv.ParseUint(value[4:], 16, 8)
	if redErr != nil || greenErr != nil || blueErr != nil {
		return "0, 0%, 0%"
	}
	r := float64(red) / 255
	g := float64(green) / 255
	b := float64(blue) / 255
	maximum := max(r, g, b)
	minimum := min(r, g, b)
	delta := maximum - minimum
	hue := 0.0
	if delta != 0 {
		switch maximum {
		case r:
			hue = 60 * math.Mod((g-b)/delta, 6)
		case g:
			hue = 60 * ((b-r)/delta + 2)
		default:
			hue = 60 * ((r-g)/delta + 4)
		}
	}
	if hue < 0 {
		hue += 360
	}
	lightness := (maximum + minimum) / 2
	saturation := 0.0
	if delta != 0 {
		saturation = delta / (1 - math.Abs(2*lightness-1))
	}
	return fmt.Sprintf("%.0f, %.1f%%, %.1f%%", hue, saturation*100, lightness*100)
}
