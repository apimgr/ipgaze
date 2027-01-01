package gui

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/client/api"
	"github.com/apimgr/ipgaze/src/client/updater"
	"github.com/apimgr/ipgaze/src/common/display"
	"github.com/apimgr/ipgaze/src/common/httpretry"
	"github.com/apimgr/ipgaze/src/common/i18n"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	"github.com/gogpu/gg"
	"github.com/gogpu/gpucontext"
	"github.com/gogpu/ui/app"
	"github.com/gogpu/ui/core/button"
	"github.com/gogpu/ui/core/dialog"
	"github.com/gogpu/ui/core/textfield"
	"github.com/gogpu/ui/primitives"
	"github.com/gogpu/ui/render"
	"github.com/gogpu/ui/state"
	"github.com/gogpu/ui/theme/material3"
	"github.com/gogpu/ui/widget"
)

type guiWindow interface {
	gpucontext.WindowProvider
	gpucontext.PlatformProvider
	gpucontext.EventSource
	Run(func(*gg.Context, int, int)) error
	Close()
}

// IsGUIAvailable reports whether this binary supports GUI and the current
// invocation has a local display rather than an SSH or Mosh session.
func IsGUIAvailable() bool {
	env := display.DetectDisplayEnv()
	return guiBackendAvailable() && env.HasDisplay && !env.IsSSH && !env.IsMosh
}

// ViewInventory lists the server-facing commands represented by GUI screens,
// in the same order as the CLI help output.
func ViewInventory() []string {
	return []string{"lookup", "port-check", "owner-tokens", "update-check", "update-install"}
}

func clientIdentityTitle(binaryName, version, serverURL, locale string) (string, string, string) {
	identityLine := fmt.Sprintf("%s: %s", strings.TrimSpace(binaryName), version)
	serverLabel := translate(locale, "client.version_server_label")
	if serverLabel == "client.version_server_label" {
		serverLabel = "Server"
	}
	serverLine := fmt.Sprintf("%s: %s", strings.ToLower(serverLabel), strings.TrimSpace(serverURL))
	return identityLine, serverLine, identityLine + " — " + serverLine
}

func newLocalizedRequest(method, requestURL, locale, userAgent, token string) (*http.Request, error) {
	req, err := http.NewRequest(method, requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Language", locale)
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func updateCheckMessage(locale, binaryName string, result *updater.CheckResult, err error) string {
	if err != nil {
		return guiErrorMessage(err)
	}
	if result.NeedsUpdate() {
		return i18n.TranslateFormat(locale, "client.update_available", "current", result.Current, "available", result.Available)
	}
	if result.BelowMin {
		return i18n.TranslateFormat(locale, "client.err_cli_too_old", "version", result.MinVersion, "binary", binaryName)
	}
	return translate(locale, "client.update_up_to_date")
}

func clientProjectName() string {
	clientName, _, _ := strings.Cut(commonversion.UserAgent(), "/")
	return strings.TrimSuffix(clientName, "-cli")
}

// LaunchGUI opens a native IP lookup window backed by the project's API client.
func LaunchGUI(client *api.APIClient, binaryName, version, serverURL, locale, configuredTheme string, callbacks ...func(action, previous, next string) error) error {
	identityLine, serverLine, windowTitle := clientIdentityTitle(binaryName, version, serverURL, locale)
	window, err := newGUIWindow(windowTitle, 800, 640)
	if err != nil {
		return err
	}
	mode := strings.ToLower(configuredTheme)
	if mode != "light" && mode != "dark" && mode != "auto" && mode != "system" {
		mode = "dark"
	}
	if mode == "system" {
		mode = "auto"
	}
	ui := app.New(
		app.WithWindowProvider(window),
		app.WithPlatformProvider(window),
		app.WithEventSource(window),
	)

	inputValue := ""
	lastDark := mode == "dark" || (mode == "auto" && window.DarkMode())
	status := state.NewSignal(translate(locale, "gui.ready"))
	result := state.NewSignal(translate(locale, "gui.empty"))
	portInputValue := "443"
	portStatus := state.NewSignal(translate(locale, "gui.port_ready"))
	portResult := state.NewSignal(translate(locale, "gui.port_empty"))
	showPortCheck := false
	showOwnerTokens := false
	showUpdateCheck := false
	updateStatus := state.NewSignal(translate(locale, "gui.ready"))
	updateResult := state.NewSignal("")
	tokenListText := state.NewSignal(translate(locale, "preferences.tokens_new_intro"))
	tokenStatus := state.NewSignal(translate(locale, "gui.ready"))
	tokenSecret := state.NewSignal("")
	linkedNameValue := ""
	linkedIDValue := ""
	linkedExpiryValue := ""
	linkedScopeValue := api.OwnerTokenScopeReadWrite
	var linkedScopeField *textfield.Widget
	primaryConfirmValue := ""
	var tokenNameField, linkedIDField, linkedExpiryField, primaryConfirmField *textfield.Widget
	var runPortCheck func(string, widget.Widget)
	type guiErrorRequest struct {
		message string
		focus   widget.Widget
	}
	var errorMu sync.Mutex
	var pendingError *guiErrorRequest
	queueError := func(message string, focus widget.Widget) {
		errorMu.Lock()
		pendingError = &guiErrorRequest{message: message, focus: focus}
		errorMu.Unlock()
	}
	queueRequestError := func(err error, focus widget.Widget) {
		queueError(guiErrorMessage(err), focus)
	}
	field := textfield.New(
		textfield.Placeholder(translate(locale, "gui.ip_placeholder")),
		textfield.A11yLabel(translate(locale, "gui.lookup_label")),
		textfield.Validation(func(value string) string {
			if value != "" && net.ParseIP(strings.TrimSpace(value)) == nil {
				return translate(locale, "gui.invalid_ip")
			}
			return ""
		}),
		textfield.OnChange(func(value string) { inputValue = strings.TrimSpace(value) }),
	)
	var portField *textfield.Widget
	portField = textfield.New(
		textfield.Placeholder(translate(locale, "gui.port_placeholder")),
		textfield.InitialValue(portInputValue),
		textfield.InputTypeOpt(textfield.TypeNumber),
		textfield.MaxLength(5),
		textfield.A11yLabel(translate(locale, "gui.port_label")),
		textfield.Validation(func(value string) string {
			if _, ok := parsePortInput(value); !ok {
				return translate(locale, "gui.invalid_port")
			}
			return ""
		}),
		textfield.OnSubmit(func(value string) {
			if runPortCheck != nil {
				runPortCheck(value, portField)
			}
		}),
		textfield.OnChange(func(value string) { portInputValue = strings.TrimSpace(value) }),
	)
	tokenNameField = textfield.New(
		textfield.Placeholder(translate(locale, "preferences.tokens_name_example")),
		textfield.A11yLabel(translate(locale, "preferences.tokens_name")),
		textfield.OnChange(func(value string) { linkedNameValue = strings.TrimSpace(value) }),
	)
	linkedIDField = textfield.New(
		textfield.Placeholder(translate(locale, "gui.token_label")),
		textfield.A11yLabel(translate(locale, "preferences.tokens_linked_heading")),
		textfield.OnChange(func(value string) { linkedIDValue = strings.TrimSpace(value) }),
	)
	linkedScopeField = textfield.New(
		textfield.InitialValue(linkedScopeValue),
		textfield.A11yLabel(translate(locale, "preferences.tokens_scope")),
		textfield.Validation(func(value string) string {
			value = strings.TrimSpace(value)
			if value != api.OwnerTokenScopeRead && value != api.OwnerTokenScopeReadWrite {
				return translate(locale, "preferences.tokens_scope")
			}
			return ""
		}),
		textfield.OnChange(func(value string) { linkedScopeValue = strings.TrimSpace(value) }),
	)
	linkedExpiryField = textfield.New(
		textfield.Placeholder(translate(locale, "preferences.tokens_never")),
		textfield.A11yLabel(translate(locale, "preferences.tokens_expiry")),
		textfield.OnChange(func(value string) { linkedExpiryValue = strings.TrimSpace(value) }),
	)
	primaryConfirmField = textfield.New(
		textfield.Placeholder(translate(locale, "preferences.tokens_revoke_primary_confirm")),
		textfield.A11yLabel(translate(locale, "preferences.tokens_revoke_primary")),
		textfield.OnChange(func(value string) { primaryConfirmValue = strings.TrimSpace(value) }),
	)
	var background [4]float64
	var renderWindow func()
	setTheme := func(next string) {
		mode = next
		lastDark = mode == "dark" || (mode == "auto" && window.DarkMode())
		renderWindow()
	}
	lookup := func(ownIP bool, restoreFocus widget.Widget) {
		ip := inputValue
		if !ownIP {
			if net.ParseIP(ip) == nil {
				queueError(translate(locale, "gui.invalid_ip"), restoreFocus)
				status.Set(translate(locale, "gui.invalid_ip"))
				result.Set(translate(locale, "gui.validation_hint"))
				return
			}
		}
		status.Set(translate(locale, "gui.loading"))
		result.Set(translate(locale, "gui.loading_detail"))
		go func() {
			var response *api.IPResponse
			var err error
			if ownIP {
				response, err = client.GetMyIPJSON(context.Background())
			} else {
				response, err = client.GetIPJSON(context.Background(), ip)
			}
			if err != nil {
				queueRequestError(err, restoreFocus)
				status.Set(translate(locale, "gui.failed"))
				result.Set(guiErrorMessage(err))
				return
			}
			status.Set(translate(locale, "gui.success"))
			result.Set(formatResponse(locale, response))
		}()
	}
	runPortCheck = func(rawPort string, restoreFocus widget.Widget) {
		if _, ok := parsePortInput(rawPort); !ok {
			queueError(translate(locale, "gui.invalid_port"), restoreFocus)
			portStatus.Set(translate(locale, "gui.invalid_port"))
			portResult.Set(translate(locale, "gui.port_validation_hint"))
			return
		}
		portStatus.Set(translate(locale, "gui.port_loading"))
		portResult.Set(translate(locale, "gui.port_loading_detail"))
		go func() {
			response, err := checkPortRequest(context.Background(), client, rawPort)
			if err != nil {
				queueRequestError(err, restoreFocus)
				portStatus.Set(translate(locale, "gui.port_failed"))
				portResult.Set(guiErrorMessage(err))
				return
			}
			portStatus.Set(translate(locale, "gui.port_success"))
			portResult.Set(formatPortResult(locale, response))
		}()
	}
	refreshOwnerTokens := func() {
		tokenStatus.Set(translate(locale, "tui.loading"))
		go func() {
			list, err := client.ListOwnerTokens(context.Background())
			if err != nil {
				tokenStatus.Set(guiErrorMessage(err))
				return
			}
			var summary strings.Builder
			if list.Primary == nil {
				summary.WriteString(translate(locale, "preferences.tokens_new_intro"))
			} else {
				summary.WriteString(translate(locale, "preferences.tokens_primary_heading") + "\n")
				summary.WriteString(list.Primary.Masked + "  " + list.Primary.Status)
			}
			summary.WriteString("\n\n" + translate(locale, "preferences.tokens_linked_heading") + "\n")
			if len(list.Linked) == 0 {
				summary.WriteString(translate(locale, "preferences.tokens_no_linked"))
			} else {
				for _, linked := range list.Linked {
					summary.WriteString("\n" + linked.Name + "  " + linked.Masked + "  " + linked.Status + "  " + linked.ID)
				}
			}
			tokenListText.Set(summary.String())
			tokenStatus.Set(translate(locale, "preferences.tokens_active"))
		}()
	}
	showIssuedSecret := func(action, previous, secret string) {
		if action == "rotated" {
			client.SetBearerToken(secret)
		}
		var saveErr error
		if len(callbacks) > 0 && callbacks[0] != nil {
			saveErr = callbacks[0](action, previous, secret)
		}
		tokenSecret.Set(secret)
		if saveErr != nil {
			tokenStatus.Set(guiErrorMessage(saveErr))
			return
		}
		tokenStatus.Set(translate(locale, "preferences.tokens_shown_once"))
		refreshOwnerTokens()
	}
	issueOwnerToken := func() {
		tokenStatus.Set(translate(locale, "tui.loading"))
		go func() {
			secret, err := client.IssueOwnerToken(context.Background())
			if err != nil {
				tokenStatus.Set(guiErrorMessage(err))
				return
			}
			showIssuedSecret("issued", "", secret)
		}()
	}
	primaryAction := func(action string) {
		tokenStatus.Set(translate(locale, "tui.loading"))
		go func() {
			secret, err := client.PrimaryTokenAction(context.Background(), action)
			if err != nil {
				tokenStatus.Set(guiErrorMessage(err))
				return
			}
			if action == "rotate" {
				showIssuedSecret("rotated", "", secret)
				return
			}
			tokenSecret.Set(secret)
			tokenStatus.Set(translate(locale, "preferences.tokens_shown_once"))
		}()
	}
	createLinkedToken := func() {
		if linkedNameValue == "" {
			tokenStatus.Set(translate(locale, "preferences.tokens_name"))
			return
		}
		tokenStatus.Set(translate(locale, "tui.loading"))
		go func() {
			created, err := client.CreateLinkedToken(context.Background(), api.LinkedTokenCreateRequest{
				Name: linkedNameValue, Scope: linkedScopeValue, Expires: linkedExpiryValue,
			})
			if err != nil {
				tokenStatus.Set(guiErrorMessage(err))
				return
			}
			tokenSecret.Set(created.Token)
			tokenStatus.Set(translate(locale, "preferences.tokens_shown_once"))
			refreshOwnerTokens()
		}()
	}
	linkedAction := func(action string) {
		id := linkedIDValue
		if id == "" {
			tokenStatus.Set(translate(locale, "preferences.tokens_linked_heading"))
			return
		}
		tokenStatus.Set(translate(locale, "tui.loading"))
		go func() {
			var secret string
			var err error
			switch action {
			case "reveal":
				secret, err = client.RevealLinkedToken(context.Background(), id)
			case "rotate":
				secret, err = client.RotateLinkedToken(context.Background(), id)
			case "revoke":
				err = client.RevokeLinkedToken(context.Background(), id)
			case "update":
				_, err = client.UpdateLinkedToken(context.Background(), id, api.LinkedTokenCreateRequest{Name: linkedNameValue, Expires: linkedExpiryValue})
			}
			if err != nil {
				tokenStatus.Set(guiErrorMessage(err))
				return
			}
			if secret != "" {
				tokenSecret.Set(secret)
				tokenStatus.Set(translate(locale, "preferences.tokens_shown_once"))
			} else {
				tokenSecret.Set("")
				tokenStatus.Set(translate(locale, "preferences.tokens_active"))
			}
			refreshOwnerTokens()
		}()
	}
	revokePrimaryToken := func() {
		confirmation := strings.TrimSpace(primaryConfirmValue)
		if confirmation == "" {
			tokenStatus.Set(translate(locale, "preferences.tokens_revoke_primary_confirm"))
			return
		}
		tokenStatus.Set(translate(locale, "tui.loading"))
		go func() {
			_, err := client.RevokePrimaryToken(context.Background(), confirmation)
			if err != nil {
				tokenStatus.Set(guiErrorMessage(err))
				return
			}
			if len(callbacks) > 0 && callbacks[0] != nil {
				if err := callbacks[0]("revoked", "", ""); err != nil {
					tokenStatus.Set(guiErrorMessage(err))
					return
				}
			}
			client.SetBearerToken("")
			tokenSecret.Set("")
			tokenStatus.Set(translate(locale, "preferences.tokens_revoke_primary_success"))
			refreshOwnerTokens()
		}()
	}
	runUpdateCheck := func() {
		updateStatus.Set(translate(locale, "tui.loading"))
		updateResult.Set("")
		go func() {
			result, err := updater.CheckForUpdates(context.Background(), client, version)
			if err != nil {
				updateStatus.Set(translate(locale, "common.error"))
				updateResult.Set(updateCheckMessage(locale, binaryName, result, err))
				return
			}
			updateStatus.Set(translate(locale, "common.success"))
			updateResult.Set(updateCheckMessage(locale, binaryName, result, nil))
		}()
	}
	runUpdateInstall := func() {
		updateStatus.Set(translate(locale, "tui.loading"))
		updateResult.Set("")
		go func() {
			check, err := updater.CheckForUpdates(context.Background(), client, version)
			if err != nil {
				updateStatus.Set(translate(locale, "common.error"))
				updateResult.Set(updateCheckMessage(locale, binaryName, check, err))
				return
			}
			if !check.NeedsUpdate() {
				updateStatus.Set(translate(locale, "common.success"))
				updateResult.Set(updateCheckMessage(locale, binaryName, check, nil))
				return
			}
			if err := updater.DoWithLanguage(context.Background(), client, clientProjectName(), "", version, locale); err != nil {
				updateStatus.Set(translate(locale, "common.error"))
				updateResult.Set(guiErrorMessage(err))
				return
			}
			updateStatus.Set(translate(locale, "common.success"))
			updateResult.Set(translate(locale, "client.updater_complete"))
		}()
	}
	renderWindow = func() {
		isDark := mode == "dark" || (mode == "auto" && window.DarkMode())
		m3 := material3.NewDark(widget.Hex(0x6750A4))
		if !isDark {
			m3 = material3.New(widget.Hex(0x6750A4))
		}
		red, green, blue, alpha := m3.Colors.Background.RGBA8()
		background = [4]float64{float64(red) / 255, float64(green) / 255, float64(blue) / 255, float64(alpha) / 255}
		var root *primitives.BoxWidget
		if showUpdateCheck {
			root = primitives.Box(
				primitives.Text(identityLine).FontSize(20).Bold(),
				primitives.Text(serverLine).FontSize(14),
				primitives.Text(translate(locale, "client.example_update_check")).FontSize(18).Bold(),
				primitives.Text("").ContentSignal(updateStatus).FontSize(14).Bold(),
				primitives.Text("").ContentSignal(updateResult).FontSize(15),
				primitives.HBox(
					button.New(button.TextOpt(translate(locale, "client.example_update_check")), button.OnClick(runUpdateCheck), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(translate(locale, "client.example_update_install")), button.OnClick(func() {
						modal := dialog.New(
							dialog.Title(translate(locale, "client.example_update_install")),
							dialog.Content(primitives.Text(translate(locale, "client.update_prompt"))),
							dialog.Actions(
								dialog.Action{Label: translate(locale, "common.cancel"), Variant: dialog.VariantTextOnly, Default: true},
								dialog.Action{Label: translate(locale, "client.example_update_install"), OnClick: runUpdateInstall},
							),
							dialog.DismissibleOpt(false),
							dialog.EscapeToCloseOpt(true),
						)
						modal.Show(ui.Window().Context())
					}), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				).Gap(12),
				primitives.HBox(
					button.New(button.TextOpt(translate(locale, "gui.lookup_screen_button")), button.OnClick(func() { showUpdateCheck = false; renderWindow() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(themeLabel(locale, mode)), button.OnClick(func() {
					switch mode {
					case "dark":
						setTheme("light")
					case "light":
						setTheme("auto")
					default:
						setTheme("dark")
					}
					}), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				).Gap(12),
			).Padding(32).Gap(16)
		} else if showOwnerTokens {
			root = primitives.Box(
				primitives.Text(identityLine).FontSize(20).Bold(),
				primitives.Text(serverLine).FontSize(14),
				primitives.Text(translate(locale, "preferences.tokens_title")).FontSize(18).Bold(),
				primitives.Text("").ContentSignal(tokenStatus).FontSize(14).Bold(),
				primitives.Text("").ContentSignal(tokenListText).FontSize(14),
				primitives.Text("").ContentSignal(tokenSecret).FontSize(14).FontFamily("monospace"),
				primitives.HBox(
					button.New(button.TextOpt(translate(locale, "preferences.tokens_create")), button.OnClick(issueOwnerToken), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(translate(locale, "preferences.tokens_reveal")), button.OnClick(func() { primaryAction("reveal") }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(translate(locale, "preferences.tokens_rotate")), button.OnClick(func() { primaryAction("rotate") }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(translate(locale, "common.refresh")), button.OnClick(refreshOwnerTokens), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				).Gap(12),
				primitives.Text(translate(locale, "preferences.tokens_linked_create_heading")).FontSize(16).Bold(),
				primitives.Text(translate(locale, "preferences.tokens_name")).FontSize(14).Bold(), tokenNameField,
				primitives.Text(translate(locale, "preferences.tokens_scope")).FontSize(14).Bold(), linkedScopeField,
				primitives.Text(translate(locale, "preferences.tokens_expiry")+" (never, 7d, 30d, 90d, 1y)").FontSize(14).Bold(), linkedExpiryField,
				button.New(button.TextOpt(translate(locale, "preferences.tokens_create")), button.OnClick(createLinkedToken), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				primitives.Text(translate(locale, "preferences.tokens_linked_heading")).FontSize(16).Bold(),
				primitives.Text(translate(locale, "preferences.tokens_name_example")).FontSize(13), linkedIDField,
				primitives.HBox(
					button.New(button.TextOpt(translate(locale, "preferences.tokens_reveal")), button.OnClick(func() { linkedAction("reveal") }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(translate(locale, "preferences.tokens_rotate")), button.OnClick(func() { linkedAction("rotate") }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(translate(locale, "preferences.tokens_save")), button.OnClick(func() { linkedAction("update") }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(translate(locale, "preferences.tokens_revoke")), button.OnClick(func() { linkedAction("revoke") }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				).Gap(12),
				primitives.Text(translate(locale, "preferences.tokens_revoke_primary")).FontSize(16).Bold(),
				primitives.Text(translate(locale, "preferences.tokens_revoke_primary_confirm")).FontSize(13), primaryConfirmField,
				button.New(button.TextOpt(translate(locale, "preferences.tokens_revoke_primary_action")), button.OnClick(revokePrimaryToken), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				primitives.HBox(
					button.New(button.TextOpt(translate(locale, "gui.lookup_screen_button")), button.OnClick(func() { showOwnerTokens = false; renderWindow() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(themeLabel(locale, mode)), button.OnClick(func() {
						switch mode {
						case "dark":
							setTheme("light")
						case "light":
							setTheme("auto")
						default:
							setTheme("dark")
						}
					}), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				).Gap(12),
			).Padding(32).Gap(12)
		} else if showPortCheck {
			var portCheckButton *button.Widget
			portCheckButton = button.New(button.TextOpt(translate(locale, "gui.port_check_button")), button.OnClick(func() { runPortCheck(portInputValue, portCheckButton) }), button.PainterOpt(material3.ButtonPainter{Theme: m3}))
			root = primitives.Box(
				primitives.Text(identityLine).FontSize(20).Bold(),
				primitives.Text(serverLine).FontSize(14),
				primitives.Text(translate(locale, "gui.port_title")).FontSize(17).Bold(),
				primitives.Text(translate(locale, "gui.port_label")).FontSize(15).Bold(),
				portField,
				primitives.HBox(
					portCheckButton,
					button.New(button.TextOpt(translate(locale, "gui.lookup_screen_button")), button.OnClick(func() { showPortCheck = false; renderWindow() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(themeLabel(locale, mode)), button.OnClick(func() {
						switch mode {
						case "dark":
							setTheme("light")
						case "light":
							setTheme("auto")
						default:
							setTheme("dark")
						}
					}), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				).Gap(12),
				primitives.Text("").ContentSignal(portStatus).FontSize(14).Bold(),
				primitives.Text("").ContentSignal(portResult).FontSize(15).FontFamily("monospace"),
				primitives.Text(translate(locale, "gui.keyboard_hint")).FontSize(12),
			).Padding(32).Gap(16)
		} else {
			var lookupButton *button.Widget
			var myIPButton *button.Widget
			lookupButton = button.New(button.TextOpt(translate(locale, "gui.lookup_button")), button.OnClick(func() { lookup(false, lookupButton) }), button.PainterOpt(material3.ButtonPainter{Theme: m3}))
			myIPButton = button.New(button.TextOpt(translate(locale, "gui.my_ip_button")), button.OnClick(func() { lookup(true, myIPButton) }), button.PainterOpt(material3.ButtonPainter{Theme: m3}))
			root = primitives.Box(
				primitives.Text(identityLine).FontSize(20).Bold(),
				primitives.Text(serverLine).FontSize(14),
				primitives.Text(translate(locale, "gui.subtitle")).FontSize(15),
				primitives.Text(translate(locale, "gui.lookup_label")).FontSize(15).Bold(),
				field,
				primitives.HBox(
					lookupButton,
					myIPButton,
					button.New(button.TextOpt(translate(locale, "gui.port_screen_button")), button.OnClick(func() { showPortCheck = true; renderWindow() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(translate(locale, "preferences.tokens_title")), button.OnClick(func() { showOwnerTokens = true; refreshOwnerTokens(); renderWindow() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				).Gap(12),
				primitives.HBox(
					button.New(button.TextOpt(translate(locale, "client.example_update_check")), button.OnClick(func() { showUpdateCheck = true; updateStatus.Set(translate(locale, "gui.ready")); updateResult.Set(""); renderWindow() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
					button.New(button.TextOpt(themeLabel(locale, mode)), button.OnClick(func() {
						switch mode {
						case "dark":
							setTheme("light")
						case "light":
							setTheme("auto")
						default:
							setTheme("dark")
						}
					}), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: m3})),
				).Gap(12),
				primitives.Text("").ContentSignal(status).FontSize(14).Bold(),
				primitives.Text("").ContentSignal(result).FontSize(15).FontFamily("monospace"),
				primitives.Text(translate(locale, "gui.keyboard_hint")).FontSize(12),
			).Padding(32).Gap(16)
		}
		ui.SetRoot(root)
	}
	renderWindow()

	err = window.Run(func(cc *gg.Context, width, height int) {
		if mode == "auto" && lastDark != window.DarkMode() {
			lastDark = window.DarkMode()
			renderWindow()
		}
		if width <= 0 || height <= 0 {
			return
		}
		errorMu.Lock()
		request := pendingError
		pendingError = nil
		errorMu.Unlock()
		if request != nil {
			showGUIErrorDialog(ui.Window().Context(), locale, request.message, request.focus)
		}
		ui.Frame()
		cc.SetRGBA(background[0], background[1], background[2], background[3])
		cc.DrawRectangle(0, 0, float64(width), float64(height))
		cc.Fill()
		ui.Window().DrawTo(render.NewCanvas(cc, width, height))
	})
	return err
}

func parsePortInput(value string) (uint64, bool) {
	port, err := strconv.ParseUint(strings.TrimSpace(value), 10, 16)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

type portChecker interface {
	CheckPort(context.Context, uint64) (*api.PortCheckResponse, error)
}

func checkPortRequest(ctx context.Context, client portChecker, value string) (*api.PortCheckResponse, error) {
	port, ok := parsePortInput(value)
	if !ok {
		return nil, fmt.Errorf("port must be between 1 and 65535")
	}
	return client.CheckPort(ctx, port)
}

func formatPortResult(locale string, response *api.PortCheckResponse) string {
	status := translate(locale, "gui.port_unreachable")
	if response.Reachable {
		status = translate(locale, "gui.port_reachable")
	}
	return fmt.Sprintf("%s: %s\n%s: %d\n%s: %s",
		translate(locale, "gui.field_ip"), response.IP,
		translate(locale, "gui.port_label"), response.Port,
		translate(locale, "gui.port_status_label"), status)
}

func guiErrorMessage(err error) string {
	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		if message := apiErr.ResponseMessage(); message != "" {
			return message
		}
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

func showGUIErrorDialog(ctx widget.Context, locale, message string, restoreFocus widget.Widget) *dialog.Widget {
	modal := dialog.New(
		dialog.Title(translate(locale, "gui.error_title")),
		dialog.Content(primitives.Text(message)),
		dialog.Actions(dialog.Action{Label: translate(locale, "gui.dismiss"), Default: true}),
		dialog.DismissibleOpt(false),
		dialog.EscapeToCloseOpt(true),
		dialog.OnClose(func() {
			if restoreFocus != nil {
				ctx.RequestFocus(restoreFocus)
			}
		}),
	)
	modal.Show(ctx)
	return modal
}

// LaunchSetupWizard presents the first-run connection form. The caller saves
// the returned values only after the user confirms a successful connection.
func LaunchSetupWizard(locale, _ string, defaultServer string) (string, string, bool, bool, bool, error) {
	window, err := newGUIWindow(translate(locale, "gui.setup_title"), 680, 640)
	if err != nil {
		return "", "", false, false, false, err
	}
	dark := window.DarkMode()
	theme := material3.NewDark(widget.Hex(0x6750A4))
	if !dark {
		theme = material3.New(widget.Hex(0x6750A4))
	}
	background := theme.Colors.Background
	ui := app.New(app.WithWindowProvider(window), app.WithPlatformProvider(window), app.WithEventSource(window))
	server, token := defaultServer, ""
	saveConfig, setDefault, confirmed := true, false, false
	showAutostart := AutostartSupported()
	autostartEnabled := showAutostart && AutostartEnabled()
	autostartPending := false
	var setupMu sync.Mutex
	status := state.NewSignal(translate(locale, "gui.setup_intro"))
	serverField := textfield.New(
		textfield.Placeholder(translate(locale, "gui.server_placeholder")),
		textfield.A11yLabel(translate(locale, "gui.server_label")),
		textfield.Validation(func(value string) string {
			if value != "" && !validServerURL(normalizeServerURL(value)) {
				return translate(locale, "gui.invalid_server")
			}
			return ""
		}),
		textfield.OnChange(func(value string) {
			setupMu.Lock()
			server, confirmed = strings.TrimSpace(value), false
			setupMu.Unlock()
			status.Set(translate(locale, "gui.setup_intro"))
		}),
	)
	tokenField := textfield.New(
		textfield.Placeholder(translate(locale, "gui.token_placeholder")),
		textfield.A11yLabel(translate(locale, "gui.token_label")),
		textfield.InputTypeOpt(textfield.TypePassword),
		textfield.OnChange(func(value string) {
			setupMu.Lock()
			token, confirmed = value, false
			setupMu.Unlock()
			status.Set(translate(locale, "gui.setup_intro"))
		}),
	)
	var renderForm func()
	renderForm = func() {
		ui.SetRoot(primitives.Box(
			primitives.Text(translate(locale, "gui.setup_title")).FontSize(26).Bold(),
			primitives.Text("").ContentSignal(status).FontSize(15),
			primitives.Text(translate(locale, "gui.server_label")).FontSize(15).Bold(), serverField,
			primitives.Text(translate(locale, "gui.token_label")).FontSize(15).Bold(), tokenField,
			button.New(button.TextOpt(saveLabel(locale, saveConfig)), button.OnClick(func() { saveConfig = !saveConfig; renderForm() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: theme})),
			button.New(button.TextOpt(defaultLabel(locale, setDefault)), button.OnClick(func() { setDefault = !setDefault; renderForm() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: theme})),
			button.New(button.TextOpt(autostartLabel(locale, autostartEnabled)), button.OnClick(func() { autostartEnabled = !autostartEnabled; autostartPending = true; renderForm() }), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: theme})),
			primitives.HBox(
				button.New(button.TextOpt(translate(locale, "gui.test_connection")), button.OnClick(func() {
					setupMu.Lock()
					base, tokenSnapshot := normalizeServerURL(server), token
					confirmed = false
					setupMu.Unlock()
					if !validServerURL(base) {
						status.Set(translate(locale, "gui.invalid_server"))
						return
					}
					status.Set(translate(locale, "gui.testing"))
					go func() {
						discovery, err := api.NewAPIClient(base, "", commonversion.UserAgent(), locale).Autodiscover(context.Background())
						apiVersion := "v1"
						if err == nil && discovery.APIVersion != "" {
							apiVersion = discovery.APIVersion
						}
						var req *http.Request
						if err == nil {
							req, err = newLocalizedRequest(http.MethodGet, base+api.VersionedAPIPath(apiVersion, "server/healthz"), locale, commonversion.UserAgent(), tokenSnapshot)
						}
						if err == nil {
							req.Header.Set("Accept", "application/json")
							response, requestErr := httpretry.Do(context.Background(), &http.Client{Timeout: 10 * time.Second}, req, 3, time.Second, true)
							if requestErr != nil {
								err = requestErr
							} else {
								defer response.Body.Close()
								if response.StatusCode < 200 || response.StatusCode >= 300 {
									err = fmt.Errorf("%s", i18n.TranslateFormat(locale, "gui.http_error", "status", fmt.Sprint(response.StatusCode)))
								}
							}
						}
						if err == nil && tokenSnapshot != "" {
							checkReq, checkErr := newLocalizedRequest(http.MethodGet, base+api.VersionedAPIPath(apiVersion, "server/auth/check"), locale, commonversion.UserAgent(), tokenSnapshot)
							if checkErr == nil {
								checkResponse, requestErr := httpretry.Do(context.Background(), &http.Client{Timeout: 10 * time.Second}, checkReq, 3, time.Second, true)
								if requestErr != nil {
									checkErr = requestErr
								} else {
									_ = checkResponse.Body.Close()
									if checkResponse.StatusCode != http.StatusOK {
										checkErr = fmt.Errorf("invalid token")
									}
								}
							}
							err = checkErr
						}
						if err != nil {
							status.Set(fmt.Sprintf("%s: %v", translate(locale, "gui.failed"), err))
							return
						}
						setupMu.Lock()
						stillCurrent := normalizeServerURL(server) == base && token == tokenSnapshot
						if stillCurrent {
							confirmed = true
						}
						setupMu.Unlock()
						if stillCurrent {
							status.Set(translate(locale, "gui.connected"))
						} else {
							status.Set(translate(locale, "gui.setup_intro"))
						}
					}()
				}), button.PainterOpt(material3.ButtonPainter{Theme: theme})),
				button.New(button.TextOpt(translate(locale, "gui.continue")), button.DisabledFn(func() bool {
					setupMu.Lock()
					defer setupMu.Unlock()
					return !confirmed
				}), button.OnClick(func() {
					setupMu.Lock()
					canContinue := confirmed
					setupMu.Unlock()
					if canContinue {
						if showAutostart && autostartPending {
							if autostartErr := SetAutostartEnabled(autostartEnabled); autostartErr != nil {
								log.Printf("WARN client GUI: %s", i18n.TranslateFormat(locale, "gui.autostart_warning", "error", autostartErr.Error()))
								autostartEnabled = AutostartEnabled()
								autostartPending = false
								status.Set(i18n.TranslateFormat(locale, "gui.autostart_warning", "error", autostartErr.Error()))
								renderForm()
								return
							}
							autostartPending = false
						}
						window.Close()
					}
				}), button.PainterOpt(material3.ButtonPainter{Theme: theme})),
				button.New(button.TextOpt(translate(locale, "gui.cancel")), button.OnClick(func() {
					setupMu.Lock()
					confirmed = false
					setupMu.Unlock()
					window.Close()
				}), button.VariantOpt(button.Outlined), button.PainterOpt(material3.ButtonPainter{Theme: theme})),
			).Gap(12),
		).Padding(32).Gap(16))
	}
	renderForm()
	err = window.Run(func(cc *gg.Context, w, h int) {
		if dark != window.DarkMode() {
			dark = window.DarkMode()
			theme = material3.NewDark(widget.Hex(0x6750A4))
			if !dark {
				theme = material3.New(widget.Hex(0x6750A4))
			}
			background = theme.Colors.Background
			renderForm()
		}
		if w <= 0 || h <= 0 {
			return
		}
		ui.Frame()
		red, green, blue, alpha := background.RGBA8()
		cc.SetRGBA(float64(red)/255, float64(green)/255, float64(blue)/255, float64(alpha)/255)
		cc.DrawRectangle(0, 0, float64(w), float64(h))
		cc.Fill()
		ui.Window().DrawTo(render.NewCanvas(cc, w, h))
	})
	setupMu.Lock()
	serverResult, tokenResult, confirmedResult := normalizeServerURL(server), token, confirmed
	setupMu.Unlock()
	return serverResult, tokenResult, saveConfig, setDefault, confirmedResult, err
}

func saveLabel(locale string, enabled bool) string {
	key := "gui.save_disabled"
	if enabled {
		key = "gui.save_enabled"
	}
	return translate(locale, key)
}

func defaultLabel(locale string, enabled bool) string {
	key := "gui.default_disabled"
	if enabled {
		key = "gui.default_enabled"
	}
	return translate(locale, key)
}

func autostartLabel(locale string, enabled bool) string {
	key := "gui.autostart_disabled"
	if enabled {
		key = "gui.autostart_enabled"
	}
	return translate(locale, key)
}

func normalizeServerURL(value string) string {
	value = strings.TrimSpace(value)
	if value != "" && !strings.HasPrefix(value, "http://") && !strings.HasPrefix(value, "https://") {
		value = "https://" + value
	}
	return strings.TrimSuffix(value, "/")
}

func validServerURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

func translate(locale, key string) string { return i18n.Translate(locale, key) }

func themeLabel(locale, mode string) string {
	key := "gui.theme_auto"
	if mode == "dark" {
		key = "gui.theme_dark"
	} else if mode == "light" {
		key = "gui.theme_light"
	}
	return translate(locale, key)
}

func formatResponse(locale string, response *api.IPResponse) string {
	rows := []string{
		translate(locale, "gui.field_ip") + ": " + response.IP,
		translate(locale, "gui.field_country") + ": " + response.Country,
		translate(locale, "gui.field_city") + ": " + response.City,
		translate(locale, "gui.field_region") + ": " + response.RegionName,
		translate(locale, "gui.field_postal") + ": " + response.PostalCode,
		translate(locale, "gui.field_timezone") + ": " + response.Timezone,
		translate(locale, "gui.field_asn") + ": " + response.ASN + " " + response.ASNOrg,
		translate(locale, "gui.field_hostname") + ": " + response.Hostname,
		translate(locale, "gui.field_coordinates") + ": " + fmt.Sprintf("%g, %g", response.Latitude, response.Longitude),
	}
	rows = appendOptionalFlag(locale, rows, "gui.field_country_eu", response.CountryEU)
	rows = appendOptionalFlag(locale, rows, "gui.field_vpn", response.IsVPN)
	rows = appendOptionalFlag(locale, rows, "gui.field_proxy", response.IsProxy)
	rows = appendOptionalFlag(locale, rows, "gui.field_tor", response.IsTor)
	rows = appendOptionalFlag(locale, rows, "gui.field_tor_hidden_service", response.IsTorHiddenService)
	return strings.Join(rows, "\n")
}

func appendOptionalFlag(locale string, rows []string, label string, value *bool) []string {
	if value == nil {
		return rows
	}
	status := translate(locale, "gui.no")
	if *value {
		status = translate(locale, "gui.yes")
	}
	return append(rows, translate(locale, label)+": "+status)
}
