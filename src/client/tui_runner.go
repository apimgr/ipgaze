package main

import (
	"context"
	"fmt"

	tea "charm.land/bubbletea/v2"
	"github.com/apimgr/ipgaze/src/client/api"
	cliout "github.com/apimgr/ipgaze/src/client/cli"
	"github.com/apimgr/ipgaze/src/client/setup"
	"github.com/apimgr/ipgaze/src/client/tui"
	"github.com/apimgr/ipgaze/src/client/updater"
	"github.com/apimgr/ipgaze/src/common/i18n"
)

// runTUI launches the bubbletea TUI, fetching the caller's IP in the background.
// Falls back to formatted CLI output if the TUI fails to start.
func runTUI(ctx context.Context, client *api.APIClient, out *cliout.Output, cfg *setup.CLIConfig, binaryName, version, serverURL, lang, configPath string, externalToken bool) {
	m := tui.NewModelWithIdentityHeaderAndLang(binaryName, version, serverURL, lang)
	m.SetLookupCommand(func(address string) tea.Cmd {
		return func() tea.Msg {
			response, err := client.GetIPJSON(ctx, address)
			if err != nil {
				return tui.IPErrorMsg{Err: err}
			}
			return tui.IPResultMsg{Data: toTUIIPData(response)}
		}
	})
	m.SetPortCheckCommand(func(port uint64) tea.Cmd {
		return func() tea.Msg {
			response, err := client.CheckPort(ctx, port)
			if err != nil {
				return tui.PortCheckErrorMsg{Err: err}
			}
			return tui.PortCheckResultMsg{Data: &tui.PortCheckData{
				IP:        response.IP,
				Port:      response.Port,
				Reachable: response.Reachable,
			}}
		}
	})
	m.SetUpdateCheckCommand(func() tea.Cmd {
		return func() tea.Msg {
			result, err := updater.CheckForUpdates(ctx, client, version)
			if err != nil {
				return tui.UpdateCheckResultMsg{Err: err}
			}
			message := i18n.Translate(lang, "client.update_up_to_date")
			if result.NeedsUpdate() {
				message = i18n.TranslateFormat(lang, "client.update_available", "current", result.Current, "available", result.Available)
			} else if result.BelowMin {
				message = i18n.TranslateFormat(lang, "client.err_cli_too_old", "version", result.MinVersion, "binary", binaryName)
			}
			return tui.UpdateCheckResultMsg{Message: message}
		}
	})
	m.SetUpdateInstallCommand(func() tea.Cmd {
		return func() tea.Msg {
			result, err := updater.CheckForUpdates(ctx, client, version)
			if err != nil {
				return tui.UpdateInstallResultMsg{Err: err}
			}
			if !result.NeedsUpdate() {
				message := i18n.Translate(lang, "client.update_up_to_date")
				if result.BelowMin {
					message = i18n.TranslateFormat(lang, "client.err_cli_too_old", "version", result.MinVersion, "binary", binaryName)
				}
				return tui.UpdateInstallResultMsg{Message: message}
			}
			if err := updater.DoWithLanguage(ctx, client, projectName, "", version, lang); err != nil {
				return tui.UpdateInstallResultMsg{Err: err}
			}
			return tui.UpdateInstallResultMsg{Message: i18n.Translate(lang, "client.updater_complete")}
		}
	})
	persistOwnerToken := ownerTokenPersistenceCallback(client, cfg, configPath, lang, externalToken)
	m.SetOwnerTokenCommands(tui.OwnerTokenCommands{
		Load: func() tea.Cmd {
			return func() tea.Msg {
				list, err := client.ListOwnerTokens(ctx)
				return tui.OwnerTokenListResultMsg{List: list, Err: err}
			}
		},
		Issue: func() tea.Cmd {
			return func() tea.Msg {
				token, err := client.IssueOwnerToken(ctx)
				if err == nil {
					err = persistOwnerToken("issued", "", token)
				}
				return tui.OwnerTokenSecretResultMsg{Token: token, Action: "issued", Err: err}
			}
		},
		Primary: func(action string) tea.Cmd {
			return func() tea.Msg {
				token, err := client.PrimaryTokenAction(ctx, action)
				if err == nil && action == "rotate" {
					previous := ""
					if cfg != nil {
						previous = cfg.Auth.Token
					}
					err = persistOwnerToken("rotated", previous, token)
				}
				return tui.OwnerTokenSecretResultMsg{Token: token, Action: action, Err: err}
			}
		},
		CreateLinked: func(name, scope, expires string) tea.Cmd {
			return func() tea.Msg {
				response, err := client.CreateLinkedToken(ctx, api.LinkedTokenCreateRequest{Name: name, Scope: scope, Expires: expires})
				if err != nil {
					return tui.OwnerTokenSecretResultMsg{Action: "linked_created", Err: err}
				}
				return tui.OwnerTokenSecretResultMsg{Token: response.Token, Action: "linked_created"}
			}
		},
		Linked: func(id, action string) tea.Cmd {
			return func() tea.Msg {
				var token string
				var err error
				switch action {
				case "reveal":
					token, err = client.RevealLinkedToken(ctx, id)
				case "rotate":
					token, err = client.RotateLinkedToken(ctx, id)
				default:
					err = fmt.Errorf("unsupported linked token action %q", action)
				}
				return tui.OwnerTokenSecretResultMsg{Token: token, Action: "linked_" + action, Err: err}
			}
		},
		UpdateLinked: func(id, name, expires string) tea.Cmd {
			return func() tea.Msg {
				_, err := client.UpdateLinkedToken(ctx, id, api.LinkedTokenCreateRequest{Name: name, Expires: expires})
				return tui.OwnerTokenMutationResultMsg{Message: "linked_updated", Err: err}
			}
		},
		RevokePrimary: func(last4 string) tea.Cmd {
			return func() tea.Msg {
				_, err := client.RevokePrimaryToken(ctx, last4)
				if err == nil {
					previous := ""
					if cfg != nil {
						previous = cfg.Auth.Token
					}
					err = persistOwnerToken("revoked", previous, "")
				}
				return tui.OwnerTokenMutationResultMsg{Message: "primary_revoked", Err: err}
			}
		},
		RevokeLinked: func(id string) tea.Cmd {
			return func() tea.Msg {
				err := client.RevokeLinkedToken(ctx, id)
				return tui.OwnerTokenMutationResultMsg{Message: "linked_revoked", Err: err}
			}
		},
	})

	// Fetch the default IP view asynchronously while the user chooses a menu item.
	fetchCmd := func() tea.Msg {
		resp, err := client.GetMyIPJSON(ctx)
		if err != nil {
			return tui.IPErrorMsg{Err: err}
		}
		return tui.IPResultMsg{Data: toTUIIPData(resp)}
	}

	// Attach the fetch command so the TUI starts it alongside the spinner.
	_ = m.Init()

	if err := tui.RunWithCmd(m, fetchCmd); err != nil {
		// TUI failed — fall back to formatted output.
		resp, apiErr := client.GetMyIPJSON(ctx)
		if apiErr != nil {
			out.PrintError("%v", apiErr)
			return
		}
		printFormatted(resp)
	}
}

func toTUIIPData(response *api.IPResponse) *tui.IPData {
	if response == nil {
		return nil
	}
	return &tui.IPData{
		IP:                 response.IP,
		Hostname:           response.Hostname,
		Country:            response.Country,
		CountryISO:         response.CountryISO,
		CountryEU:          response.CountryEU,
		City:               response.City,
		RegionName:         response.RegionName,
		RegionCode:         response.RegionCode,
		ASN:                response.ASN,
		ASNOrg:             response.ASNOrg,
		Latitude:           response.Latitude,
		Longitude:          response.Longitude,
		Timezone:           response.Timezone,
		PostalCode:         response.PostalCode,
		IsVPN:              response.IsVPN,
		IsProxy:            response.IsProxy,
		IsTor:              response.IsTor,
		IsTorHiddenService: response.IsTorHiddenService,
	}
}
