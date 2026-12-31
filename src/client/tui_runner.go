package main

import (
	"context"

	tea "charm.land/bubbletea/v2"
	"github.com/apimgr/ipgaze/src/client/api"
	cliout "github.com/apimgr/ipgaze/src/client/cli"
	"github.com/apimgr/ipgaze/src/client/setup"
	"github.com/apimgr/ipgaze/src/client/tui"
)

// runTUI launches the bubbletea TUI, fetching the caller's IP in the background.
// Falls back to formatted CLI output if the TUI fails to start.
func runTUI(ctx context.Context, client *api.APIClient, out *cliout.Output, cfg *setup.CLIConfig, binaryName, version, serverURL, lang string) {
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
