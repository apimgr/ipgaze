package banner

import (
	"io"
	"net"
	"os"
	"strings"

	common "github.com/apimgr/ipgaze/src/common/banner"
	"github.com/apimgr/ipgaze/src/common/i18n"
	applog "github.com/apimgr/ipgaze/src/log"
)

// ServerBannerInfo contains the resolved values shown in the server startup banner.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	RunUser         string
	RunGroup        string
	GlobalIP        string
	GlobalIPv6      string
	Port            string
	ListenerPorts   []string
	Lang            string
	ColorFlag       string
}

func serverBanner(info ServerBannerInfo) common.Banner {
	translate := func(key string) string {
		value := i18n.Translate(info.Lang, key)
		if value == key {
			return key
		}
		return value
	}
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "debug") || strings.Contains(info.AppMode, " [debugging]") {
		modeIcon = "🐛"
	} else if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	identity := strings.TrimSpace(info.RunUser + " " + info.RunGroup)
	lines := []common.Line{
		{Plain: info.AppName + ": " + info.Version, Fancy: "🚀 " + info.AppName + ": 📦 " + info.Version},
		{Plain: translate("cli.running_in_mode_label") + ": " + info.AppMode, Fancy: modeIcon + " " + translate("cli.running_in_mode_label") + ": " + info.AppMode},
		{Plain: translate("cli.banner_running_as_label") + ": " + identity},
	}
	addresses := make([]string, 0, 2)
	if info.GlobalIP != "" {
		addresses = append(addresses, info.GlobalIP)
	}
	if info.GlobalIPv6 != "" {
		addresses = append(addresses, info.GlobalIPv6)
	}
	ports := info.ListenerPorts
	if len(ports) == 0 && info.Port != "" {
		ports = []string{info.Port}
	}
	for _, port := range ports {
		for _, address := range addresses {
			if port == "" {
				continue
			}
			lines = append(lines, common.Line{
				Icon:  "📡",
				Plain: translate("cli.banner_listening_label") + ": " + net.JoinHostPort(address, port),
			})
		}
	}
	if info.OnionURL != "" {
		lines = append(lines, common.Line{Icon: "🧅", Plain: info.OnionURL})
	}
	if info.I2PURL != "" {
		lines = append(lines, common.Line{Icon: "🔗", Plain: info.I2PURL})
	}
	if info.SMTPAddress != "" {
		lines = append(lines, common.Line{Icon: "📧", Plain: translate("cli.banner_smtp_label") + ": " + info.SMTPAddress})
	}
	for _, url := range info.URLs {
		icon := "🌐"
		if strings.HasPrefix(strings.ToLower(url), "https://") {
			icon = "🔐"
		}
		lines = append(lines, common.Line{Icon: icon, Plain: url})
	}
	if info.AdminToken != "" {
		lines = append(lines, common.Line{
			Plain: translate("cli.banner_admin_token_label") + ": " + info.AdminToken + " (" + translate("cli.banner_shown_once") + ")",
		})
	}
	lines = append(lines, common.Line{
		Icon:  "✅",
		Plain: translate("cli.banner_started_label") + " " + info.StartupDatetime,
	})
	micro := info.AppName
	if len(info.URLs) > 0 {
		micro += " " + info.URLs[0]
	}
	return common.Banner{
		Groups:     [][]common.Line{lines},
		Micro:      micro,
		MicroToken: info.AdminToken,
		ColorFlag:  info.ColorFlag,
	}
}

// PrintServerStartupBanner writes the resolved server banner once through the shared renderer.
func PrintServerStartupBanner(info ServerBannerInfo) error {
	return PrintServerStartupConsole(info, nil, nil)
}

// PrintServerStartupConsole writes startup events and the banner as one ordered console block.
func PrintServerStartupConsole(info ServerBannerInfo, before, after []string) error {
	var output strings.Builder
	for _, line := range before {
		output.WriteString(line)
		output.WriteByte('\n')
	}
	output.WriteString(common.Render(serverBanner(info)))
	for _, line := range after {
		output.WriteString(line)
		output.WriteByte('\n')
	}
	return writeStartupConsole(os.Stdout, output.String())
}

func writeStartupConsole(writer io.Writer, output string) error {
	applog.ConsoleMu.Lock()
	defer applog.ConsoleMu.Unlock()
	written, err := writer.Write([]byte(output))
	if err != nil {
		return err
	}
	if written != len(output) {
		return io.ErrShortWrite
	}
	return nil
}
