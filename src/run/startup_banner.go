package run

import (
	"net"
	"net/url"
	"strconv"

	"github.com/apimgr/ipgaze/src/netutil"
)

func serverStartupBannerURLs(httpListener, httpsListener net.Listener) []string {
	baseURL, ok := netutil.BuildStartupURL("")
	if !ok {
		return nil
	}
	return serverStartupBannerURLsFrom(baseURL, httpListener, httpsListener)
}

func serverStartupBannerURLsFrom(baseURL string, httpListener, httpsListener net.Listener) []string {
	base, err := url.Parse(baseURL)
	if err != nil || base.Hostname() == "" || net.ParseIP(base.Hostname()) != nil {
		return nil
	}
	listeners := []struct {
		listener net.Listener
		scheme   string
	}{
		{listener: httpListener, scheme: "http"},
		{listener: httpsListener, scheme: "https"},
	}
	urls := make([]string, 0, len(listeners))
	for _, item := range listeners {
		if item.listener == nil {
			continue
		}
		_, port, err := net.SplitHostPort(item.listener.Addr().String())
		if err != nil {
			continue
		}
		baseCopy := *base
		baseCopy.Scheme = item.scheme
		if (item.scheme == "http" && port == "80") || (item.scheme == "https" && port == "443") {
			baseCopy.Host = baseCopy.Hostname()
		} else {
			baseCopy.Host = net.JoinHostPort(baseCopy.Hostname(), port)
		}
		urls = append(urls, baseCopy.String())
	}
	return urls
}

func serverListenerPorts(listeners ...net.Listener) []string {
	ports := make([]string, 0, len(listeners))
	for _, listener := range listeners {
		if listener == nil {
			continue
		}
		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err == nil {
			if _, err := strconv.ParseUint(port, 10, 16); err == nil {
				ports = append(ports, port)
			}
		}
	}
	return ports
}
