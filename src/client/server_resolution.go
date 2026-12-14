package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/client/api"
	"github.com/apimgr/ipgaze/src/client/setup"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
)

type serverCandidate struct {
	source   string
	url      string
	explicit bool
	buildErr error
}

type serverResolutionError struct {
	source   string
	url      string
	explicit bool
	tried    []string
	err      error
}

func (e *serverResolutionError) Unwrap() error { return e.err }

func isExplicitServerResolutionError(err error) bool {
	var resolutionErr *serverResolutionError
	return errors.As(err, &resolutionErr) && resolutionErr.explicit
}

func clientServerEnvironment() map[string]string {
	return map[string]string{
		"IPGAZE_SERVER_PRIMARY": os.Getenv("IPGAZE_SERVER_PRIMARY"),
		"DOMAIN":                os.Getenv("DOMAIN"),
		"PORT":                  os.Getenv("PORT"),
	}
}

func (e *serverResolutionError) Error() string {
	if e.explicit {
		return fmt.Sprintf("%s server %q failed the /api/autodiscover check", e.source, safeServerURL(e.url))
	}
	if len(e.tried) == 0 {
		return "no server URL is configured; set --server, IPGAZE_SERVER_PRIMARY, DOMAIN, or server.primary"
	}
	return fmt.Sprintf("no %s server passed /api/autodiscover; tried %s", projectName, strings.Join(e.tried, ", "))
}

func safeServerURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[invalid URL]"
	}
	if u.User != nil {
		u.User = url.User("xxxxx")
	}
	if u.RawQuery != "" {
		query := u.Query()
		for key := range query {
			query.Set(key, "xxxxx")
		}
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func validServerCandidateURL(raw string) bool {
	if !setup.ValidateServerURL(raw) {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

func serverCandidates(flagURL string, cfg *setup.CLIConfig, officialSite string, env map[string]string) []serverCandidate {
	var candidates []serverCandidate
	appendURL := func(source, value string, explicit bool) {
		value = strings.TrimSpace(value)
		if value != "" {
			candidates = append(candidates, serverCandidate{source: source, url: strings.TrimRight(value, "/"), explicit: explicit})
		}
	}
	appendURL("--server", flagURL, true)
	appendURL("IPGAZE_SERVER_PRIMARY", env["IPGAZE_SERVER_PRIMARY"], true)
	if domain := strings.TrimSpace(env["DOMAIN"]); domain != "" {
		candidate := serverCandidate{source: "DOMAIN/PORT", explicit: true}
		candidate.url, candidate.buildErr = serverURLFromDomain(domain, strings.TrimSpace(env["PORT"]))
		if candidate.buildErr != nil {
			candidate.url = fmt.Sprintf("DOMAIN=%q PORT=%q", domain, strings.TrimSpace(env["PORT"]))
		}
		candidates = append(candidates, candidate)
	}
	if cfg != nil {
		appendURL("server.primary", cfg.Server.Primary, false)
	}
	appendURL("OfficialSite", officialSite, false)
	return candidates
}

func serverURLFromDomain(domain, port string) (string, error) {
	fullURL := strings.Contains(domain, "://")
	if !fullURL {
		scheme := "https"
		if port == "80" {
			scheme = "http"
		}
		domain = scheme + "://" + strings.TrimRight(domain, "/")
	}
	u, err := url.Parse(domain)
	if err != nil || !setup.ValidateServerURL(domain) {
		return "", fmt.Errorf("invalid DOMAIN URL")
	}
	if port != "" && !fullURL {
		portNumber, parseErr := strconv.Atoi(port)
		if parseErr != nil || portNumber < 1 || portNumber > 65535 {
			return "", fmt.Errorf("invalid PORT value")
		}
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), port)
		}
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func checkServerCandidate(ctx context.Context, candidate serverCandidate, timeout string) error {
	if candidate.buildErr != nil {
		return candidate.buildErr
	}
	if !validServerCandidateURL(candidate.url) {
		return fmt.Errorf("invalid server URL")
	}
	client := api.NewAPIClient(candidate.url, "", commonversion.UserAgent(), "")
	if duration, err := time.ParseDuration(timeout); err == nil {
		client.SetTimeout(duration)
	}
	discovery, err := client.Autodiscover(ctx)
	if err != nil {
		return err
	}
	if !discovery.OK || discovery.Name != projectName {
		return fmt.Errorf("discovery name %q does not identify %s", discovery.Name, projectName)
	}
	return nil
}

func resolveServerAddress(ctx context.Context, flagURL string, cfg *setup.CLIConfig, officialSite string, env map[string]string) (string, []string, error) {
	var tried []string
	seen := make(map[string]struct{})
	timeout := "10s"
	if cfg != nil && strings.TrimSpace(cfg.Server.Timeout) != "" {
		timeout = cfg.Server.Timeout
	}
	for _, candidate := range serverCandidates(flagURL, cfg, officialSite, env) {
		if candidate.url != "" {
			if _, exists := seen[candidate.url]; exists {
				continue
			}
			seen[candidate.url] = struct{}{}
		}
		tried = append(tried, candidate.source+"="+safeServerURL(candidate.url))
		if err := checkServerCandidate(ctx, candidate, timeout); err != nil {
			if candidate.explicit {
				return "", tried, &serverResolutionError{source: candidate.source, url: candidate.url, explicit: true, tried: tried, err: err}
			}
			continue
		}
		return candidate.url, tried, nil
	}
	return "", tried, &serverResolutionError{tried: tried}
}
