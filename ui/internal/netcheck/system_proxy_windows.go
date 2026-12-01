//go:build windows

package netcheck

import (
	"context"
	"errors"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// WindowsSystemProxy resolves the current Windows proxy for a URL without
// restricting the result to the local Evasion proxy.
func WindowsSystemProxy(ctx context.Context, target string) (ProxyRoute, error) {
	config, err := currentUserProxyConfig()
	if err != nil {
		return ProxyRoute{}, err
	}
	return windowsSystemProxy(ctx, target, config, func(ctx context.Context, pacURL, target string) (string, error) {
		return resolveWindowsPAC(ctx, pacURL, target, winHTTPRawProxyForURL)
	})
}

func windowsSystemProxy(ctx context.Context, target string, config windowsProxyConfig, resolve func(context.Context, string, string) (string, error)) (ProxyRoute, error) {
	if config.autoDetect {
		raw, err := resolve(ctx, "", target)
		switch {
		case err == nil:
			return parseSystemProxy(raw, "http")
		case !errors.Is(err, winHTTPAutoDetectionFailed):
			return ProxyRoute{}, err
		}
	}
	if config.pac != "" {
		raw, err := resolve(ctx, config.pac, target)
		if err != nil {
			return ProxyRoute{}, err
		}
		return parseSystemProxy(raw, "http")
	}
	if config.manual == "" {
		return ProxyRoute{}, nil
	}
	u, err := url.Parse(target)
	if err != nil {
		return ProxyRoute{}, err
	}
	if bypassWindowsProxy(u, config.bypass) {
		return ProxyRoute{}, nil
	}
	if !strings.Contains(config.manual, "=") {
		return parseSystemProxy(config.manual, "http")
	}
	var socks string
	for _, entry := range strings.Split(config.manual, ";") {
		scheme, value, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(scheme, u.Scheme):
			return parseSystemProxy(value, "http")
		case strings.EqualFold(scheme, "socks"):
			socks = value
		}
	}
	// Chromium's unschemed "socks=" mapping is SOCKS4, not SOCKS5.
	return parseSystemProxy(socks, "socks4")
}

func bypassWindowsProxy(target *url.URL, bypass string) bool {
	host := strings.ToLower(target.Hostname())
	port := target.Port()
	if port == "" && target.Scheme == "https" {
		port = "443"
	}
	for _, rule := range strings.FieldsFunc(strings.ToLower(bypass), func(r rune) bool { return r == ';' || r == ',' || r == ' ' || r == '\t' }) {
		if rule == "<local>" && !strings.Contains(host, ".") {
			return true
		}
		if scheme, rest, hasScheme := strings.Cut(rule, "://"); hasScheme {
			if scheme != target.Scheme {
				continue
			}
			rule = rest
		}
		if domain, rulePort, hasPort := strings.Cut(rule, ":"); hasPort {
			if rulePort != port {
				continue
			}
			rule = domain
		}
		if strings.HasPrefix(rule, ".") {
			rule = "*" + rule
		}
		if matched, _ := path.Match(rule, host); matched {
			return true
		}
	}
	return false
}

func parseSystemProxy(raw, defaultScheme string) (ProxyRoute, error) {
	first, _, _ := strings.Cut(raw, ";")
	first, _, _ = strings.Cut(first, ",")
	fields := strings.Fields(first)
	if len(fields) == 0 || strings.EqualFold(fields[0], "DIRECT") {
		return ProxyRoute{}, nil
	}
	address := fields[0]
	if len(fields) > 1 {
		switch strings.ToUpper(fields[0]) {
		case "PROXY", "HTTP":
			defaultScheme, address = "http", fields[1]
		case "HTTPS", "SOCKS4", "SOCKS5":
			defaultScheme, address = strings.ToLower(fields[0]), fields[1]
		case "SOCKS":
			defaultScheme, address = "socks4", fields[1]
		}
	}
	if !strings.Contains(address, "://") {
		address = defaultScheme + "://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.Path != "" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		return ProxyRoute{}, errUnknownRoute
	}
	port := u.Port()
	switch u.Scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	case "socks5":
		if port == "" {
			port = "1080"
		}
	default:
		return ProxyRoute{}, errUnknownRoute
	}
	if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
		return ProxyRoute{}, errUnknownRoute
	}
	return ProxyRoute{Kind: RouteSystemProxy, Address: net.JoinHostPort(u.Hostname(), port), Scheme: u.Scheme}, nil
}
