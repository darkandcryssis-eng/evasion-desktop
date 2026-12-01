//go:build !windows

package main

import (
	"context"

	"github.com/fitting-1c/evasion-ui/internal/netcheck"
)

func discordClientRoute(context.Context, string, string) (netcheck.ProxyRoute, error) {
	return netcheck.ProxyRoute{}, netcheck.ErrDiscordUnsupported
}
