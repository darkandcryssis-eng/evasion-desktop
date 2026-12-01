//go:build !windows

package netcheck

import "context"

func browserRoute(context.Context, string) (string, error) { return "", nil }
