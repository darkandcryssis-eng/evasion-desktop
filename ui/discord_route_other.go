//go:build !windows

package main

import "context"

func discordClientProxy(context.Context, string) (string, error) { return "", nil }
