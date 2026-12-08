package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDiscordControlVerdict(t *testing.T) {
	refused := errors.New("HTTP 403")
	for _, tc := range []struct {
		name      string
		siteBytes int64
		siteErr   error
		addrBytes int64
		addrErr   error
		want      string
	}{
		{"both pass", discordControlBytes, nil, discordControlBytes, nil, "по имени узла"},
		{"all frozen", 16384, context.DeadlineExceeded, 0, context.DeadlineExceeded, "включая адреса Discord"},
		{"only foreign host frozen", 4152, context.DeadlineExceeded, discordControlBytes, nil, "адреса Discord провайдер не режет"},
		{"discord address frozen", discordControlBytes, nil, 4096, context.DeadlineExceeded, "адреса Discord независимо"},
		{"address refuses foreign name", discordControlBytes, nil, 0, refused, "проверка по адресу не удалась"},
	} {
		got := discordControlVerdict(tc.siteBytes, tc.siteErr, tc.addrBytes, tc.addrErr)
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q does not contain %q", tc.name, got, tc.want)
		}
	}
}
