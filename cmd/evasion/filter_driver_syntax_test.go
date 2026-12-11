package main

import (
	"regexp"
	"testing"

	"github.com/fitting-1c/evasion/internal/iplist"
	"github.com/fitting-1c/evasion/internal/tcpredirect"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// Драйвер WinDivert отрицает только одно условие: «not (a or b)» он отклоняет
// с кодом 87, и движок не стартует. Ни один фильтр так писать нельзя.
func TestFiltersUseOnlyDriverSyntax(t *testing.T) {
	set, err := iplist.Parse("50.19.208.10/32")
	if err != nil {
		t.Fatal(err)
	}
	negatedGroup := regexp.MustCompile(`(?i)(\bnot|!)\s*\(`)
	for name, filter := range map[string]string{
		"interceptFilter":           interceptFilter,
		"interceptFilterRedirect":   interceptFilterRedirect,
		"inboundObserveFilter":          inboundObserveFilter,
		"unifiedInboundWithMediaFilter": unifiedInboundWithMediaFilter,
		"synAckWSizeFilter":             synAckWSizeFilter,
		"tcpRedirectFilter":             tcpredirect.RedirectFilter,
		"tcpRedirectDNSObserveFilter":   tcpredirect.DNSObserveFilter,
		"youtubeMediaFilter":            youtubeMediaFilter,
		"youtubeDNSFilter":          youtubeDNSFilter,
		"quicFilter":                quicFilter,
		"voiceFilter":               voiceFilter,
		"discordVoiceWARPFilter":    discordVoiceWARPFilter,
		"telegramCallTunnelFilter":  telegramCallTunnelFilter,
		"ipListDesyncFilter":        ipListDesyncFilter(set),
		"telegramCallCaptureFilter": telegramCallCaptureFilter(telegramCallTunnelFilter, []uint16{50000, 1234}),
	} {
		if negatedGroup.MatchString(filter) {
			t.Errorf("%s: отрицание выражения в скобках: %s", name, filter)
		}
		if _, err := windivert.ParseFilter(filter); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := windivert.ParseFilter("tcp and not (loopback or impostor)"); err == nil {
		t.Error("разборщик должен отклонять «not (...)», как драйвер")
	}
}
