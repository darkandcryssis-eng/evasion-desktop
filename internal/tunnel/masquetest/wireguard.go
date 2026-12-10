package masquetest

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/fitting-1c/evasion/internal/warp"
)

// WireGuardServer — местный пир WireGuard с теми же службами, что у узла MASQUE.
type WireGuardServer struct {
	// Addr — "127.0.0.1:порт" пира.
	Addr string
	// Port — его порт UDP.
	Port int
	// PublicKey — ключ пира, base64.
	PublicKey string

	dev *device.Device
}

func keyHex(t testing.TB, b64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

// StartWireGuard поднимает пир; он закрывается в t.Cleanup.
func StartWireGuard(t testing.TB) *WireGuardServer {
	t.Helper()
	return StartWireGuardWithTraceDelay(t, 0)
}

func StartWireGuardWithTraceDelay(t testing.TB, delay time.Duration) *WireGuardServer {
	t.Helper()
	kp, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	tunDev, stack, err := netstack.CreateNetTUN([]netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"),
	}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet("private_key=" + keyHex(t, kp.Private) + "\nlisten_port=0\n"); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	s := &WireGuardServer{PublicKey: kp.Public, dev: dev}
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			fmt.Sscan(v, &s.Port)
		}
	}
	if s.Port == 0 {
		t.Fatal("пир WireGuard без порта")
	}
	s.Addr = fmt.Sprintf("127.0.0.1:%d", s.Port)
	serveServicesWithTraceDelay(stack, delay)
	return s
}

// Account — устройство, которое этот пир принимает.
func (s *WireGuardServer) Account(t testing.TB) *warp.Account {
	t.Helper()
	kp, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.dev.IpcSet("public_key=" + keyHex(t, kp.Public) + "\nreplace_allowed_ips=true\nallowed_ip=" +
		ClientIPv4.String() + "/32\nallowed_ip=" + ClientIPv6.String() + "/128\n"); err != nil {
		t.Fatal(err)
	}
	return &warp.Account{
		Keypair:       *kp,
		DeviceID:      "dev-wg",
		Token:         "tok-wg",
		IPv4:          ClientIPv4,
		IPv6:          ClientIPv6,
		PeerPublicKey: s.PublicKey,
		PeerEndpoint:  s.Addr,
	}
}
