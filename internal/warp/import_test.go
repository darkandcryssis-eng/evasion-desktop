package warp

import (
	"encoding/base64"
	"strings"
	"testing"
)

func wgcfProfile(t *testing.T, kp Keypair, extra string) string {
	t.Helper()
	peer := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return "[Interface]\n" +
		"PrivateKey = " + kp.Private + "\n" +
		"Address = 172.16.0.2/32, 2606:4700:110:8a36::1/128 # wgcf\n" +
		"DNS = 1.1.1.1\n" +
		"MTU = 1280\n\n" +
		"[Peer]\n" +
		"PublicKey = " + peer + "\n" +
		"AllowedIPs = 0.0.0.0/0, ::/0\n" + extra
}

func TestParseWireGuardConfigReadsWgcfProfile(t *testing.T) {
	kp := genTestKeypair(t)
	acc, err := ParseWireGuardConfig(wgcfProfile(t, kp, "Endpoint = 162.159.192.1:2408\n"))
	if err != nil {
		t.Fatalf("ParseWireGuardConfig: %v", err)
	}
	if acc.Keypair.Public != kp.Public {
		t.Fatalf("публичный ключ не выведен из приватного: %q != %q", acc.Keypair.Public, kp.Public)
	}
	if acc.IPv4.String() != "172.16.0.2" || acc.IPv6.String() != "2606:4700:110:8a36::1" {
		t.Fatalf("адреса: %v %v", acc.IPv4, acc.IPv6)
	}
	if acc.PeerEndpoint != "162.159.192.1:2408" || !acc.Imported {
		t.Fatalf("пир %q, imported=%v", acc.PeerEndpoint, acc.Imported)
	}
	data, err := acc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := UnmarshalAccount(data)
	if err != nil || !back.Imported {
		t.Fatalf("импортированное устройство не переживает сохранение: %v", err)
	}
}

func TestParseWireGuardConfigDefaultsEndpoint(t *testing.T) {
	acc, err := ParseWireGuardConfig(wgcfProfile(t, genTestKeypair(t), ""))
	if err != nil {
		t.Fatal(err)
	}
	if acc.PeerEndpoint != DefaultEndpoint {
		t.Fatalf("пир по умолчанию: %q", acc.PeerEndpoint)
	}
}

func TestParseWireGuardConfigRejectsBrokenFiles(t *testing.T) {
	kp := genTestKeypair(t)
	good := wgcfProfile(t, kp, "")
	cases := map[string]string{
		"нет ключа":      strings.Replace(good, "PrivateKey = "+kp.Private+"\n", "", 1),
		"битый ключ":     strings.Replace(good, kp.Private, "AAAA", 1),
		"битый адрес":    strings.Replace(good, "172.16.0.2/32", "172.16.0.300/32", 1),
		"нет IPv6":       strings.Replace(good, ", 2606:4700:110:8a36::1/128", "", 1),
		"нет пира":       strings.Split(good, "[Peer]")[0],
		"строка без «=»": good + "garbage\n",
	}
	for name, text := range cases {
		if _, err := ParseWireGuardConfig(text); err == nil {
			t.Errorf("%s: конфиг принят", name)
		}
	}
}

func TestValidateRequiresIDAndTokenOnlyForRegistered(t *testing.T) {
	acc := goodAccount(t)
	acc.DeviceID, acc.Token = "", ""
	if acc.Validate() == nil {
		t.Fatal("зарегистрированное устройство без id и токена принято")
	}
	acc.Imported = true
	if err := acc.Validate(); err != nil {
		t.Fatalf("импортированное устройство отвергнуто: %v", err)
	}
}
