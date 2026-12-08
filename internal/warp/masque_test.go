package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testPeerPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func masqueResponse(peerPEM, v4, v6 string) map[string]any {
	return map[string]any{
		"id": "dev-123",
		"config": map[string]any{
			"interface": map[string]any{"addresses": map[string]string{"v4": "172.16.0.9", "v6": "2606:4700:110::9"}},
			"peers": []any{map[string]any{
				"public_key": peerPEM,
				"endpoint":   map[string]string{"v4": v4, "v6": v6},
			}},
		},
	}
}

func withMasqueAPI(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	prev := MasqueAPIBase
	MasqueAPIBase = srv.URL
	t.Cleanup(func() { MasqueAPIBase = prev })
}

func TestEnrollMasqueSendsKeyAndParsesNode(t *testing.T) {
	peer := testPeerPEM(t)
	var sentKey string
	withMasqueAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != "/reg/dev-123" {
			t.Errorf("запрос %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok-abc" || r.Header.Get("CF-Client-Version") != MasqueClientVersion {
			t.Errorf("заголовки %v", r.Header)
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["key_type"] != "secp256r1" || body["tunnel_type"] != "masque" {
			t.Errorf("тело %v", body)
		}
		sentKey = body["key"]
		_ = json.NewEncoder(w).Encode(masqueResponse(peer, "162.159.198.2:0", "[2606:4700:103::2]:0"))
	})
	m, err := EnrollMasque(context.Background(), nil, goodAccount(t))
	if err != nil {
		t.Fatalf("EnrollMasque: %v", err)
	}
	if m.EndpointV4 != "162.159.198.2" || m.EndpointV6 != "2606:4700:103::2" {
		t.Fatalf("узел %q %q", m.EndpointV4, m.EndpointV6)
	}
	if m.IPv4.String() != "172.16.0.9" || m.DeviceID != "dev-123" || m.Token != "tok-abc" {
		t.Fatalf("устройство %+v", m)
	}
	key, _, err := m.Keys()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if base64.StdEncoding.EncodeToString(pub) != sentKey {
		t.Fatal("Cloudflare получил не тот ключ, что сохранён")
	}
	data, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := UnmarshalMasqueAccount(data)
	if err != nil || back.EndpointV4 != m.EndpointV4 {
		t.Fatalf("запись не переживает сохранение: %v", err)
	}
}

func TestEnrollMasqueDefaultsNodeAndKeepsAddresses(t *testing.T) {
	peer := testPeerPEM(t)
	withMasqueAPI(t, func(w http.ResponseWriter, r *http.Request) {
		resp := masqueResponse(peer, "", "")
		resp["config"].(map[string]any)["interface"] = map[string]any{}
		_ = json.NewEncoder(w).Encode(resp)
	})
	acc := goodAccount(t)
	m, err := EnrollMasque(context.Background(), http.DefaultClient, acc)
	if err != nil {
		t.Fatal(err)
	}
	if m.EndpointV4 != MasqueDefaultEndpoint || m.EndpointV6 != "" || m.IPv4 != acc.IPv4 || m.IPv6 != acc.IPv6 {
		t.Fatalf("%+v", m)
	}
}

func TestEnrollMasqueRejectsBadAnswers(t *testing.T) {
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKIXPublicKey(ed)
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}))
	cases := map[string]http.HandlerFunc{
		"403": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"errors":[{"code":1001}]}`, http.StatusForbidden)
		},
		"не JSON": func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "<html>") },
		"без узла": func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"id":"dev-123","config":{"peers":[]}}`)
		},
		"ключ WireGuard вместо PEM": func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(masqueResponse(base64.StdEncoding.EncodeToString(make([]byte, 32)), "162.159.198.2:0", ""))
		},
		"ключ не ECDSA": func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(masqueResponse(edPEM, "162.159.198.2:0", ""))
		},
		"битый PEM": func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(masqueResponse("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "162.159.198.2:0", ""))
		},
		"IPv6 вместо IPv4": func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(masqueResponse(testPeerPEM(t), "[2606:4700:103::2]:0", ""))
		},
		"IPv4 вместо IPv6": func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(masqueResponse(testPeerPEM(t), "162.159.198.2:0", "162.159.198.2:0"))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			withMasqueAPI(t, h)
			if _, err := EnrollMasque(context.Background(), nil, goodAccount(t)); err == nil {
				t.Fatal("ответ принят")
			}
		})
	}
}

func TestEnrollMasqueNeedsRegisteredDevice(t *testing.T) {
	if _, err := EnrollMasque(context.Background(), nil, nil); err == nil {
		t.Fatal("nil принят")
	}
	acc := goodAccount(t)
	acc.Imported = true
	if _, err := EnrollMasque(context.Background(), nil, acc); err == nil {
		t.Fatal("импортированное устройство без токена принято")
	}
	acc = goodAccount(t)
	acc.DeviceID = "bad id\x7f"
	if _, err := EnrollMasque(context.Background(), nil, acc); err == nil {
		t.Fatal("битый адрес запроса принят")
	}
	prev := MasqueAPIBase
	MasqueAPIBase = "http://127.0.0.1:1"
	defer func() { MasqueAPIBase = prev }()
	if _, err := EnrollMasque(context.Background(), nil, goodAccount(t)); err == nil || !strings.Contains(err.Error(), "не доехал") {
		t.Fatalf("сеть недоступна: %v", err)
	}
}

func TestMasqueAccountValidate(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	good := func() *MasqueAccount {
		return &MasqueAccount{
			DeviceID: "d", Token: "t",
			PrivateKey:        base64.StdEncoding.EncodeToString(der),
			EndpointPublicKey: testPeerPEM(t),
			EndpointV4:        "162.159.198.1",
			IPv4:              goodAccount(t).IPv4,
			IPv6:              goodAccount(t).IPv6,
		}
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	breakers := map[string]func(*MasqueAccount){
		"без токена":      func(m *MasqueAccount) { m.Token = "" },
		"ключ не base64":  func(m *MasqueAccount) { m.PrivateKey = "%%%" },
		"ключ не DER":     func(m *MasqueAccount) { m.PrivateKey = "AAAA" },
		"узел не IPv4":    func(m *MasqueAccount) { m.EndpointV4 = "::1" },
		"узел v6 не IPv6": func(m *MasqueAccount) { m.EndpointV6 = "1.2.3.4" },
		"адрес не IPv4":   func(m *MasqueAccount) { m.IPv4 = m.IPv6 },
	}
	for name, br := range breakers {
		m := good()
		br(m)
		if m.Validate() == nil {
			t.Errorf("%s: принято", name)
		}
		if _, err := m.Marshal(); err == nil {
			t.Errorf("%s: сохранено", name)
		}
	}
	data, _ := good().Marshal()
	extra := strings.Replace(string(data), "{", `{"extra":1,`, 1)
	if _, err := UnmarshalMasqueAccount([]byte(extra)); err == nil {
		t.Fatal("лишнее поле принято")
	}
	m := good()
	m.Token = ""
	bad, _ := json.Marshal(m)
	if _, err := UnmarshalMasqueAccount(bad); err == nil {
		t.Fatal("битая запись принята")
	}
}
