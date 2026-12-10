package warp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// MASQUE — второй транспорт WARP: IP-пакеты идут внутри HTTP/3 (QUIC на 443),
// как у официального клиента 1.1.1.1. Снаружи это обычный HTTPS-трафик к
// Cloudflare, а не WireGuard, который провайдер узнаёт по рукопожатию.
//
// Устройство переводится на MASQUE запросом PATCH /reg/{id} с ключом ECDSA
// P-256. После этого WireGuard на нём больше не работает, поэтому для MASQUE
// регистрируется отдельное устройство.

// MasqueAPIBase — версия API официального клиента, которая принимает ключи
// MASQUE. Переменная, чтобы тесты подставляли свой сервер.
var MasqueAPIBase = "https://api.cloudflareclient.com/v0a4471"

const (
	MasqueClientVersion = "a-6.35-4471"
	MasqueClientUA      = "WARP for Android"
	// MasqueSNI — имя в TLS при подключении к узлу MASQUE.
	MasqueSNI = "consumer-masque.cloudflareclient.com"
	// MasqueConnectURI — адрес запроса CONNECT-IP внутри HTTP/3.
	MasqueConnectURI = "https://cloudflareaccess.com"
	// MasquePort — порт узла MASQUE (QUIC).
	MasquePort = 443
	// MasqueDefaultEndpoint — узел MASQUE, если Cloudflare его не назвал.
	MasqueDefaultEndpoint = "162.159.198.1"
)

// MasqueAccount — устройство WARP, переведённое на MASQUE. Хранится в state\
// с правами 0600: в нём приватный ключ и токен.
type MasqueAccount struct {
	DeviceID string `json:"device_id"`
	Token    string `json:"token"`
	// PrivateKey — ключ ECDSA P-256 в DER (SEC 1), base64.
	PrivateKey string `json:"private_key"`
	// EndpointPublicKey — ключ узла MASQUE в PEM: к нему привязывается TLS.
	EndpointPublicKey string     `json:"endpoint_public_key"`
	EndpointV4        string     `json:"endpoint_v4"`
	EndpointV6        string     `json:"endpoint_v6,omitempty"`
	IPv4              netip.Addr `json:"ipv4"`
	IPv6              netip.Addr `json:"ipv6"`
}

// Validate проверяет, что из записи можно поднять туннель.
func (m *MasqueAccount) Validate() error {
	if m.DeviceID == "" || m.Token == "" {
		return fmt.Errorf("warp: masque: нет id или токена устройства")
	}
	if _, _, err := m.Keys(); err != nil {
		return err
	}
	if a, err := netip.ParseAddr(m.EndpointV4); err != nil || !a.Is4() {
		return fmt.Errorf("warp: masque: адрес узла %q не IPv4", m.EndpointV4)
	}
	if m.EndpointV6 != "" {
		if a, err := netip.ParseAddr(m.EndpointV6); err != nil || !a.Is6() {
			return fmt.Errorf("warp: masque: адрес узла %q не IPv6", m.EndpointV6)
		}
	}
	if !m.IPv4.Is4() || !m.IPv6.Is6() {
		return fmt.Errorf("warp: masque: негодные адреса интерфейса %v %v", m.IPv4, m.IPv6)
	}
	return nil
}

// Keys возвращает свой ключ и ключ узла.
func (m *MasqueAccount) Keys() (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(m.PrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("warp: masque: ключ не base64: %w", err)
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, nil, fmt.Errorf("warp: masque: ключ: %w", err)
	}
	peer, err := ParseEndpointPublicKey(m.EndpointPublicKey)
	if err != nil {
		return nil, nil, err
	}
	return key, peer, nil
}

// ParseEndpointPublicKey разбирает ключ узла MASQUE из PEM.
func ParseEndpointPublicKey(text string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, fmt.Errorf("warp: masque: ключ узла не PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("warp: masque: ключ узла: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("warp: masque: ключ узла не ECDSA (%T)", pub)
	}
	return ec, nil
}

func (m *MasqueAccount) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return json.MarshalIndent(m, "", "  ")
}

func UnmarshalMasqueAccount(data []byte) (*MasqueAccount, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m MasqueAccount
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("warp: masque: запись не разбирается: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

type masqueEnrollRequest struct {
	Key     string `json:"key"`
	KeyType string `json:"key_type"`
	TunType string `json:"tunnel_type"`
}

// EnrollMasque переводит зарегистрированное устройство на MASQUE. После этого
// acc для WireGuard непригоден: вызывающий не должен его больше использовать.
func EnrollMasque(ctx context.Context, httpc *http.Client, acc *Account) (*MasqueAccount, error) {
	if acc == nil || acc.Imported || acc.DeviceID == "" || acc.Token == "" {
		return nil, fmt.Errorf("warp: masque: нужно устройство с id и токеном")
	}
	if httpc == nil {
		httpc = &http.Client{Timeout: 30 * time.Second}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("warp: masque: ключ: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("warp: masque: ключ: %w", err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("warp: masque: ключ: %w", err)
	}
	body, err := json.Marshal(masqueEnrollRequest{Key: base64.StdEncoding.EncodeToString(pub), KeyType: "secp256r1", TunType: "masque"})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, MasqueAPIBase+"/reg/"+acc.DeviceID, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("warp: masque: запрос: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", MasqueClientUA)
	req.Header.Set("CF-Client-Version", MasqueClientVersion)
	req.Header.Set("Authorization", "Bearer "+acc.Token)
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("warp: masque: запрос не доехал: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("warp: masque: чтение ответа: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("warp: masque: Cloudflare отказал: HTTP %d: %s", resp.StatusCode, truncate(string(data), 200))
	}
	var rr registerResponse
	if err := json.Unmarshal(data, &rr); err != nil {
		return nil, fmt.Errorf("warp: masque: ответ не разбирается: %w", err)
	}
	return masqueFromResponse(acc, der, &rr)
}

func masqueFromResponse(acc *Account, der []byte, r *registerResponse) (*MasqueAccount, error) {
	if len(r.Config.Peers) == 0 {
		return nil, fmt.Errorf("warp: masque: ответ без узла")
	}
	peer := r.Config.Peers[0]
	m := &MasqueAccount{
		DeviceID:          acc.DeviceID,
		Token:             acc.Token,
		PrivateKey:        base64.StdEncoding.EncodeToString(der),
		EndpointPublicKey: peer.PublicKey,
		EndpointV4:        endpointHost(peer.Endpoint.V4),
		EndpointV6:        endpointHost(peer.Endpoint.V6),
		IPv4:              acc.IPv4,
		IPv6:              acc.IPv6,
	}
	if m.EndpointV4 == "" {
		m.EndpointV4 = MasqueDefaultEndpoint
	}
	if a, err := netip.ParseAddr(r.Config.Interface.Addresses.V4); err == nil {
		m.IPv4 = a
	}
	if a, err := netip.ParseAddr(r.Config.Interface.Addresses.V6); err == nil {
		m.IPv6 = a
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// endpointHost убирает порт из адреса узла: Cloudflare пишет "162.159.198.1:0"
// и "[2606:4700:103::1]:0".
func endpointHost(s string) string {
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}
