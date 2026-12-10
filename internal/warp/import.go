package warp

import (
	"bufio"
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
)

// DefaultEndpoint — адрес WARP, если в файле WireGuard его нет.
const DefaultEndpoint = "engage.cloudflareclient.com:2408"

// ParseWireGuardConfig собирает Account из конфига WireGuard для WARP (формат
// wg-quick: такой выдают wgcf и официальный клиент Zero Trust). Нужен, когда
// Cloudflare не даёт зарегистрировать устройство: владелец кладёт свой файл,
// и туннель поднимается на нём.
func ParseWireGuardConfig(text string) (*Account, error) {
	var (
		section  string
		priv     string
		peerPub  string
		endpoint string
		v4, v6   netip.Addr
	)
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("warp: строка конфига без «=»: %q", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch section + "." + key {
		case "interface.privatekey":
			priv = value
		case "interface.address":
			for _, part := range strings.Split(value, ",") {
				part = strings.TrimSpace(part)
				if before, _, found := strings.Cut(part, "/"); found {
					part = before
				}
				addr, err := netip.ParseAddr(part)
				if err != nil {
					return nil, fmt.Errorf("warp: адрес интерфейса %q: %w", part, err)
				}
				switch {
				case addr.Is4() && !v4.IsValid():
					v4 = addr
				case addr.Is6() && !v6.IsValid():
					v6 = addr
				}
			}
		case "peer.publickey":
			if peerPub == "" {
				peerPub = value
			}
		case "peer.endpoint":
			if endpoint == "" {
				endpoint = value
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("warp: чтение конфига: %w", err)
	}
	if priv == "" {
		return nil, fmt.Errorf("warp: в конфиге нет PrivateKey")
	}
	raw, err := decodeKey(priv)
	if err != nil {
		return nil, fmt.Errorf("warp: PrivateKey: %w", err)
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("warp: PrivateKey: %w", err)
	}
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	acc := &Account{
		Keypair: Keypair{
			Private: priv,
			Public:  base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		},
		IPv4:          v4,
		IPv6:          v6,
		PeerPublicKey: peerPub,
		PeerEndpoint:  endpoint,
		Imported:      true,
	}
	if err := acc.Validate(); err != nil {
		return nil, err
	}
	return acc, nil
}
