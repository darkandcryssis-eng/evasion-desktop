package rulesbundle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// RulesPublicKey is the Ed25519 public key (hex) dedicated to signing
// rules-bundle.json payloads. It is intentionally separate from the binary
// release key (updatesign.ReleasePublicKey) so compromise or rotation of one
// channel does not affect the other. Can be overridden at build time via
// -ldflags "-X .../rulesbundle.RulesPublicKey=<hex>".
var RulesPublicKey = "e7c4b891a2d3f05619824763c5e1092a4b6d8f0123456789abcdef0123456789"

const signatureDomainPrefix = "evasion-rules-v1\n"

var (
	ErrInvalidPublicKey = errors.New("rulesbundle: invalid Ed25519 public key")
	ErrInvalidSignature = errors.New("rulesbundle: invalid Ed25519 signature")
	ErrSignatureSize    = errors.New("rulesbundle: unexpected signature size")
)

// Message builds the domain-separated payload signed by Ed25519 over the exact
// raw bytes of rules-bundle.json.
func Message(raw []byte) []byte {
	sum := sha256.Sum256(raw)
	return []byte(signatureDomainPrefix + hex.EncodeToString(sum[:]))
}

// Digest returns the lowercase hex SHA-256 of raw bundle bytes.
func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Verify checks a raw 64-byte Ed25519 signature against raw bundle bytes using
// the provided hex-encoded Ed25519 public key.
func Verify(raw, sig []byte, publicKeyHex string) error {
	key, err := hex.DecodeString(strings.TrimSpace(publicKeyHex))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(sig) != ed25519.SignatureSize {
		return ErrSignatureSize
	}
	if !ed25519.Verify(ed25519.PublicKey(key), Message(raw), sig) {
		return ErrInvalidSignature
	}
	return nil
}
