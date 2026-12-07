package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"log"
	"os"

	"github.com/fitting-1c/evasion-ui/internal/updatesign"
)

func main() {
	publicKey := flag.String("public-key", updatesign.ReleasePublicKey, "expected Ed25519 public key in hex")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("usage: sign-update [-public-key hex] <asset>")
	}
	if err := signAsset(flag.Arg(0), *publicKey, os.Getenv("UPDATE_SIGNING_KEY")); err != nil {
		log.Fatal(err)
	}
}

func signAsset(asset, publicKey, privatePEM string) error {
	if privatePEM == "" {
		return errors.New("UPDATE_SIGNING_KEY is missing")
	}
	block, rest := pem.Decode([]byte(privatePEM))
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("UPDATE_SIGNING_KEY must be an Ed25519 PKCS#8 PEM private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return errors.New("invalid UPDATE_SIGNING_KEY")
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return errors.New("UPDATE_SIGNING_KEY is not Ed25519")
	}
	expected, err := hex.DecodeString(publicKey)
	if err != nil || !bytes.Equal(private.Public().(ed25519.PublicKey), expected) {
		return errors.New("UPDATE_SIGNING_KEY does not match the expected public key")
	}
	body, err := os.ReadFile(asset)
	if err != nil {
		return err
	}
	return os.WriteFile(asset+".sig", ed25519.Sign(private, body), 0o644)
}
