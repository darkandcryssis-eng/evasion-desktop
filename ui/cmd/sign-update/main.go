package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"log"
	"os"

	"github.com/fitting-1c/evasion-ui/internal/updatesign"
)

func main() {
	publicKey := flag.String("public-key", updatesign.ReleasePublicKey, "expected Ed25519 public key in hex")
	tag := flag.String("tag", "", "release tag, including the v prefix")
	flag.Parse()
	if *tag == "" || flag.NArg() != 1 {
		log.Fatal("usage: sign-update -tag <release-tag> [-public-key hex] <asset>")
	}
	if err := signAsset(flag.Arg(0), *tag, *publicKey, os.Getenv("UPDATE_SIGNING_KEY")); err != nil {
		log.Fatal(err)
	}
}

func signAsset(asset, tag, publicKey, privatePEM string) error {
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
	file, err := os.Open(asset)
	if err != nil {
		return err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return err
	}
	message := updatesign.Message(tag, hex.EncodeToString(sum.Sum(nil)))
	return os.WriteFile(asset+".sig", ed25519.Sign(private, message), 0o644)
}
