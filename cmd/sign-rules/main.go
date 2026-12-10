package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/fitting-1c/evasion/internal/rulesbundle"
)

func main() {
	keygen := flag.Bool("keygen", false, "generate a new Ed25519 rules signing keypair (PKCS#8 PEM + hex public key)")
	publicKey := flag.String("public-key", rulesbundle.RulesPublicKey, "expected Ed25519 public key in hex")
	flag.Parse()

	if *keygen {
		if err := generateKeypair(os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if flag.NArg() != 1 {
		log.Fatal("usage: sign-rules [-public-key hex] <rules-bundle.json> | sign-rules -keygen")
	}
	if err := signBundle(flag.Arg(0), *publicKey, os.Getenv("RULES_SIGNING_KEY")); err != nil {
		log.Fatal(err)
	}
}

func generateKeypair(out *os.File) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	_, err = fmt.Fprintf(out, "PUBLIC_KEY_HEX=%s\n%s", hex.EncodeToString(pub), string(pemBytes))
	return err
}

func signBundle(bundlePath, publicKey, privatePEM string) error {
	if privatePEM == "" {
		return errors.New("RULES_SIGNING_KEY is missing")
	}
	block, rest := pem.Decode([]byte(privatePEM))
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("RULES_SIGNING_KEY must be an Ed25519 PKCS#8 PEM private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return errors.New("invalid RULES_SIGNING_KEY")
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return errors.New("RULES_SIGNING_KEY is not Ed25519")
	}
	expected, err := hex.DecodeString(publicKey)
	if err != nil || !bytes.Equal(private.Public().(ed25519.PublicKey), expected) {
		return errors.New("RULES_SIGNING_KEY does not match the expected public key")
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return err
	}
	if _, err := rulesbundle.ParseAndValidate(raw); err != nil {
		return fmt.Errorf("bundle validation failed before signing: %w", err)
	}
	sig := ed25519.Sign(private, rulesbundle.Message(raw))
	return os.WriteFile(bundlePath+".sig", sig, 0o644)
}
