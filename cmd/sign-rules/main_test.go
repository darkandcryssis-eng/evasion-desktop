package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/fitting-1c/evasion/internal/rulesbundle"
)

func TestSignBundleProducesVerifiableSignature(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 42
	priv := ed25519.NewKeyFromSeed(seed)
	pubHex := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))

	raw, err := rulesbundle.DefaultBootstrapRaw()
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(t.TempDir(), "rules-bundle.json")
	if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signBundle(bundlePath, pubHex, privPEM); err != nil {
		t.Fatalf("signBundle failed: %v", err)
	}
	sig, err := os.ReadFile(bundlePath + ".sig")
	if err != nil {
		t.Fatalf("read sig: %v", err)
	}
	if err := rulesbundle.Verify(raw, sig, pubHex); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
}

func TestSignBundleRejectsInvalidBundle(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	priv := ed25519.NewKeyFromSeed(seed)
	pubHex := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(priv)
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))

	bundlePath := filepath.Join(t.TempDir(), "rules-bundle.json")
	if err := os.WriteFile(bundlePath, []byte(`{"schema_version":1,"version":1,"script":"os.execute('id')"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signBundle(bundlePath, pubHex, privPEM); err == nil {
		t.Fatal("signBundle accepted a bundle with unknown script field")
	}
}
