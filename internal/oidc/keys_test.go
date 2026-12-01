package oidc

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestDeriveSecretsRejectsWeakInput(t *testing.T) {
	for _, in := range []string{"", "abcd", "zz" + string(make([]byte, 62))} {
		if _, err := deriveSecrets(in); !errors.Is(err, ErrInvalidSecret) {
			t.Errorf("deriveSecrets(%q): got %v, want ErrInvalidSecret", in, err)
		}
	}
	s, err := deriveSecrets("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	if s.seal == s.token || s.token == s.hmac || s.seal == s.hmac {
		t.Fatal("derived keys must differ per purpose")
	}
}

func TestSealedSigningKeyRoundTrip(t *testing.T) {
	s, err := deriveSecrets("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	ks := newKeyStore(nil, s)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ks.sealKey("kid-1", priv)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := ks.openKey("kid-1", sealed)
	if err != nil || !opened.Equal(priv) {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := ks.openKey("kid-2", sealed); err == nil {
		t.Fatal("a sealed key must not open under another key id")
	}
	other, err := deriveSecrets("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newKeyStore(nil, other).openKey("kid-1", sealed); err == nil {
		t.Fatal("a sealed key must not open under another OIDC_SECRET")
	}
}

func TestValidateRedirect(t *testing.T) {
	cases := map[string]bool{
		"https://hq.irvanma.eu.org/api/auth/callback": true,
		"http://localhost:3000/cb":                    false,
		"https://evil.test/cb#frag":                   false,
		"https://user:pw@hq.test/cb":                  false,
		"/relative":                                   false,
	}
	for uri, ok := range cases {
		if err := validateRedirect(uri, false); (err == nil) != ok {
			t.Errorf("validateRedirect(%q, prod) = %v", uri, err)
		}
	}
	if err := validateRedirect("http://localhost:3000/cb", true); err != nil {
		t.Errorf("dev-mode clients may use http: %v", err)
	}
}
