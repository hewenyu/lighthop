package ticket

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func validClaims(now time.Time) Claims {
	return Claims{
		V:            Version1,
		RelayID:      "relay-east-1",
		SessionIDHex: "0102030405060708090a0b0c0d0e0f10",
		Role:         RoleController,
		UserHash:     "aabbccddeeff00112233445566778899",
		ExpMs:        now.Add(2 * time.Minute).UnixMilli(),
		MaxBps:       10_000_000,
	}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	pub, priv := testKeyPair(t)
	now := time.Now().UTC()
	want := validClaims(now)

	tok, err := Sign(priv, want)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	got, err := Verify(pub, tok, "relay-east-1", now)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestVerifyRejections(t *testing.T) {
	pub, priv := testKeyPair(t)
	otherPub, _ := testKeyPair(t)
	now := time.Now().UTC()
	claims := validClaims(now)

	tok, err := Sign(priv, claims)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if _, err := Verify(pub, tok, "relay-west-2", now); !errors.Is(err, ErrWrongRelay) {
		t.Fatalf("expected ErrWrongRelay, got %v", err)
	}
	if _, err := Verify(pub, tok, "relay-east-1", now.Add(3*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	if _, err := Verify(otherPub, tok, "relay-east-1", now); !errors.Is(err, ErrBadSig) {
		t.Fatalf("expected ErrBadSig, got %v", err)
	}

	parts := strings.Split(tok, ".")
	sigBytes := []byte(parts[2])
	if sigBytes[0] == 'A' {
		sigBytes[0] = 'B'
	} else {
		sigBytes[0] = 'A'
	}
	tampered := parts[0] + "." + parts[1] + "." + string(sigBytes)
	if _, err := Verify(pub, tampered, "relay-east-1", now); !errors.Is(err, ErrBadSig) && !errors.Is(err, ErrMalformed) {
		t.Fatalf("expected signature/malformed error, got %v", err)
	}

	zero := claims
	zero.SessionIDHex = strings.Repeat("0", 32)
	if _, err := Sign(priv, zero); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for zero session_id, got %v", err)
	}
}
