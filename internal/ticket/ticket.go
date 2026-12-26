// Package ticket defines stateless Ed25519-signed relay admission tickets shared by server and relay.
package ticket

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	Version1       = 1
	TokenPrefix    = "lht1"
	RoleController = "controller"
	RoleHost       = "host"
	sigDomain      = "lighthop-relay-ticket-v1\x00"
)

var (
	ErrMalformed  = errors.New("ticket: malformed token")
	ErrBadSig     = errors.New("ticket: invalid signature")
	ErrBadVersion = errors.New("ticket: unsupported version")
	ErrExpired    = errors.New("ticket: expired")
	ErrWrongRelay = errors.New("ticket: relay_id mismatch")
	ErrInvalid    = errors.New("ticket: invalid claims")
)

type Claims struct {
	V            int    `json:"v"`
	RelayID      string `json:"relay_id"`
	SessionIDHex string `json:"session_id"`
	Role         string `json:"role"`
	UserHash     string `json:"user_hash"`
	ExpMs        int64  `json:"exp_ms"`
	MaxBps       int64  `json:"max_bps"`
}

func (c Claims) Validate() error {
	if c.V != Version1 {
		return ErrBadVersion
	}
	if strings.TrimSpace(c.RelayID) == "" {
		return fmt.Errorf("%w: empty relay_id", ErrInvalid)
	}
	if _, err := ParseSessionIDHex(c.SessionIDHex); err != nil {
		return err
	}
	if c.Role != RoleController && c.Role != RoleHost {
		return fmt.Errorf("%w: invalid role %q", ErrInvalid, c.Role)
	}
	if !isLowerHex(c.UserHash, 32) {
		return fmt.Errorf("%w: user_hash must be 32 lowercase hex chars", ErrInvalid)
	}
	if c.ExpMs <= 0 {
		return fmt.Errorf("%w: exp_ms must be positive", ErrInvalid)
	}
	if c.MaxBps < 0 {
		return fmt.Errorf("%w: max_bps must be non-negative", ErrInvalid)
	}
	return nil
}

func ParseSessionIDHex(s string) ([16]byte, error) {
	var id [16]byte
	if !isLowerHex(s, 32) {
		return id, fmt.Errorf("%w: session_id must be 32 lowercase hex chars", ErrInvalid)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return id, fmt.Errorf("%w: invalid session_id hex", ErrInvalid)
	}
	copy(id[:], b)
	if id == ([16]byte{}) {
		return id, fmt.Errorf("%w: session_id must be non-zero", ErrInvalid)
	}
	return id, nil
}

func isLowerHex(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func signingInput(payload []byte) []byte {
	msg := make([]byte, len(sigDomain)+len(payload))
	copy(msg, sigDomain)
	copy(msg[len(sigDomain):], payload)
	return msg
}

func Sign(priv ed25519.PrivateKey, claims Claims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("ticket: invalid ed25519 private key length")
	}
	if err := claims.Validate(); err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("ticket: marshal claims: %w", err)
	}
	sig := ed25519.Sign(priv, signingInput(payload))
	return TokenPrefix + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func Verify(pub ed25519.PublicKey, token string, expectedRelayID string, now time.Time) (Claims, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Claims{}, errors.New("ticket: invalid ed25519 public key length")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != TokenPrefix || parts[1] == "" || parts[2] == "" {
		return Claims{}, ErrMalformed
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Claims{}, ErrMalformed
	}
	if !ed25519.Verify(pub, signingInput(payload), sig) {
		return Claims{}, ErrBadSig
	}
	var claims Claims
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&claims); err != nil {
		return Claims{}, ErrMalformed
	}
	if err := claims.Validate(); err != nil {
		return Claims{}, err
	}
	if claims.RelayID != expectedRelayID {
		return Claims{}, ErrWrongRelay
	}
	if claims.ExpMs <= now.UTC().UnixMilli() {
		return Claims{}, ErrExpired
	}
	return claims, nil
}
