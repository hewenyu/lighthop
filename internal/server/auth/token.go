package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	MinUsernameLen = 3
	MaxUsernameLen = 32
	tokenByteLen   = 32
)

var ErrInvalidUsername = errors.New("auth: username must be 3..32 ASCII [A-Za-z0-9._-] starting and ending with a letter or digit")

func NormalizeUsername(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < MinUsernameLen || len(trimmed) > MaxUsernameLen {
		return "", ErrInvalidUsername
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(trimmed)-1 {
			if !isAlnum {
				return "", ErrInvalidUsername
			}
			continue
		}
		if !isAlnum && c != '.' && c != '_' && c != '-' {
			return "", ErrInvalidUsername
		}
	}
	return strings.ToLower(trimmed), nil
}

func GenerateOpaqueToken() (raw string, hashHex string, err error) {
	buf := make([]byte, tokenByteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate opaque token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, HashToken(raw), nil
}

func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
