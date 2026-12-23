package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	MinPasswordBytes = 8
	MaxPasswordBytes = 128

	minArgon2Memory = 8192
	maxArgon2Memory = 1024 * 1024
)

var (
	ErrInvalidPassword = errors.New("auth: password must be 8..128 bytes and contain no NUL byte")
	ErrHashOverloaded  = errors.New("auth: password hashing capacity exceeded")
	ErrInvalidPHC      = errors.New("auth: invalid argon2id PHC hash")
)

type Argon2Params struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Memory:      65536,
		Iterations:  3,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
}

func (p Argon2Params) Validate() error {
	if p.Memory < minArgon2Memory || p.Memory > maxArgon2Memory {
		return fmt.Errorf("argon2id memory %d out of range [%d, %d]", p.Memory, minArgon2Memory, maxArgon2Memory)
	}
	if p.Iterations < 1 {
		return fmt.Errorf("argon2id iterations %d must be >= 1", p.Iterations)
	}
	if p.Parallelism < 1 {
		return fmt.Errorf("argon2id parallelism %d must be >= 1", p.Parallelism)
	}
	if p.SaltLength < 8 || p.SaltLength > 64 {
		return fmt.Errorf("argon2id salt length %d out of range [8, 64]", p.SaltLength)
	}
	if p.KeyLength < 16 || p.KeyLength > 64 {
		return fmt.Errorf("argon2id key length %d out of range [16, 64]", p.KeyLength)
	}
	return nil
}

func ValidatePassword(password string) error {
	if len(password) < MinPasswordBytes || len(password) > MaxPasswordBytes {
		return ErrInvalidPassword
	}
	if strings.IndexByte(password, 0) >= 0 {
		return ErrInvalidPassword
	}
	return nil
}

func DefaultHashConcurrency() int {
	n := runtime.NumCPU()
	if n < 2 {
		return 2
	}
	if n > 4 {
		return 4
	}
	return n
}

type PasswordHasher struct {
	params      Argon2Params
	sem         chan struct{}
	waitTimeout time.Duration
	dummyPHC    string
}

func NewPasswordHasher(params Argon2Params, maxConcurrent int, waitTimeout time.Duration) (*PasswordHasher, error) {
	if params == (Argon2Params{}) {
		params = DefaultArgon2Params()
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}
	if maxConcurrent <= 0 {
		maxConcurrent = DefaultHashConcurrency()
	}
	if waitTimeout <= 0 {
		waitTimeout = 2 * time.Second
	}
	h := &PasswordHasher{
		params:      params,
		sem:         make(chan struct{}, maxConcurrent),
		waitTimeout: waitTimeout,
	}
	dummySecret := make([]byte, 24)
	if _, err := rand.Read(dummySecret); err != nil {
		return nil, fmt.Errorf("generate dummy argon2id secret: %w", err)
	}
	dummyPHC, err := hashWithParams(base64.RawURLEncoding.EncodeToString(dummySecret), params)
	if err != nil {
		return nil, fmt.Errorf("generate dummy argon2id hash: %w", err)
	}
	h.dummyPHC = dummyPHC
	return h, nil
}

func (h *PasswordHasher) acquire(ctx context.Context) (func(), error) {
	select {
	case h.sem <- struct{}{}:
		return func() { <-h.sem }, nil
	default:
	}

	timer := time.NewTimer(h.waitTimeout)
	defer timer.Stop()

	select {
	case h.sem <- struct{}{}:
		return func() { <-h.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, ErrHashOverloaded
	}
}

func (h *PasswordHasher) Hash(ctx context.Context, password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	return hashWithParams(password, h.params)
}

func (h *PasswordHasher) Verify(ctx context.Context, password, phc string) (bool, error) {
	params, salt, expectedKey, err := parsePHC(phc)
	if err != nil {
		return false, err
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	derived := argon2.IDKey([]byte(password), salt, params.Iterations, params.Memory, params.Parallelism, uint32(len(expectedKey)))
	return subtle.ConstantTimeCompare(derived, expectedKey) == 1, nil
}

func (h *PasswordHasher) VerifyDummy(ctx context.Context, password string) error {
	_, err := h.Verify(ctx, password, h.dummyPHC)
	return err
}

func hashWithParams(password string, params Argon2Params) (string, error) {
	salt := make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate argon2id salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, params.Iterations, params.Memory, params.Parallelism, params.KeyLength)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.Memory,
		params.Iterations,
		params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func parsePHC(phc string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Argon2Params{}, nil, nil, ErrInvalidPHC
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return Argon2Params{}, nil, nil, ErrInvalidPHC
	}

	var (
		mem        uint64
		iters      uint64
		threads    uint64
		hasM, hasT bool
		hasP       bool
	)
	for _, field := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			return Argon2Params{}, nil, nil, ErrInvalidPHC
		}
		parsed, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return Argon2Params{}, nil, nil, ErrInvalidPHC
		}
		switch k {
		case "m":
			if hasM {
				return Argon2Params{}, nil, nil, ErrInvalidPHC
			}
			mem = parsed
			hasM = true
		case "t":
			if hasT {
				return Argon2Params{}, nil, nil, ErrInvalidPHC
			}
			iters = parsed
			hasT = true
		case "p":
			if hasP || parsed > 255 {
				return Argon2Params{}, nil, nil, ErrInvalidPHC
			}
			threads = parsed
			hasP = true
		default:
			return Argon2Params{}, nil, nil, ErrInvalidPHC
		}
	}
	if !hasM || !hasT || !hasP {
		return Argon2Params{}, nil, nil, ErrInvalidPHC
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidPHC
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidPHC
	}

	params := Argon2Params{
		Memory:      uint32(mem),
		Iterations:  uint32(iters),
		Parallelism: uint8(threads),
		SaltLength:  uint32(len(salt)),
		KeyLength:   uint32(len(key)),
	}
	if err := params.Validate(); err != nil {
		return Argon2Params{}, nil, nil, ErrInvalidPHC
	}
	return params, salt, key, nil
}
