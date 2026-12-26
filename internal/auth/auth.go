// Package auth owns Parcelot's password and opaque credential primitives.
//
// Passwords are represented as Argon2id PHC strings. Opaque tokens are handed
// to the caller exactly once and persisted only as SHA-256 hex digests, so a
// database read never yields a usable credential.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	// SessionCookie names the browser session cookie.
	SessionCookie = "parcelot_session"
	// APIPrefix marks Parcelot API tokens without exposing their secret bytes.
	APIPrefix = "parcelot_"
	// MaxPasswordBytes caps password input so a single request cannot trigger
	// unbounded Argon2id work.
	MaxPasswordBytes = 1024

	// passwordMinBytes and passwordMaxBytes mirror the persisted PHC profile.
	passwordMinBytes = 8
	passwordMaxBytes = MaxPasswordBytes

	// Argon2id profile used for new password hashes: 64 MiB, 3 passes, 2 lanes.
	argonMemoryKiB  = 64 * 1024
	argonTimeCost   = 3
	argonThreads    = 2
	argonSaltBytes  = 16
	argonDigestSize = 32

	// dummyArgon2Hash matches the production profile byte-for-byte. Login
	// failures for unknown accounts verify against it so response timing does
	// not reveal whether an email exists.
	dummyArgon2Hash = "$argon2id$v=19$m=65536,t=3,p=2$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

// parsedPHC is the decoded form of an Argon2id PHC string.
type parsedPHC struct {
	memory   uint32
	timeCost uint32
	threads  uint8
	salt     []byte
	digest   []byte
}

// HashPassword returns a fresh Argon2id PHC string for password.
func HashPassword(password string) (string, error) {
	if len(password) < passwordMinBytes {
		return "", fmt.Errorf("password must be at least %d characters", passwordMinBytes)
	}
	if len(password) > passwordMaxBytes {
		return "", fmt.Errorf("password must be at most %d bytes", passwordMaxBytes)
	}
	salt := make([]byte, argonSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	digest := argon2.IDKey(
		[]byte(password),
		salt,
		argonTimeCost,
		argonMemoryKiB,
		argonThreads,
		argonDigestSize,
	)
	return strings.Join([]string{
		"",
		"argon2id",
		"v=" + strconv.Itoa(argon2.Version),
		fmt.Sprintf("m=%d,t=%d,p=%d", argonMemoryKiB, argonTimeCost, argonThreads),
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(digest),
	}, "$"), nil
}

// VerifyPassword reports whether password matches an Argon2id PHC string. Any
// malformed or unsupported hash fails closed.
func VerifyPassword(encoded, password string) bool {
	if len(password) > passwordMaxBytes {
		return false
	}
	hash, ok := parsePasswordHash(encoded)
	if !ok {
		return false
	}
	candidate := argon2.IDKey(
		[]byte(password),
		hash.salt,
		hash.timeCost,
		hash.memory,
		hash.threads,
		uint32(len(hash.digest)),
	)
	return subtle.ConstantTimeCompare(candidate, hash.digest) == 1
}

// parsePasswordHash decodes the restricted PHC layout produced by HashPassword.
// Parameter bounds reject corrupted rows before they can drive allocation or
// CPU work outside the intended profile range.
func parsePasswordHash(encoded string) (parsedPHC, bool) {
	if !strings.HasPrefix(encoded, "$argon2id$") {
		return parsedPHC{}, false
	}
	fields := strings.Split(encoded[1:], "$")
	if len(fields) != 5 {
		return parsedPHC{}, false
	}
	if _, ok := parseVersionField(fields[1]); !ok {
		return parsedPHC{}, false
	}
	memory, timeCost, threads, ok := parseArgon2Params(fields[2])
	if !ok {
		return parsedPHC{}, false
	}
	salt, err := base64.RawStdEncoding.DecodeString(fields[3])
	if err != nil || len(salt) == 0 {
		return parsedPHC{}, false
	}
	digest, err := base64.RawStdEncoding.DecodeString(fields[4])
	if err != nil || len(digest) == 0 {
		return parsedPHC{}, false
	}
	return parsedPHC{
		memory:   memory,
		timeCost: timeCost,
		threads:  threads,
		salt:     salt,
		digest:   digest,
	}, true
}

func parseVersionField(field string) (int, bool) {
	raw, found := strings.CutPrefix(field, "v=")
	if !found || raw == "" {
		return 0, false
	}
	version, err := strconv.Atoi(raw)
	if err != nil || version != argon2.Version {
		return 0, false
	}
	return version, true
}

func parseArgon2Params(field string) (memory, timeCost uint32, threads uint8, ok bool) {
	parts := strings.Split(field, ",")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	values := map[string]uint64{}
	for _, part := range parts {
		key, raw, found := strings.Cut(part, "=")
		if !found || key == "" || raw == "" {
			return 0, 0, 0, false
		}
		if _, seen := values[key]; seen {
			return 0, 0, 0, false
		}
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return 0, 0, 0, false
		}
		values[key] = n
	}
	memory64, hasMemory := values["m"]
	time64, hasTime := values["t"]
	threads64, hasThreads := values["p"]
	if !hasMemory || !hasTime || !hasThreads || len(values) != 3 {
		return 0, 0, 0, false
	}
	if memory64 < 8*1024 || memory64 > 1024*1024 {
		return 0, 0, 0, false
	}
	if time64 < 1 || time64 > 16 {
		return 0, 0, 0, false
	}
	if threads64 < 1 || threads64 > 32 {
		return 0, 0, 0, false
	}
	return uint32(memory64), uint32(time64), uint8(threads64), true
}

// VerifyDummyPassword performs the same Argon2id work as a real account check
// and always reports failure.
func VerifyDummyPassword(password string) bool {
	if VerifyPassword(dummyArgon2Hash, password) {
		return false
	}
	return false
}

// NewToken generates a random opaque token and the SHA-256 digest to store.
func NewToken(prefix string) (token, digest string, err error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", "", fmt.Errorf("generate opaque token: %w", err)
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(secret)
	return token, HashToken(token), nil
}

// HashToken returns the lowercase hex SHA-256 digest used for token storage.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// TokenPrefix returns the short, non-secret display identifier for a token.
func TokenPrefix(token string) string {
	const displayLen = 12
	if len(token) <= displayLen {
		return token
	}
	return token[:displayLen]
}
