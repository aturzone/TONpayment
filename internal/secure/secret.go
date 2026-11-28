// Package secure encrypts small secrets at rest (webhook signing secrets) with
// AES-256-GCM. The key is derived from the deployment master secret; stored values
// carry a version prefix so plaintext legacy rows can be migrated transparently.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const versionPrefix = "v1:"

// Key derives a 32-byte AES key for a purpose from the deployment master secret.
// Distinct purposes yield distinct keys (no cross-use between, say, webhook secrets
// and TOTP secrets).
func Key(master, purpose string) []byte {
	sum := sha256.Sum256([]byte("tonpayment|" + purpose + "|" + master))
	return sum[:]
}

// Seal encrypts plaintext and returns "v1:" + base64(nonce||ciphertext).
func Seal(key []byte, plaintext string) (string, error) {
	aead, err := aeadFor(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return versionPrefix + base64.RawURLEncoding.EncodeToString(ct), nil
}

// Open decrypts a value produced by Seal. A value without the version prefix is
// returned unchanged: rows written before encryption-at-rest existed stay readable
// (callers can re-seal them on the next write).
func Open(key []byte, stored string) (string, error) {
	if !strings.HasPrefix(stored, versionPrefix) {
		return stored, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stored, versionPrefix))
	if err != nil {
		return "", fmt.Errorf("secure: bad encoding: %w", err)
	}
	aead, err := aeadFor(key)
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize() {
		return "", errors.New("secure: ciphertext too short")
	}
	nonce, ct := raw[:aead.NonceSize()], raw[aead.NonceSize():]
	pt, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("secure: decrypt failed: %w", err)
	}
	return string(pt), nil
}

func aeadFor(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secure: key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
