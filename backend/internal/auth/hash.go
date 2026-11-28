package auth

import (
	"fmt"

	"golang.org/x/crypto/bcrypt"

	"github.com/ChangChunCheng/secra/internal/domain"
)

// DefaultBcryptCost is the bcrypt work factor used when hashing user passwords.
const DefaultBcryptCost = bcrypt.DefaultCost

// HashPassword hashes a plaintext password using bcrypt.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("%w: password must not be empty", domain.ErrInvalidInput)
	}
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), DefaultBcryptCost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(bytes), nil
}

// VerifyPassword compares a plaintext password against a stored bcrypt hash.
// Returns nil on match, or an error when verification fails.
func VerifyPassword(password, hash string) error {
	if password == "" || hash == "" {
		return domain.ErrUnauthorized
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return domain.ErrUnauthorized
	}
	return nil
}

// CheckPasswordHash is a backward-compatible alias for VerifyPassword.
func CheckPasswordHash(password, hash string) error {
	return VerifyPassword(password, hash)
}
