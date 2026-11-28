package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const (
	// APITokenPrefix is the required leading prefix for all SECRA Scoped API Tokens.
	APITokenPrefix = "secra_"

	tokenPrefixRandomBytes = 4  // 8 hex chars
	tokenSecretRandomBytes = 24 // 48 hex chars
)

var (
	apiTokenFormatRE = regexp.MustCompile(`^secra_[0-9a-f]{8}_[0-9a-f]{48}$`)

	canonicalScopeSet = map[string]struct{}{
		domain.ScopeIntelRead:     {},
		domain.ScopeTriageWrite:   {},
		domain.ScopeIngestSubmit:  {},
		domain.ScopeIngestPublish: {},
		domain.ScopeAssetsRead:    {},
		domain.ScopeAssetsWrite:   {},
		domain.ScopeAdmin:         {},
	}
)

// CanonicalScopes returns all valid Scoped API Token scope names.
func CanonicalScopes() []string {
	return []string{
		domain.ScopeIntelRead,
		domain.ScopeTriageWrite,
		domain.ScopeIngestSubmit,
		domain.ScopeIngestPublish,
		domain.ScopeAssetsRead,
		domain.ScopeAssetsWrite,
		domain.ScopeAdmin,
	}
}

// IsAPIToken reports whether a raw bearer credential uses the SECRA Scoped API Token prefix.
func IsAPIToken(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), APITokenPrefix)
}

// ValidateScopes verifies that scopes is non-empty and contains only canonical SECRA scopes,
// returning a deduplicated slice preserving input order.
func ValidateScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w: at least one scope is required", domain.ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(scopes))
	normalized := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		s := strings.TrimSpace(raw)
		if _, ok := canonicalScopeSet[s]; !ok {
			return nil, fmt.Errorf("%w: unknown scope %q", domain.ErrInvalidInput, raw)
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		normalized = append(normalized, s)
	}
	return normalized, nil
}

// HashToken computes the lowercase SHA-256 hex digest stored in api_tokens.token_hash.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// GenerateToken creates a cryptographically random Scoped API Token formatted as
// secra_<8-char-hex-prefix>_<48-char-hex-secret>, returning (plaintext, tokenPrefix, tokenHash).
func GenerateToken() (plaintext string, tokenPrefix string, tokenHash string, err error) {
	prefixBytes := make([]byte, tokenPrefixRandomBytes)
	if _, err = rand.Read(prefixBytes); err != nil {
		return "", "", "", fmt.Errorf("generate token prefix: %w", err)
	}
	secretBytes := make([]byte, tokenSecretRandomBytes)
	if _, err = rand.Read(secretBytes); err != nil {
		return "", "", "", fmt.Errorf("generate token secret: %w", err)
	}

	prefixHex := hex.EncodeToString(prefixBytes)
	secretHex := hex.EncodeToString(secretBytes)

	tokenPrefix = APITokenPrefix + prefixHex
	plaintext = tokenPrefix + "_" + secretHex
	tokenHash = HashToken(plaintext)
	return plaintext, tokenPrefix, tokenHash, nil
}

// TokenManager creates and authenticates Scoped API Tokens for Agents and external integrations.
type TokenManager struct {
	tokens domain.APITokenRepository
	users  domain.UserRepository
	nowFn  func() time.Time
}

// NewTokenManager creates a TokenManager backed by APITokenRepository and UserRepository.
func NewTokenManager(tokens domain.APITokenRepository, users domain.UserRepository) *TokenManager {
	return &TokenManager{
		tokens: tokens,
		users:  users,
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
}

// WithClock overrides the clock used for expiry checks and last_used_at updates (intended for tests).
func (m *TokenManager) WithClock(nowFn func() time.Time) *TokenManager {
	if nowFn != nil {
		m.nowFn = nowFn
	}
	return m
}

// CreateToken generates a new Scoped API Token, persists only its prefix and SHA-256 hash,
// and returns the plaintext token once alongside the persisted APIToken metadata.
func (m *TokenManager) CreateToken(
	ctx context.Context,
	userID uuid.UUID,
	teamID *uuid.UUID,
	name string,
	scopes []string,
	expiresAt *time.Time,
) (string, *domain.APIToken, error) {
	if userID == uuid.Nil {
		return "", nil, fmt.Errorf("%w: user_id is required", domain.ErrInvalidInput)
	}
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" {
		return "", nil, fmt.Errorf("%w: token name is required", domain.ErrInvalidInput)
	}
	validScopes, err := ValidateScopes(scopes)
	if err != nil {
		return "", nil, err
	}
	var expUTC *time.Time
	if expiresAt != nil {
		t := expiresAt.UTC()
		if !t.After(m.nowFn().UTC()) {
			return "", nil, fmt.Errorf("%w: expires_at must be in the future", domain.ErrInvalidInput)
		}
		expUTC = &t
	}

	plaintext, prefix, hash, err := GenerateToken()
	if err != nil {
		return "", nil, err
	}

	record := &domain.APIToken{
		UserID:      userID,
		TeamID:      teamID,
		Name:        trimmedName,
		TokenPrefix: prefix,
		TokenHash:   hash,
		Scopes:      validScopes,
		ExpiresAt:   expUTC,
	}
	if err := m.tokens.Create(ctx, record); err != nil {
		return "", nil, err
	}
	return plaintext, record, nil
}

// AuthenticateToken validates a raw Scoped API Token, checks revocation, expiration, and owner status,
// updates last_used_at, and returns an Agent Principal.
func (m *TokenManager) AuthenticateToken(ctx context.Context, rawToken string) (*Principal, error) {
	trimmed := strings.TrimSpace(rawToken)
	if !apiTokenFormatRE.MatchString(trimmed) {
		return nil, fmt.Errorf("%w: invalid api token format", domain.ErrUnauthorized)
	}

	hash := HashToken(trimmed)
	record, err := m.tokens.GetByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, fmt.Errorf("%w: api token not found", domain.ErrUnauthorized)
		}
		return nil, err
	}

	now := m.nowFn().UTC()
	if record.RevokedAt != nil {
		return nil, fmt.Errorf("%w: api token has been revoked", domain.ErrUnauthorized)
	}
	if record.ExpiresAt != nil && now.After(*record.ExpiresAt) {
		return nil, fmt.Errorf("%w: api token has expired", domain.ErrUnauthorized)
	}

	user, err := m.users.GetByID(ctx, record.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, fmt.Errorf("%w: token owner not found", domain.ErrUnauthorized)
		}
		return nil, err
	}
	if user.DisabledAt != nil {
		return nil, fmt.Errorf("%w: token owner account is disabled", domain.ErrUnauthorized)
	}

	// Best-effort update of last_used_at; do not fail valid authentication if timestamp write fails.
	_ = m.tokens.UpdateLastUsed(ctx, record.ID, now)

	tokenID := record.ID
	scopesCopy := append([]string(nil), record.Scopes...)
	return &Principal{
		ActorType: domain.ActorTypeAgent,
		UserID:    user.ID,
		Username:  user.Username,
		OrgRole:   user.OrgRole,
		TokenID:   &tokenID,
		TeamID:    record.TeamID,
		Scopes:    scopesCopy,
	}, nil
}
