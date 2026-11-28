package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ChangChunCheng/secra/internal/domain"
)

const (
	defaultJWTIssuer = "secra"
	defaultJWTExpiry = 24 * time.Hour
	jwtAlgHS256      = "HS256"
	jwtTypeJWT       = "JWT"
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// Claims represents the verified payload of a SECRA session JWT.
type Claims struct {
	Issuer    string         `json:"iss,omitempty"`
	Subject   string         `json:"sub"`
	UserID    uuid.UUID      `json:"-"`
	Username  string         `json:"username"`
	Email     string         `json:"email,omitempty"`
	OrgRole   domain.OrgRole `json:"org_role"`
	IssuedAt  int64          `json:"iat"`
	NotBefore int64          `json:"nbf,omitempty"`
	ExpiresAt int64          `json:"exp"`
}

// JWTManager issues and verifies HMAC-SHA256 (HS256) RFC 7519 JWT session tokens.
type JWTManager struct {
	secret []byte
	expiry time.Duration
	issuer string
	nowFn  func() time.Time
}

// NewJWTManager creates a JWTManager with the given HMAC secret and session duration.
func NewJWTManager(secret string, expiry time.Duration, issuer ...string) (*JWTManager, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, fmt.Errorf("%w: JWT secret must not be empty", domain.ErrInvalidInput)
	}
	if expiry <= 0 {
		expiry = defaultJWTExpiry
	}
	iss := defaultJWTIssuer
	if len(issuer) > 0 && strings.TrimSpace(issuer[0]) != "" {
		iss = strings.TrimSpace(issuer[0])
	}
	return &JWTManager{
		secret: []byte(secret),
		expiry: expiry,
		issuer: iss,
		nowFn:  func() time.Time { return time.Now().UTC() },
	}, nil
}

// WithClock overrides the clock used for issuing and verifying token timestamps (intended for tests).
func (m *JWTManager) WithClock(nowFn func() time.Time) *JWTManager {
	if nowFn != nil {
		m.nowFn = nowFn
	}
	return m
}

// Issue mints a signed HS256 JWT for the given User and returns the compact token string and expiry timestamp.
func (m *JWTManager) Issue(user *domain.User) (string, time.Time, error) {
	if user == nil || user.ID == uuid.Nil {
		return "", time.Time{}, fmt.Errorf("%w: valid user is required to issue JWT", domain.ErrInvalidInput)
	}
	if user.DisabledAt != nil {
		return "", time.Time{}, fmt.Errorf("%w: user account is disabled", domain.ErrUnauthorized)
	}

	now := m.nowFn().UTC().Truncate(time.Second)
	expiresAt := now.Add(m.expiry)

	headerBytes, err := json.Marshal(jwtHeader{
		Alg: jwtAlgHS256,
		Typ: jwtTypeJWT,
	})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal jwt header: %w", err)
	}

	claims := Claims{
		Issuer:    m.issuer,
		Subject:   user.ID.String(),
		UserID:    user.ID,
		Username:  user.Username,
		Email:     user.Email,
		OrgRole:   user.OrgRole,
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		ExpiresAt: expiresAt.Unix(),
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal jwt claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)

	sig := m.sign(signingInput)
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return token, expiresAt, nil
}

// Verify parses and validates an HS256 JWT signature, algorithm, issuer, subject UUID, and expiration.
func (m *JWTManager) Verify(tokenStr string) (*Claims, error) {
	parts := strings.Split(strings.TrimSpace(tokenStr), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed jwt", domain.ErrUnauthorized)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid jwt header encoding", domain.ErrUnauthorized)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: invalid jwt header", domain.ErrUnauthorized)
	}
	if hdr.Alg != jwtAlgHS256 {
		return nil, fmt.Errorf("%w: unsupported jwt algorithm", domain.ErrUnauthorized)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid jwt signature encoding", domain.ErrUnauthorized)
	}
	signingInput := parts[0] + "." + parts[1]
	expectedSig := m.sign(signingInput)
	if !hmac.Equal(sigBytes, expectedSig) {
		return nil, fmt.Errorf("%w: invalid jwt signature", domain.ErrUnauthorized)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid jwt payload encoding", domain.ErrUnauthorized)
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: invalid jwt claims", domain.ErrUnauthorized)
	}

	nowUnix := m.nowFn().UTC().Unix()
	if claims.ExpiresAt <= 0 || nowUnix >= claims.ExpiresAt {
		return nil, fmt.Errorf("%w: jwt expired", domain.ErrUnauthorized)
	}
	if claims.NotBefore > 0 && nowUnix < claims.NotBefore {
		return nil, fmt.Errorf("%w: jwt not yet valid", domain.ErrUnauthorized)
	}
	if m.issuer != "" && claims.Issuer != m.issuer {
		return nil, fmt.Errorf("%w: invalid jwt issuer", domain.ErrUnauthorized)
	}

	uid, err := uuid.Parse(claims.Subject)
	if err != nil || uid == uuid.Nil {
		return nil, fmt.Errorf("%w: invalid jwt subject", domain.ErrUnauthorized)
	}
	if !claims.OrgRole.IsValid() {
		return nil, fmt.Errorf("%w: invalid jwt role", domain.ErrUnauthorized)
	}
	claims.UserID = uid
	return &claims, nil
}

func (m *JWTManager) sign(signingInput string) []byte {
	mac := hmac.New(sha256.New, m.secret)
	_, _ = mac.Write([]byte(signingInput))
	return mac.Sum(nil)
}
