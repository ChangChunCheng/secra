package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/domain"
)

// DefaultPublicGRPCMethods lists gRPC methods accessible without authentication.
var DefaultPublicGRPCMethods = []string{
	secrav2.AuthService_Login_FullMethodName,
	"/grpc.health.v1.Health/Check",
	"/grpc.health.v1.Health/Watch",
}

// DefaultPublicHTTPPaths lists HTTP paths accessible without authentication.
var DefaultPublicHTTPPaths = []string{
	"/api/v2/auth/login",
	"/healthz",
	"/readyz",
}

// Authenticator validates Bearer credentials (both JWTs and secra_* Scoped API Tokens)
// and exposes unified gRPC interceptor and HTTP middleware adapters.
type Authenticator struct {
	jwtManager        *JWTManager
	tokenManager      *TokenManager
	userRepo          domain.UserRepository
	publicGRPCMethods map[string]bool
	publicHTTPPaths   map[string]bool
}

// AuthenticatorOption customizes Authenticator behavior.
type AuthenticatorOption func(*Authenticator)

// WithAdditionalPublicGRPCMethods registers extra unauthenticated gRPC full method names.
func WithAdditionalPublicGRPCMethods(methods ...string) AuthenticatorOption {
	return func(a *Authenticator) {
		for _, m := range methods {
			if m != "" {
				a.publicGRPCMethods[m] = true
			}
		}
	}
}

// WithAdditionalPublicHTTPPaths registers extra unauthenticated HTTP paths.
func WithAdditionalPublicHTTPPaths(paths ...string) AuthenticatorOption {
	return func(a *Authenticator) {
		for _, p := range paths {
			if p != "" {
				a.publicHTTPPaths[p] = true
			}
		}
	}
}

// NewAuthenticator creates a unified Authenticator supporting JWT and Scoped API Token credentials.
// userRepo is optional; when provided, JWT authentication also verifies that the user still exists
// and has not been disabled, refreshing OrgRole and Username from storage.
func NewAuthenticator(
	jwtManager *JWTManager,
	tokenManager *TokenManager,
	userRepo domain.UserRepository,
	opts ...AuthenticatorOption,
) *Authenticator {
	a := &Authenticator{
		jwtManager:        jwtManager,
		tokenManager:      tokenManager,
		userRepo:          userRepo,
		publicGRPCMethods: make(map[string]bool, len(DefaultPublicGRPCMethods)),
		publicHTTPPaths:   make(map[string]bool, len(DefaultPublicHTTPPaths)),
	}
	for _, m := range DefaultPublicGRPCMethods {
		a.publicGRPCMethods[m] = true
	}
	for _, p := range DefaultPublicHTTPPaths {
		a.publicHTTPPaths[p] = true
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// AuthenticateBearer validates an HTTP/gRPC Authorization header value ("Bearer <jwt-or-secra-token>")
// and returns the resolved Principal.
func (a *Authenticator) AuthenticateBearer(ctx context.Context, authHeader string) (*Principal, error) {
	rawToken, err := extractBearerToken(authHeader)
	if err != nil {
		return nil, err
	}

	if IsAPIToken(rawToken) {
		if a.tokenManager == nil {
			return nil, fmt.Errorf("%w: api token authentication is not configured", domain.ErrUnauthorized)
		}
		return a.tokenManager.AuthenticateToken(ctx, rawToken)
	}

	if a.jwtManager == nil {
		return nil, fmt.Errorf("%w: jwt authentication is not configured", domain.ErrUnauthorized)
	}
	claims, err := a.jwtManager.Verify(rawToken)
	if err != nil {
		return nil, err
	}

	principal := &Principal{
		ActorType: domain.ActorTypeUser,
		UserID:    claims.UserID,
		Username:  claims.Username,
		OrgRole:   claims.OrgRole,
	}

	if a.userRepo != nil {
		user, err := a.userRepo.GetByID(ctx, claims.UserID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, fmt.Errorf("%w: user account no longer exists", domain.ErrUnauthorized)
			}
			return nil, err
		}
		if user.DisabledAt != nil {
			return nil, fmt.Errorf("%w: user account is disabled", domain.ErrUnauthorized)
		}
		principal.Username = user.Username
		principal.OrgRole = user.OrgRole
	}

	return principal, nil
}

// UnaryServerInterceptor returns a gRPC UnaryServerInterceptor that authenticates incoming requests
// and injects the resolved *Principal into the handler context.
func (a *Authenticator) UnaryServerInterceptor() grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req any,
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		if a.publicGRPCMethods[info.FullMethod] {
			return handler(ctx, req)
		}

		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing authorization metadata")
		}
		values := md.Get("authorization")
		if len(values) == 0 {
			return nil, status.Error(codes.Unauthenticated, "missing authorization header")
		}

		principal, err := a.AuthenticateBearer(ctx, values[0])
		if err != nil {
			if errors.Is(err, domain.ErrUnauthorized) {
				return nil, status.Error(codes.Unauthenticated, err.Error())
			}
			return nil, status.Error(codes.Internal, "authentication failed")
		}

		return handler(WithPrincipal(ctx, principal), req)
	}
}

// HTTPMiddleware returns a net/http middleware that authenticates Bearer tokens (JWT or Scoped API Token)
// and injects the resolved *Principal into the request context. Useful for /mcp and REST endpoints.
func (a *Authenticator) HTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.publicHTTPPaths[r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}

		authHeader := r.Header.Get("Authorization")
		if strings.TrimSpace(authHeader) == "" {
			writeHTTPAuthError(w, http.StatusUnauthorized, "missing authorization header")
			return
		}

		principal, err := a.AuthenticateBearer(r.Context(), authHeader)
		if err != nil {
			if errors.Is(err, domain.ErrUnauthorized) {
				writeHTTPAuthError(w, http.StatusUnauthorized, err.Error())
				return
			}
			writeHTTPAuthError(w, http.StatusInternalServerError, "authentication failed")
			return
		}

		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
	})
}

func extractBearerToken(header string) (string, error) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return "", fmt.Errorf("%w: missing bearer token", domain.ErrUnauthorized)
	}
	parts := strings.SplitN(trimmed, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", fmt.Errorf("%w: authorization header must use Bearer scheme", domain.ErrUnauthorized)
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", fmt.Errorf("%w: empty bearer token", domain.ErrUnauthorized)
	}
	return token, nil
}

func writeHTTPAuthError(w http.ResponseWriter, statusCode int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":    int(codes.Unauthenticated),
		"message": message,
	})
}
