package user

import (
	"context"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
)

// NewTokenCommand constructs the `secra token` subcommand tree (create, list, revoke).
func NewTokenCommand() *cobra.Command {
	return NewTokenCommandWithFactory(defaultStoreFactory)
}

// NewTokenCommandWithFactory constructs the `secra token` subcommand tree with a custom StoreFactory.
func NewTokenCommandWithFactory(factory StoreFactory) *cobra.Command {
	if factory == nil {
		factory = defaultStoreFactory
	}

	cmd := &cobra.Command{
		Use:   "token",
		Short: "Manage SECRA Scoped API Tokens for Agents and integrations",
	}
	cmd.AddCommand(
		newTokenCreateCmd(factory),
		newTokenListCmd(factory),
		newTokenRevokeCmd(factory),
	)
	return cmd
}

func newTokenCreateCmd(factory StoreFactory) *cobra.Command {
	var (
		username  string
		name      string
		teamRef   string
		scopesRaw string
		expiresIn time.Duration
	)

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new Scoped API Token (plaintext printed once)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			if strings.TrimSpace(username) == "" {
				return fmt.Errorf("%w: --user is required", domain.ErrInvalidInput)
			}
			if strings.TrimSpace(name) == "" {
				return fmt.Errorf("%w: --name is required", domain.ErrInvalidInput)
			}

			var scopes []string
			for _, part := range strings.Split(scopesRaw, ",") {
				if s := strings.TrimSpace(part); s != "" {
					scopes = append(scopes, s)
				}
			}
			if _, err := auth.ValidateScopes(scopes); err != nil {
				return err
			}

			repos, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			defer cleanup()

			owner, err := resolveUserByIDOrUsername(ctx, repos.Users, username)
			if err != nil {
				return err
			}

			var teamID *uuid.UUID
			if strings.TrimSpace(teamRef) != "" {
				team, err := repos.Teams.GetByIDOrSlug(ctx, strings.TrimSpace(teamRef))
				if err != nil {
					return err
				}
				tid := team.ID
				teamID = &tid
			}

			var expiresAt *time.Time
			if expiresIn > 0 {
				t := time.Now().UTC().Add(expiresIn)
				expiresAt = &t
			}

			tokenMgr := auth.NewTokenManager(repos.APITokens, repos.Users)
			plaintext, rec, err := tokenMgr.CreateToken(ctx, owner.ID, teamID, name, scopes, expiresAt)
			if err != nil {
				return err
			}

			auditCtx := auth.WithPrincipal(ctx, auth.SystemPrincipal("secra-cli"))
			_ = auth.NewAuditLogger(repos.AuditLogs).Record(auditCtx, "api_token.create", "api_token", rec.ID.String(), map[string]any{
				"owner_user_id": owner.ID.String(),
				"name":          rec.Name,
				"token_prefix":  rec.TokenPrefix,
				"scopes":        rec.Scopes,
				"via":           "cli",
			})

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created Scoped API Token %s (id=%s, prefix=%s, scopes=%s)\n",
				rec.Name, rec.ID, rec.TokenPrefix, strings.Join(rec.Scopes, ","))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Token (store securely, shown once): %s\n", plaintext)
			return nil
		},
	}

	cmd.Flags().StringVar(&username, "user", "", "Owner username or UUID (required)")
	cmd.Flags().StringVar(&name, "name", "", "Descriptive token name (required)")
	cmd.Flags().StringVar(&teamRef, "team", "", "Optional Team UUID or slug scope")
	cmd.Flags().StringVar(&scopesRaw, "scopes", domain.ScopeIntelRead, "Comma-separated scopes (intel:read,triage:write,ingest:submit,ingest:publish,assets:read,assets:write,admin)")
	cmd.Flags().DurationVar(&expiresIn, "expires-in", 0, "Optional token TTL duration (e.g. 720h; 0 = never expires)")
	return cmd
}

func newTokenListCmd(factory StoreFactory) *cobra.Command {
	var (
		username       string
		teamRef        string
		includeRevoked bool
		pageSize       int
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List Scoped API Token metadata",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			repos, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			defer cleanup()

			filter := domain.APITokenFilter{
				IncludeRevoked: includeRevoked,
				Page:           domain.PageRequest{Page: 1, PageSize: pageSize},
			}
			if strings.TrimSpace(username) != "" {
				owner, err := resolveUserByIDOrUsername(ctx, repos.Users, username)
				if err != nil {
					return err
				}
				uid := owner.ID
				filter.UserID = &uid
			}
			if strings.TrimSpace(teamRef) != "" {
				team, err := repos.Teams.GetByIDOrSlug(ctx, strings.TrimSpace(teamRef))
				if err != nil {
					return err
				}
				tid := team.ID
				filter.TeamID = &tid
			}

			tokens, total, err := repos.APITokens.List(ctx, filter)
			if err != nil {
				return fmt.Errorf("list api tokens: %w", err)
			}

			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "ID\tNAME\tPREFIX\tSCOPES\tEXPIRES\tSTATUS")
			for _, t := range tokens {
				status := "active"
				if t.RevokedAt != nil {
					status = "revoked"
				} else if t.ExpiresAt != nil && time.Now().UTC().After(*t.ExpiresAt) {
					status = "expired"
				}
				exp := "never"
				if t.ExpiresAt != nil {
					exp = t.ExpiresAt.UTC().Format(time.RFC3339)
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
					t.ID, t.Name, t.TokenPrefix, strings.Join(t.Scopes, ","), exp, status)
			}
			_ = tw.Flush()
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Total: %d\n", total)
			return nil
		},
	}

	cmd.Flags().StringVar(&username, "user", "", "Filter by owner username or UUID")
	cmd.Flags().StringVar(&teamRef, "team", "", "Filter by Team UUID or slug")
	cmd.Flags().BoolVar(&includeRevoked, "include-revoked", false, "Include revoked tokens")
	cmd.Flags().IntVar(&pageSize, "limit", 50, "Maximum number of tokens to display")
	return cmd
}

func newTokenRevokeCmd(factory StoreFactory) *cobra.Command {
	var tokenID string

	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke a Scoped API Token by ID",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			id, err := uuid.Parse(strings.TrimSpace(tokenID))
			if err != nil {
				return fmt.Errorf("%w: valid --id UUID is required", domain.ErrInvalidInput)
			}

			repos, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			defer cleanup()

			revoked, err := repos.APITokens.Revoke(ctx, id, time.Now().UTC())
			if err != nil {
				return fmt.Errorf("revoke api token: %w", err)
			}

			auditCtx := auth.WithPrincipal(ctx, auth.SystemPrincipal("secra-cli"))
			_ = auth.NewAuditLogger(repos.AuditLogs).Record(auditCtx, "api_token.revoke", "api_token", revoked.ID.String(), map[string]any{
				"token_prefix":  revoked.TokenPrefix,
				"owner_user_id": revoked.UserID.String(),
				"via":           "cli",
			})

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Revoked Scoped API Token %s (id=%s, prefix=%s)\n",
				revoked.Name, revoked.ID, revoked.TokenPrefix)
			return nil
		},
	}

	cmd.Flags().StringVar(&tokenID, "id", "", "UUID of the Scoped API Token to revoke (required)")
	return cmd
}

func resolveUserByIDOrUsername(ctx context.Context, users domain.UserRepository, idOrUsername string) (*domain.User, error) {
	trimmed := strings.TrimSpace(idOrUsername)
	if id, err := uuid.Parse(trimmed); err == nil {
		return users.GetByID(ctx, id)
	}
	return users.GetByUsername(ctx, trimmed)
}
