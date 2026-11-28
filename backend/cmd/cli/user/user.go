package user

import (
	"context"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/config"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/storage"
)

// StoreFactory opens storage repositories for CLI execution and returns a cleanup callback.
type StoreFactory func(ctx context.Context) (*storage.Repositories, func(), error)

func defaultStoreFactory(ctx context.Context) (*storage.Repositories, func(), error) {
	cfg := config.Load()
	wrapper, err := storage.ConnectFromConfig(ctx, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("connect database: %w", err)
	}
	return storage.NewRepositories(wrapper.DB), func() { _ = wrapper.Close() }, nil
}

// NewUserCommand constructs the `secra user` subcommand tree (create, list, reset-password, bootstrap-admin).
func NewUserCommand() *cobra.Command {
	return NewUserCommandWithFactory(defaultStoreFactory)
}

// NewUserCommandWithFactory constructs the `secra user` subcommand tree with a custom StoreFactory.
func NewUserCommandWithFactory(factory StoreFactory) *cobra.Command {
	if factory == nil {
		factory = defaultStoreFactory
	}

	cmd := &cobra.Command{
		Use:   "user",
		Short: "Manage SECRA local user accounts",
	}
	cmd.AddCommand(
		newUserCreateCmd(factory),
		newUserListCmd(factory),
		newUserResetPasswordCmd(factory),
		newUserBootstrapAdminCmd(factory),
	)
	return cmd
}

func newUserCreateCmd(factory StoreFactory) *cobra.Command {
	var (
		username string
		email    string
		password string
		role     string
		locale   string
		timezone string
	)

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new local user account",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			username = strings.TrimSpace(username)
			email = strings.TrimSpace(email)
			if username == "" {
				return fmt.Errorf("%w: --username is required", domain.ErrInvalidInput)
			}
			if email == "" || !strings.Contains(email, "@") {
				return fmt.Errorf("%w: valid --email is required", domain.ErrInvalidInput)
			}
			if password == "" {
				return fmt.Errorf("%w: --password is required", domain.ErrInvalidInput)
			}

			orgRole := domain.OrgRole(strings.ToLower(strings.TrimSpace(role)))
			if orgRole == "" {
				orgRole = domain.OrgRoleMember
			}
			if !orgRole.IsValid() {
				return fmt.Errorf("%w: invalid --role %q (expected admin, analyst, or member)", domain.ErrInvalidInput, role)
			}

			hash, err := auth.HashPassword(password)
			if err != nil {
				return err
			}

			repos, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			defer cleanup()

			u := &domain.User{
				Username:     username,
				Email:        email,
				PasswordHash: hash,
				OrgRole:      orgRole,
				AuthProvider: auth.AuthProviderLocal,
				Locale:       locale,
				Timezone:     timezone,
			}
			if err := repos.Users.Create(ctx, u); err != nil {
				return fmt.Errorf("create user: %w", err)
			}

			auditCtx := auth.WithPrincipal(ctx, auth.SystemPrincipal("secra-cli"))
			_ = auth.NewAuditLogger(repos.AuditLogs).Record(auditCtx, "user.create", "user", u.ID.String(), map[string]any{
				"username": u.Username,
				"email":    u.Email,
				"org_role": string(u.OrgRole),
				"via":      "cli",
			})

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created user %s (id=%s, role=%s)\n", u.Username, u.ID, u.OrgRole)
			return nil
		},
	}

	cmd.Flags().StringVar(&username, "username", "", "Unique username (required)")
	cmd.Flags().StringVar(&email, "email", "", "Unique email address (required)")
	cmd.Flags().StringVar(&password, "password", "", "Initial plaintext password (required)")
	cmd.Flags().StringVar(&role, "role", string(domain.OrgRoleMember), "Organization role (admin|analyst|member)")
	cmd.Flags().StringVar(&locale, "locale", "en", "Preferred UI locale (en|zh-TW|ja)")
	cmd.Flags().StringVar(&timezone, "timezone", "UTC", "Preferred IANA timezone")
	return cmd
}

func newUserListCmd(factory StoreFactory) *cobra.Command {
	var (
		query           string
		role            string
		includeDisabled bool
		pageSize        int
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List SECRA user accounts",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			var orgRole domain.OrgRole
			if strings.TrimSpace(role) != "" {
				orgRole = domain.OrgRole(strings.ToLower(strings.TrimSpace(role)))
				if !orgRole.IsValid() {
					return fmt.Errorf("%w: invalid --role %q", domain.ErrInvalidInput, role)
				}
			}

			repos, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			defer cleanup()

			users, total, err := repos.Users.List(ctx, domain.UserFilter{
				Query:           query,
				OrgRole:         orgRole,
				IncludeDisabled: includeDisabled,
				Page:            domain.PageRequest{Page: 1, PageSize: pageSize},
			})
			if err != nil {
				return fmt.Errorf("list users: %w", err)
			}

			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "ID\tUSERNAME\tEMAIL\tROLE\tSTATUS")
			for _, u := range users {
				status := "active"
				if u.DisabledAt != nil {
					status = "disabled"
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", u.ID, u.Username, u.Email, u.OrgRole, status)
			}
			_ = tw.Flush()
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Total: %d\n", total)
			return nil
		},
	}

	cmd.Flags().StringVar(&query, "query", "", "Filter by username or email substring")
	cmd.Flags().StringVar(&role, "role", "", "Filter by org role (admin|analyst|member)")
	cmd.Flags().BoolVar(&includeDisabled, "include-disabled", false, "Include disabled user accounts")
	cmd.Flags().IntVar(&pageSize, "limit", 50, "Maximum number of users to display")
	return cmd
}

func newUserResetPasswordCmd(factory StoreFactory) *cobra.Command {
	var (
		username string
		userID   string
		password string
	)

	cmd := &cobra.Command{
		Use:   "reset-password",
		Short: "Reset a local user's password",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			if strings.TrimSpace(username) == "" && strings.TrimSpace(userID) == "" {
				return fmt.Errorf("%w: either --username or --id is required", domain.ErrInvalidInput)
			}
			if password == "" {
				return fmt.Errorf("%w: --password is required", domain.ErrInvalidInput)
			}

			hash, err := auth.HashPassword(password)
			if err != nil {
				return err
			}

			repos, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			defer cleanup()

			var u *domain.User
			if strings.TrimSpace(userID) != "" {
				id, err := uuid.Parse(strings.TrimSpace(userID))
				if err != nil {
					return fmt.Errorf("%w: invalid --id UUID", domain.ErrInvalidInput)
				}
				u, err = repos.Users.GetByID(ctx, id)
				if err != nil {
					return err
				}
			} else {
				u, err = repos.Users.GetByUsername(ctx, strings.TrimSpace(username))
				if err != nil {
					return err
				}
			}

			u.PasswordHash = hash
			if err := repos.Users.Update(ctx, u); err != nil {
				return fmt.Errorf("update password: %w", err)
			}

			auditCtx := auth.WithPrincipal(ctx, auth.SystemPrincipal("secra-cli"))
			_ = auth.NewAuditLogger(repos.AuditLogs).Record(auditCtx, "user.reset_password", "user", u.ID.String(), map[string]any{
				"username": u.Username,
				"via":      "cli",
			})

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Password reset for user %s (id=%s)\n", u.Username, u.ID)
			return nil
		},
	}

	cmd.Flags().StringVar(&username, "username", "", "Username of target account")
	cmd.Flags().StringVar(&userID, "id", "", "UUID of target account")
	cmd.Flags().StringVar(&password, "password", "", "New plaintext password (required)")
	return cmd
}

func newUserBootstrapAdminCmd(factory StoreFactory) *cobra.Command {
	var (
		username string
		password string
		email    string
	)

	cmd := &cobra.Command{
		Use:   "bootstrap-admin",
		Short: "Create the default Admin account and Default Team when the users table is empty",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			cfg := config.Load()
			if strings.TrimSpace(username) == "" {
				username = cfg.DefaultAdminUsername
			}
			if password == "" {
				password = cfg.DefaultAdminPassword
			}

			repos, cleanup, err := factory(ctx)
			if err != nil {
				return err
			}
			defer cleanup()

			res, err := auth.BootstrapDefaultAdmin(ctx, repos.Users, repos.Teams, username, password, email)
			if err != nil {
				return err
			}
			if !res.Created {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Skipped bootstrap: users already exist.")
				return nil
			}

			auditCtx := auth.WithPrincipal(ctx, auth.SystemPrincipal("secra-cli"))
			_ = auth.NewAuditLogger(repos.AuditLogs).Record(auditCtx, "user.bootstrap_admin", "user", res.Admin.ID.String(), map[string]any{
				"username": res.Admin.Username,
				"email":    res.Admin.Email,
				"via":      "cli",
			})

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Bootstrapped default admin %s (id=%s) and team %s\n",
				res.Admin.Username, res.Admin.ID, res.Team.Slug)
			return nil
		},
	}

	cmd.Flags().StringVar(&username, "username", "", "Admin username (defaults to SECRA_ADMIN_USER)")
	cmd.Flags().StringVar(&password, "password", "", "Admin password (defaults to SECRA_ADMIN_PWD)")
	cmd.Flags().StringVar(&email, "email", "", "Admin email (defaults to <username>@secra.local)")
	return cmd
}
