package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/database"
	"github.com/irvanmalik48/realm-api/internal/oidc"
)

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func handleOIDCClientCreate(ctx context.Context, db *database.DB, args []string) error {
	fs := flag.NewFlagSet("oidc-client-create", flag.ContinueOnError)
	id := fs.String("id", "", "Client id, e.g. realm-hq")
	name := fs.String("name", "", "Name shown on the sign-in page")
	redirects := fs.String("redirect", "", "Comma-separated redirect URIs (exact match)")
	logoutRedirects := fs.String("post-logout-redirect", "", "Comma-separated post-logout redirect URIs")
	scopes := fs.String("scopes", "", "Comma-separated extra scopes the client may request, e.g. realm:hq")
	firstParty := fs.Bool("first-party", false, "Skip the consent screen (realm's own apps only)")
	noRefresh := fs.Bool("no-refresh", false, "Do not issue refresh tokens")
	requireMFA := fs.Bool("require-mfa", false, "Only users who completed two-factor authentication may sign in")
	devMode := fs.Bool("dev", false, "Allow http redirect URIs (local development only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	secret, err := oidc.CreateClient(ctx, db, &oidc.ClientInput{
		ID:                     *id,
		Name:                   *name,
		RedirectURIs:           splitList(*redirects),
		PostLogoutRedirectURIs: splitList(*logoutRedirects),
		AllowedScopes:          splitList(*scopes),
		FirstParty:             *firstParty,
		AllowRefresh:           !*noRefresh,
		RequireMFA:             *requireMFA,
		DevMode:                *devMode,
	})
	if err != nil {
		return err
	}
	fmt.Printf("OIDC client %q created.\n\nCLIENT SECRET (save it now, it cannot be shown again):\n\n  %s\n\n", *id, secret)
	return nil
}

func handleOIDCClientList(ctx context.Context, db *database.DB) error {
	clients, err := oidc.ListClients(ctx, db)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tNAME\tFIRST PARTY\tMFA\tSTATUS\tREDIRECT URIS")
	for _, c := range clients {
		state := "active"
		if c.DisabledAt != nil {
			state = "disabled " + c.DisabledAt.Format(time.DateOnly)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%v\t%v\t%s\t%s\n", c.ID, c.Name, c.FirstParty, c.RequireMFA, state, strings.Join(c.RedirectURIs, ", "))
	}
	return w.Flush()
}

func handleOIDCClientRotateSecret(ctx context.Context, db *database.DB, args []string) error {
	fs := flag.NewFlagSet("oidc-client-rotate-secret", flag.ContinueOnError)
	id := fs.String("id", "", "Client id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	secret, err := oidc.RotateClientSecret(ctx, db, *id)
	if err != nil {
		return err
	}
	fmt.Printf("New secret for %q (the old one stops working now):\n\n  %s\n\n", *id, secret)
	return nil
}

func handleOIDCClientDisable(ctx context.Context, db *database.DB, args []string) error {
	fs := flag.NewFlagSet("oidc-client-disable", flag.ContinueOnError)
	id := fs.String("id", "", "Client id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := oidc.DisableClient(ctx, db, *id); err != nil {
		return err
	}
	fmt.Printf("Client %q disabled and its tokens revoked.\n", *id)
	return nil
}

func handleOIDCRotateKey(ctx context.Context, db *database.DB, cfg *config.Config) error {
	if cfg.OIDCSecret == "" {
		return errors.New("OIDC_SECRET must be set")
	}
	kid, err := oidc.RotateSigningKey(ctx, db, cfg.OIDCSecret)
	if err != nil {
		return err
	}
	fmt.Printf("New signing key %s is active; previous keys stay published for %s.\n", kid, oidc.KeyRetirementGrace)
	return nil
}
