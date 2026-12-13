package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func cmdToken(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	args := os.Args[2:]
	if len(args) == 0 {
		return errors.New("usage: rpm-core token <new|list|revoke> [...]")
	}
	tenant, err := s.FirstTenant(ctx)
	if err != nil {
		return fmt.Errorf("no tenant exists yet: %w", err)
	}

	switch args[0] {
	case "list":
		ts, err := s.APITokens(ctx, tenant)
		if err != nil {
			return err
		}
		if len(ts) == 0 {
			fmt.Println("No API tokens. Create one with: rpm-core token new <name> --scopes read,write")
			return nil
		}
		fmt.Printf("%-22s %-14s %-20s %-21s %s\n", "NAME", "PREFIX", "SCOPES", "LAST USED", "STATE")
		for _, t := range ts {
			last := "never"
			if t.LastUsedAt != nil {
				last = *t.LastUsedAt
				if t.LastUsedIP != nil && *t.LastUsedIP != "" {
					last += " " + *t.LastUsedIP
				}
			}
			state := "active"
			if t.Revoked {
				state = "revoked"
			} else if t.ExpiresAt != nil {
				state = "expires " + *t.ExpiresAt
			}
			fmt.Printf("%-22s %-14s %-20s %-21s %s\n",
				t.Name, t.Prefix+"…", strings.Join(t.Scopes, ","), last, state)
		}
		return nil

	case "new":
		if len(args) < 2 {
			return errors.New("usage: rpm-core token new <name> [--scopes read,write,apply] [--days N]")
		}
		name := args[1]
		scopes := []string{"read"}
		var ttl time.Duration
		for i := 2; i < len(args); i++ {
			switch args[i] {
			case "--scopes":
				if i+1 >= len(args) {
					return errors.New("--scopes needs a value, for example read,write")
				}
				i++
				scopes = strings.Split(args[i], ",")
			case "--days":
				if i+1 >= len(args) {
					return errors.New("--days needs a number")
				}
				i++
				n, err := strconv.Atoi(args[i])
				if err != nil || n <= 0 {
					return errors.New("--days must be a positive number")
				}
				ttl = time.Duration(n) * 24 * time.Hour
			default:
				return fmt.Errorf("unknown option %q", args[i])
			}
		}
		secret, t, err := s.NewAPIToken(ctx, tenant, name, scopes, nil, ttl)
		if err != nil {
			return err
		}
		fmt.Printf("created %q with scopes %s\n", t.Name, strings.Join(t.Scopes, ","))
		if t.ExpiresAt != nil {
			fmt.Printf("expires %s\n", *t.ExpiresAt)
		} else {
			fmt.Println("no expiry — set one with --days unless this is a long-lived integration")
		}
		fmt.Printf("\n  %s\n\n", secret)
		fmt.Println("Shown once. Only its hash is stored, so a lost token is replaced, not recovered.")
		fmt.Println("Send it as:  Authorization: Bearer <token>")
		return nil

	case "revoke":
		if len(args) < 2 {
			return errors.New("usage: rpm-core token revoke <name>")
		}
		if err := s.RevokeAPIToken(ctx, tenant, args[1]); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("no token named %q", args[1])
			}
			return err
		}
		fmt.Printf("revoked %q; it stops working immediately\n", args[1])
		return nil
	}
	return fmt.Errorf("unknown: token %s", args[0])
}
