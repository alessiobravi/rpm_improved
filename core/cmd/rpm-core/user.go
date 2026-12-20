package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// userCmd is the way back in. A panel you can be locked out of with no
// recovery path is an outage waiting to happen: a forgotten password, a lost
// authenticator, a colleague who left. Every path here needs shell access on
// the host, which is a higher bar than the web interface itself.
func userCmd(ctx context.Context, s *store.Store, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: rpm-core user <list|add|passwd|mfa-reset> [...]")
	}
	switch args[0] {

	case "list":
		us, err := s.AllUsers(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("%-4s %-14s %-32s %-22s %-6s %s\n", "ID", "ORG", "EMAIL", "NAME", "2FA", "STATE")
		for _, u := range us {
			state, mfa := "active", "no"
			if u.Disabled {
				state = "disabled"
			}
			if u.TOTPEnrolled {
				mfa = "totp"
			}
			fmt.Printf("%-4d %-14s %-32s %-22s %-6s %s\n", u.ID, u.Organisation, u.Email, u.Name, mfa, state)
		}
		return nil

	case "add":
		if len(args) < 2 {
			return errors.New("usage: rpm-core user add <email> [name]")
		}
		email, name := args[1], args[1]
		if len(args) > 2 {
			name = args[2]
		}
		pw, err := generatedPassword()
		if err != nil {
			return err
		}
		tenant, err := s.FirstTenant(ctx)
		if err != nil {
			return fmt.Errorf("no tenant exists yet: %w", err)
		}
		// owner, because this command is how an installation gets its first
		// account and how access is recovered when the panel cannot be
		// reached. It said "admin", which was a real role until the set was
		// reduced to three -- and then it was a role that granted nothing,
		// so every account made here could sign in and do absolutely
		// nothing, with no error anywhere to say why.
		u, err := s.CreateUser(ctx, tenant, name, email, pw, []string{"owner"})
		if err != nil {
			return err
		}
		if err := s.RequirePasswordChange(ctx, tenant, u.ID); err != nil {
			return err
		}
		fmt.Printf("created %s (id %d)\n", email, u.ID)
		return showOnce(pw)

	case "passwd":
		if len(args) < 2 {
			return errors.New("usage: rpm-core user passwd <email>")
		}
		ut, err := s.TenantForEmail(ctx, args[1])
		if err != nil {
			return err
		}
		id, err := s.UserIDByEmail(ctx, ut, args[1])
		if err != nil {
			return err
		}
		// Generated, never typed: a password given on a command line lands in
		// shell history, and one invented under pressure is usually weak.
		pw, err := generatedPassword()
		if err != nil {
			return err
		}
		if err := s.SetPassword(ctx, id, pw); err != nil {
			return err
		}
		if err := s.RequirePasswordChange(ctx, ut, id); err != nil {
			return err
		}
		fmt.Printf("password reset for %s; every existing session was ended\n", args[1])
		return showOnce(pw)

	case "mfa-reset":
		if len(args) < 2 {
			return errors.New("usage: rpm-core user mfa-reset <email>")
		}
		ut, err := s.TenantForEmail(ctx, args[1])
		if err != nil {
			return err
		}
		id, err := s.UserIDByEmail(ctx, ut, args[1])
		if err != nil {
			return err
		}
		if err := s.ResetMFA(ctx, ut, id); err != nil {
			return err
		}
		fmt.Printf("two-step verification and passkeys cleared for %s\n", args[1])
		fmt.Println("They will be asked to enrol again at the next sign-in.")
		return nil
	}
	return fmt.Errorf("unknown: user %s", args[0])
}

func showOnce(pw string) error {
	fmt.Printf("\n  password: %s\n\n", pw)
	fmt.Println("Shown once, and never stored in readable form.")
	fmt.Println("It must be changed at first sign-in.")
	return nil
}

func generatedPassword() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func cmdUser(ctx context.Context) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	return userCmd(ctx, s, os.Args[2:])
}
