package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/backup"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// backupCmd makes and restores an encrypted copy of everything.
//
// Deliberately a CLI command and not an API endpoint. A backup of this
// database is every private key you hold; an HTTP route that produces one
// is a route that has to be perfectly guarded forever. This needs shell
// access on the host, which is the same bar as the recovery commands.
func backupCmd(ctx context.Context, s *store.Store, dsn string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: rpm-core backup <create|inspect|restore> [...]")
	}
	switch args[0] {

	case "create":
		if len(args) < 2 {
			return errors.New("usage: rpm-core backup create <file> [--passphrase-file F]")
		}
		pass, err := passphrase(args[2:], true)
		if err != nil {
			return err
		}
		return doBackup(ctx, s, dsn, args[1], pass)

	case "inspect":
		if len(args) < 2 {
			return errors.New("usage: rpm-core backup inspect <file>")
		}
		f, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer f.Close()
		m, err := backup.ReadManifest(f)
		if err != nil {
			return err
		}
		fmt.Printf("  format    %s\n", m.Format)
		fmt.Printf("  created   %s", m.CreatedAt.Local().Format(time.RFC1123))
		if age := time.Since(m.CreatedAt); age > 0 {
			fmt.Printf("  (%s ago)", humanAge(age))
		}
		fmt.Println()
		fmt.Printf("  version   %s\n", m.Version)
		fmt.Printf("  schema    %d\n", m.Schema)
		fmt.Printf("  database  %s\n", m.Database)
		if m.Host != "" {
			fmt.Printf("  from      %s\n", m.Host)
		}
		if len(m.Counts) > 0 {
			fmt.Println("  contents")
			for _, k := range sortedKeys(m.Counts) {
				fmt.Printf("    %-22s %d\n", k, m.Counts[k])
			}
		}
		fmt.Println("\n  The contents are encrypted. This header is not, so you can")
		fmt.Println("  identify an archive without unlocking it.")
		return nil

	case "restore":
		if len(args) < 2 {
			return errors.New(
				"usage: rpm-core backup restore <file> [--passphrase-file F] [--force]")
		}
		pass, err := passphrase(args[2:], false)
		if err != nil {
			return err
		}
		return doRestore(ctx, s, dsn, args[1], pass, has(args, "--force"))
	}
	return fmt.Errorf("unknown: backup %s", args[0])
}

func doBackup(ctx context.Context, s *store.Store, dsn, path, pass string) error {
	schema, err := s.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	counts, _ := s.RowCounts(ctx)
	host, _ := os.Hostname()

	m := backup.Manifest{
		Format: "rpm-backup-1", CreatedAt: time.Now().UTC(),
		Version: version, Schema: schema,
		Database: backup.Redact(dsn), Host: host, Counts: counts,
	}

	// Written to a temporary name and renamed at the end, so an
	// interrupted run never leaves something that looks like a backup.
	tmp := path + ".partial"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { f.Close(); os.Remove(tmp) }()

	dump, cmd, err := backup.PgDump(dsn)
	if err != nil {
		return err
	}
	if err := backup.Write(f, pass, m, dump); err != nil {
		_ = cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("pg_dump failed: %w", err)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	st, _ := os.Stat(path)
	fmt.Printf("wrote %s (%s), schema %d\n", path, humanBytes(st.Size()), schema)
	fmt.Println("Keep the passphrase somewhere other than beside this file.")
	fmt.Println("Without it the archive is unreadable, including by us.")
	return nil
}

func doRestore(ctx context.Context, s *store.Store, dsn, path, pass string, force bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	m, err := backup.ReadManifest(f)
	if err != nil {
		return err
	}

	// Refuse to restore a schema this binary does not know. The dump
	// would load and then every query would meet a column it has never
	// heard of -- a failure that looks like data corruption rather than
	// like running the wrong version.
	// What this BINARY can apply, not what the target happens to hold:
	// the target is often empty, which is exactly the case a restore
	// exists for.
	known := store.KnownSchema()
	if m.Schema > known {
		return fmt.Errorf(
			"this archive is schema %d and this binary knows %d: it was taken from a NEWER "+
				"version. Upgrade rpm-core first; restoring it here would load data this "+
				"build cannot read", m.Schema, known)
	}
	// An empty target is the normal disaster case, not an error.
	if at, serr := s.SchemaVersion(ctx); serr == nil && at == 0 {
		fmt.Println("target database is empty — restoring into a fresh one")
	}

	// Refuse to overwrite a populated database unless told twice. The
	// commonest restore disaster is restoring onto the wrong one.
	counts, _ := s.RowCounts(ctx)
	populated := 0
	for _, n := range counts {
		populated += n
	}
	if populated > 0 && !force {
		return fmt.Errorf(
			"this database already holds data (%d rows across %d tables). "+
				"Restoring REPLACES all of it. If that is what you want, pass --force",
			populated, len(counts))
	}

	in, cmd, err := backup.PsqlRestore(dsn)
	if err != nil {
		return err
	}
	rerr := backup.Read(f, pass, in)
	cerr := in.Close()
	werr := cmd.Wait()
	if rerr != nil {
		return rerr
	}
	if cerr != nil {
		return cerr
	}
	if werr != nil {
		return fmt.Errorf("psql failed: %w", werr)
	}
	fmt.Printf("restored from %s (taken %s, schema %d)\n",
		path, m.CreatedAt.Local().Format(time.RFC1123), m.Schema)
	fmt.Println("Every session was invalidated with the old data; people will sign in again.")
	fmt.Println("Run `rpm-core migrate`, then apply, so the proxies are rendered from this state.")
	return nil
}

// passphrase reads it from a file or the environment, never from an
// argument: a passphrase on the command line is in the shell history and
// in every `ps` on the machine.
func passphrase(args []string, confirmNew bool) (string, error) {
	for i, a := range args {
		if a == "--passphrase-file" && i+1 < len(args) {
			b, err := os.ReadFile(args[i+1])
			if err != nil {
				return "", err
			}
			return strings.TrimRight(string(b), "\r\n"), nil
		}
	}
	if v := os.Getenv("RPM_BACKUP_PASSPHRASE"); v != "" {
		return v, nil
	}
	return "", errors.New(
		"set RPM_BACKUP_PASSPHRASE or pass --passphrase-file. It is never accepted as an " +
			"argument: that would put every private key you hold into the shell history")
}

func has(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

func humanAge(d time.Duration) string {
	switch {
	case d > 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d > 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d minutes", int(d.Minutes()))
}

var _ = io.Discard

func cmdBackup(ctx context.Context) error {
	dsn := os.Getenv("RPM_DB_DSN")
	if dsn == "" {
		return errors.New("RPM_DB_DSN is not set")
	}
	s, err := store.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer s.Close()
	return backupCmd(ctx, s, dsn, os.Args[2:])
}
