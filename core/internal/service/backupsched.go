package service

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/backup"
)

// BackupDSN is the connection string backups are taken from, and
// BackupVersion/BackupSchema go into the manifest. Set at startup
// beside the rest of the service's configuration.
type backupCfg struct {
	DSN     string
	Version string
}

// SetBackupConfig gives the scheduler what it needs to take a dump.
// The schema number is deliberately not here: it changes when a
// migration runs, so it is read at backup time rather than pinned at
// startup — a manifest claiming the wrong schema would make a restore
// refuse a perfectly good archive.
func (s *Service) SetBackupConfig(dsn, version string) {
	s.backup = backupCfg{DSN: dsn, Version: version}
}

// RunScheduledBackup writes one archive and prunes the old ones.
//
// The passphrase comes from the environment and is never stored: a
// backup holds the whole control plane, so keeping the key that opens
// it inside the database it was taken from would mean anyone with
// either has both.
func (s *Service) RunScheduledBackup(ctx context.Context, tenant int64) (path string, size int64, err error) {
	defer func() {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		s.Store.BackupScheduleResult(ctx, tenant, err == nil, size, msg)
	}()

	pass := os.Getenv("RPM_BACKUP_PASSPHRASE")
	if strings.TrimSpace(pass) == "" {
		return "", 0, fmt.Errorf(
			"RPM_BACKUP_PASSPHRASE is not set, so nothing can be encrypted and " +
				"nothing was written. An unencrypted backup of this database is " +
				"every certificate key in one file")
	}
	cfg, cerr := s.Store.BackupScheduleGet(ctx, tenant)
	if cerr != nil {
		return "", 0, cerr
	}
	if err := os.MkdirAll(cfg.Directory, 0o700); err != nil {
		return "", 0, fmt.Errorf("cannot write to %s: %w", cfg.Directory, err)
	}

	counts, _ := s.Store.RowCounts(ctx)
	host, _ := os.Hostname()
	schema, _ := s.Store.SchemaVersion(ctx)
	m := backup.Manifest{
		Format: "rpm-backup-1", CreatedAt: time.Now().UTC(),
		Version: s.backup.Version, Schema: schema,
		Database: backup.Redact(s.backup.DSN), Host: host, Counts: counts,
	}

	name := fmt.Sprintf("rpm-%s.backup", time.Now().UTC().Format("20060102-150405"))
	path = filepath.Join(cfg.Directory, name)

	// Written under a temporary name and renamed at the end, exactly as
	// the command does: an interrupted run must never leave something
	// that looks like a backup.
	tmp := path + ".partial"
	f, ferr := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if ferr != nil {
		return "", 0, ferr
	}
	cleanup := func() { f.Close(); os.Remove(tmp) }

	dump, cmd, derr := backup.PgDump(s.backup.DSN)
	if derr != nil {
		cleanup()
		return "", 0, derr
	}
	if werr := backup.Write(f, pass, m, dump); werr != nil {
		_ = cmd.Wait()
		cleanup()
		return "", 0, werr
	}
	if werr := cmd.Wait(); werr != nil {
		cleanup()
		return "", 0, fmt.Errorf("pg_dump failed: %w", werr)
	}
	if serr := f.Sync(); serr != nil {
		cleanup()
		return "", 0, serr
	}
	if cerr := f.Close(); cerr != nil {
		os.Remove(tmp)
		return "", 0, cerr
	}
	if rerr := os.Rename(tmp, path); rerr != nil {
		os.Remove(tmp)
		return "", 0, rerr
	}
	if st, serr := os.Stat(path); serr == nil {
		size = st.Size()
	}

	// Pruned only after a good archive exists. Pruning first would turn
	// a failed backup into a lost one.
	pruned := prune(cfg.Directory, cfg.Keep)
	slog.Info("scheduled backup written", "path", path, "bytes", size, "pruned", pruned)
	return path, size, nil
}

// prune keeps the newest `keep` archives and removes the rest.
func prune(dir string, keep int) int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	names := []string{}
	for _, e := range ents {
		n := e.Name()
		// Only our own, and never a .partial: one may be in flight.
		if !e.IsDir() && strings.HasPrefix(n, "rpm-") && strings.HasSuffix(n, ".backup") {
			names = append(names, n)
		}
	}
	// The name carries a sortable timestamp, so this is oldest-first
	// without stat-ing anything.
	sort.Strings(names)
	removed := 0
	for i := 0; i < len(names)-keep; i++ {
		if os.Remove(filepath.Join(dir, names[i])) == nil {
			removed++
		}
	}
	return removed
}

// BackupLoop runs what is due. Hourly, because the schedules are in
// hours and one timer is easier to reason about than one per tenant.
func (s *Service) BackupLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	s.runDueBackups(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.runDueBackups(ctx)
		}
	}
}

func (s *Service) runDueBackups(ctx context.Context) {
	tenants, err := s.Store.Tenants(ctx)
	if err != nil {
		return
	}
	for _, tn := range tenants {
		cfg, cerr := s.Store.BackupScheduleGet(ctx, tn.ID)
		if cerr != nil || !cfg.Enabled || !cfg.Due {
			continue
		}
		if _, _, berr := s.RunScheduledBackup(ctx, tn.ID); berr != nil {
			slog.Warn("scheduled backup failed", "tenant", tn.ID, "err", berr)
		}
	}
}

// BackupList is what has actually been written, read from disk rather
// than from a table: the directory is the truth, and a row claiming an
// archive that was deleted underneath us is worse than no row.
type BackupFile struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	At    string `json:"at"`
}

func (s *Service) BackupList(ctx context.Context, tenant int64) ([]BackupFile, error) {
	cfg, err := s.Store.BackupScheduleGet(ctx, tenant)
	if err != nil {
		return nil, err
	}
	ents, rerr := os.ReadDir(cfg.Directory)
	if rerr != nil {
		return []BackupFile{}, nil
	}
	out := []BackupFile{}
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, "rpm-") || !strings.HasSuffix(n, ".backup") {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		out = append(out, BackupFile{
			Name: n, Bytes: info.Size(),
			At: info.ModTime().UTC().Format("2006-01-02 15:04"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// BackupPassphraseSet says whether a backup could run at all. The
// passphrase itself never leaves this process.
func (s *Service) BackupPassphraseSet() bool {
	return strings.TrimSpace(os.Getenv("RPM_BACKUP_PASSPHRASE")) != ""
}
