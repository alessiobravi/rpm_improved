package store

import (
	"context"
	"fmt"
	"strings"
)

// BackupSchedule is unattended backup, as the panel shows it.
type BackupSchedule struct {
	Enabled    bool   `json:"enabled"`
	EveryHours int    `json:"every_hours"`
	Keep       int    `json:"keep"`
	Directory  string `json:"directory"`
	LastRunAt  string `json:"last_run_at,omitempty"`
	LastOKAt   string `json:"last_ok_at,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	LastBytes  int64  `json:"last_bytes"`
	// Derived, so the screen need not do date arithmetic.
	Due bool `json:"due"`
}

func (s *Store) BackupScheduleGet(ctx context.Context, tenant int64) (*BackupSchedule, error) {
	var b BackupSchedule
	var run, ok *string
	err := s.Pool.QueryRow(ctx, `
		SELECT enabled, every_hours, keep, directory,
		       to_char(last_run_at,'YYYY-MM-DD HH24:MI'),
		       to_char(last_ok_at, 'YYYY-MM-DD HH24:MI'),
		       last_error, last_bytes,
		       (enabled AND (last_run_at IS NULL
		        OR last_run_at < now() - make_interval(hours => every_hours)))
		FROM backup_schedule WHERE tenant_id=$1`, tenant).
		Scan(&b.Enabled, &b.EveryHours, &b.Keep, &b.Directory,
			&run, &ok, &b.LastError, &b.LastBytes, &b.Due)
	if err != nil {
		return &BackupSchedule{EveryHours: 24, Keep: 7,
			Directory: "/var/lib/rpm-backups"}, nil
	}
	if run != nil {
		b.LastRunAt = *run
	}
	if ok != nil {
		b.LastOKAt = *ok
	}
	return &b, nil
}

func (s *Store) BackupScheduleSave(ctx context.Context, tenant int64, in BackupSchedule) error {
	in.Directory = strings.TrimSpace(in.Directory)
	if in.EveryHours < 1 || in.EveryHours > 720 {
		return fmt.Errorf("back up every 1 to 720 hours, not %d", in.EveryHours)
	}
	if in.Keep < 1 || in.Keep > 365 {
		return fmt.Errorf("keep between 1 and 365 archives, not %d", in.Keep)
	}
	if !strings.HasPrefix(in.Directory, "/") {
		return fmt.Errorf("the directory must be an absolute path")
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO backup_schedule (tenant_id, enabled, every_hours, keep, directory)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (tenant_id) DO UPDATE SET
		  enabled=$2, every_hours=$3, keep=$4, directory=$5`,
		tenant, in.Enabled, in.EveryHours, in.Keep, in.Directory)
	return err
}

func (s *Store) BackupScheduleResult(ctx context.Context, tenant int64, ok bool, bytes int64, msg string) {
	if ok {
		_, _ = s.Pool.Exec(ctx, `
			UPDATE backup_schedule
			   SET last_run_at=now(), last_ok_at=now(), last_error='', last_bytes=$2
			 WHERE tenant_id=$1`, tenant, bytes)
		return
	}
	_, _ = s.Pool.Exec(ctx, `
		UPDATE backup_schedule SET last_run_at=now(), last_error=$2 WHERE tenant_id=$1`,
		tenant, msg)
}
