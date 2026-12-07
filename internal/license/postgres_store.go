package license

import (
	"context"
	"database/sql"
	"errors"
)

// PostgresPersistence 将授权状态持久化至 PostgreSQL system_license_state 表。
type PostgresPersistence struct {
	DB *sql.DB
}

// LoadLicenseRecord 读取数据库中的授权记录；若尚未初始化则返回 nil。
func (p *PostgresPersistence) LoadLicenseRecord(ctx context.Context) (*Record, error) {
	if p == nil || p.DB == nil {
		return nil, nil
	}
	var rec Record
	err := p.DB.QueryRowContext(ctx, `
		SELECT project, machine_id, license_code, algorithm, license_type,
		       revoked, revoked_reason, clock_stamp, activated_at, activated_by,
		       last_online_sync, last_online_state, last_online_error, last_server_unix
		FROM system_license_state
		WHERE id = 'default'
	`).Scan(
		&rec.Project, &rec.MachineID, &rec.LicenseCode, &rec.Algorithm, &rec.LicenseType,
		&rec.Revoked, &rec.RevokedReason, &rec.ClockStamp, &rec.ActivatedAt, &rec.ActivatedBy,
		&rec.LastOnlineSync, &rec.LastOnlineState, &rec.LastOnlineError, &rec.LastServerUnix,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// SaveLicenseRecord 以幂等 Upsert 保存授权记录。
func (p *PostgresPersistence) SaveLicenseRecord(ctx context.Context, rec Record) error {
	if p == nil || p.DB == nil {
		return nil
	}
	_, err := p.DB.ExecContext(ctx, `
		INSERT INTO system_license_state (
			id, project, machine_id, license_code, algorithm, license_type,
			revoked, revoked_reason, clock_stamp, activated_at, activated_by,
			last_online_sync, last_online_state, last_online_error, last_server_unix, updated_at
		) VALUES (
			'default', $1, $2, $3, $4, $5,
			$6, $7, $8, $9, $10,
			$11, $12, $13, $14, now()
		)
		ON CONFLICT (id) DO UPDATE SET
			project = EXCLUDED.project,
			machine_id = EXCLUDED.machine_id,
			license_code = EXCLUDED.license_code,
			algorithm = EXCLUDED.algorithm,
			license_type = EXCLUDED.license_type,
			revoked = EXCLUDED.revoked,
			revoked_reason = EXCLUDED.revoked_reason,
			clock_stamp = EXCLUDED.clock_stamp,
			activated_at = EXCLUDED.activated_at,
			activated_by = EXCLUDED.activated_by,
			last_online_sync = EXCLUDED.last_online_sync,
			last_online_state = EXCLUDED.last_online_state,
			last_online_error = EXCLUDED.last_online_error,
			last_server_unix = EXCLUDED.last_server_unix,
			updated_at = now()
	`,
		rec.Project, rec.MachineID, rec.LicenseCode, rec.Algorithm, rec.LicenseType,
		rec.Revoked, rec.RevokedReason, rec.ClockStamp, rec.ActivatedAt, rec.ActivatedBy,
		rec.LastOnlineSync, rec.LastOnlineState, rec.LastOnlineError, rec.LastServerUnix,
	)
	return err
}
