package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type PendingEnrollment struct {
	ID           string
	Username     string
	DisplayName  string
	Email        string
	PasswordEnc  string // plaintext kept encrypted-at-rest OR only set on verify? See note below.
	Locale       string
	InviteCode   string
	InviteTier   string
	ExpiresAt    time.Time
}

type AppPasswordRow struct {
	ID          string
	Username    string
	Service     string
	DeviceLabel string
	Hash        string
	CreatedAt   time.Time
	RevokedAt   *time.Time
}

type PortalStore interface {
	Ping(ctx context.Context) error
	ValidateInvite(ctx context.Context, code string) (string, error)
	CreatePendingEnrollment(ctx context.Context, tokenHash string, pe PendingEnrollment) error
	ConsumePendingEnrollment(ctx context.Context, tokenHash string) (PendingEnrollment, error)
	ClearPendingPassword(ctx context.Context, tokenHash string) error
	ListActiveAppPasswords(ctx context.Context, username string) ([]AppPasswordRow, error)
	CreateAppPassword(ctx context.Context, id, username, service, deviceLabel, phcHash string) error
	RevokeAppPassword(ctx context.Context, id, username string) (bool, error)
	ExportServiceHashes(ctx context.Context, service string) ([]AppPasswordRow, error)
}

var (
	ErrInviteInvalid     = errors.New("invalid_invite")
	ErrInviteUnavailable = errors.New("invite_unavailable")
	ErrEnrollmentInvalid = errors.New("verify_invalid")
)

type Store struct {
	Pool *pgxpool.Pool
}

func (s *Store) Ping(ctx context.Context) error {
	return s.Pool.Ping(ctx)
}

func (s *Store) ClearPendingPassword(ctx context.Context, tokenHash string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE pending_enrollments SET password_enc = '' WHERE token_hash = $1`, tokenHash)
	return err
}

func OpenStore(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	s := &Store{Pool: pool}
	if err := s.Migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() {
	if s.Pool != nil {
		s.Pool.Close()
	}
}

func (s *Store) Migrate(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS invites (
			code        TEXT PRIMARY KEY,
			tier        TEXT NOT NULL,
			created_by  TEXT NOT NULL DEFAULT 'admin',
			created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
			expires_at  TIMESTAMPTZ NOT NULL,
			used_at     TIMESTAMPTZ,
			used_by     TEXT
		);

		CREATE TABLE IF NOT EXISTS pending_enrollments (
			token_hash   TEXT PRIMARY KEY,
			username     TEXT NOT NULL,
			display_name TEXT NOT NULL,
			email        TEXT NOT NULL,
			password_enc TEXT NOT NULL,
			locale       TEXT NOT NULL DEFAULT 'ru',
			invite_code  TEXT,
			invite_tier  TEXT,
			created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
			expires_at   TIMESTAMPTZ NOT NULL,
			consumed_at  TIMESTAMPTZ
		);
		CREATE INDEX IF NOT EXISTS idx_pending_email ON pending_enrollments (lower(email)) WHERE consumed_at IS NULL;
		CREATE INDEX IF NOT EXISTS idx_pending_username ON pending_enrollments (lower(username)) WHERE consumed_at IS NULL;

		CREATE TABLE IF NOT EXISTS app_passwords (
			id           TEXT PRIMARY KEY,
			username     TEXT NOT NULL,
			service      TEXT NOT NULL,
			device_label TEXT NOT NULL,
			hash         TEXT NOT NULL,
			created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
			revoked_at   TIMESTAMPTZ
		);
		CREATE INDEX IF NOT EXISTS idx_app_pw_active ON app_passwords (lower(username), service) WHERE revoked_at IS NULL;
	`)
	return err
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Store) CreateInvite(ctx context.Context, code, tier, createdBy string, ttl time.Duration) error {
	c := strings.ToLower(strings.TrimSpace(code))
	if c == "" {
		return errors.New("invite code must not be empty")
	}
	if _, ok := AllowedInviteTiers[tier]; !ok {
		return fmt.Errorf("invalid invite tier %q", tier)
	}
	if ttl <= 0 {
		return fmt.Errorf("invite ttl must be positive, got %s", ttl)
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO invites (code, tier, created_by, expires_at)
		VALUES ($1, $2, $3, $4)
	`, c, tier, createdBy, time.Now().Add(ttl))
	return err
}

func (s *Store) ValidateInvite(ctx context.Context, code string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(code))
	if c == "" {
		return "", nil
	}
	var tier string
	err := s.Pool.QueryRow(ctx, `
		SELECT tier FROM invites
		WHERE lower(code) = lower($1) AND used_at IS NULL AND expires_at > now()
	`, c).Scan(&tier)
	if err != nil {
		return "", ErrInviteInvalid
	}
	if _, ok := AllowedInviteTiers[tier]; !ok {
		return "", ErrInviteInvalid
	}
	return tier, nil
}

func (s *Store) CreatePendingEnrollment(ctx context.Context, tokenHash string, pe PendingEnrollment) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO pending_enrollments
			(token_hash, username, display_name, email, password_enc, locale, invite_code, invite_tier, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),NULLIF($8,''),$9)
	`, tokenHash, pe.Username, pe.DisplayName, pe.Email, pe.PasswordEnc, pe.Locale, pe.InviteCode, pe.InviteTier, pe.ExpiresAt)
	return err
}

func (s *Store) ConsumePendingEnrollment(ctx context.Context, tokenHash string) (PendingEnrollment, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return PendingEnrollment{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var pe PendingEnrollment
	var invCode, invTier *string
	err = tx.QueryRow(ctx, `
		UPDATE pending_enrollments
		SET consumed_at = now()
		WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > now()
		RETURNING username, display_name, email, password_enc, locale, invite_code, invite_tier
	`, tokenHash).Scan(&pe.Username, &pe.DisplayName, &pe.Email, &pe.PasswordEnc, &pe.Locale, &invCode, &invTier)
	if err != nil {
		return PendingEnrollment{}, ErrEnrollmentInvalid
	}
	if invCode != nil && *invCode != "" {
		// Reject tampered or disallowed tier values and roll back rather than
		// silently downgrading or granting an unexpected group.
		if invTier == nil {
			return PendingEnrollment{}, ErrInviteInvalid
		}
		if _, ok := AllowedInviteTiers[*invTier]; !ok {
			return PendingEnrollment{}, ErrInviteInvalid
		}
		tag, err := tx.Exec(ctx, `
			UPDATE invites SET used_at = now(), used_by = $2
			WHERE lower(code) = lower($1) AND used_at IS NULL AND expires_at > now()
		`, *invCode, pe.Username)
		if err != nil {
			return PendingEnrollment{}, err
		}
		if tag.RowsAffected() != 1 {
			return PendingEnrollment{}, ErrInviteUnavailable
		}
		pe.InviteCode = *invCode
		pe.InviteTier = *invTier
	}
	if err := tx.Commit(ctx); err != nil {
		return PendingEnrollment{}, err
	}
	return pe, nil
}

func (s *Store) CreateAppPassword(ctx context.Context, id, username, service, deviceLabel, phcHash string) error {
	if !AllowedAppPasswordServices[service] {
		return fmt.Errorf("unsupported service %q", service)
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO app_passwords (id, username, service, device_label, hash)
		VALUES ($1, $2, $3, $4, $5)
	`, id, strings.ToLower(strings.TrimSpace(username)), service, strings.TrimSpace(deviceLabel), phcHash)
	return err
}

func (s *Store) ListActiveAppPasswords(ctx context.Context, username string) ([]AppPasswordRow, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, username, service, device_label, created_at
		FROM app_passwords
		WHERE lower(username) = lower($1) AND revoked_at IS NULL
		ORDER BY created_at DESC
	`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppPasswordRow
	for rows.Next() {
		var r AppPasswordRow
		if err := rows.Scan(&r.ID, &r.Username, &r.Service, &r.DeviceLabel, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RevokeAppPassword(ctx context.Context, id, username string) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `
		UPDATE app_passwords SET revoked_at = now()
		WHERE id = $1 AND lower(username) = lower($2) AND revoked_at IS NULL
	`, id, username)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) ExportServiceHashes(ctx context.Context, service string) ([]AppPasswordRow, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, username, service, device_label, hash, created_at
		FROM app_passwords
		WHERE service = $1 AND revoked_at IS NULL
		ORDER BY lower(username), created_at DESC
	`, service)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppPasswordRow
	for rows.Next() {
		var r AppPasswordRow
		if err := rows.Scan(&r.ID, &r.Username, &r.Service, &r.DeviceLabel, &r.Hash, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// WriteDovecotAppPasswordsFile atomically writes active mail App Password hashes
// in the tab-separated format consumed by our Dovecot 2.4 Lua passdb script.
// Format per line: <local_user>\t{ARGON2ID}$argon2id$...
func WriteDovecotAppPasswordsFile(destPath string, rows []AppPasswordRow) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Generated by identity-portal. Do not edit manually.\n")
	for _, r := range rows {
		user := strings.ToLower(strings.TrimSpace(r.Username))
		hash := strings.TrimSpace(r.Hash)
		if !strings.HasPrefix(hash, "{ARGON2ID}") {
			hash = "{ARGON2ID}" + hash
		}
		b.WriteString(user)
		b.WriteByte('\t')
		b.WriteString(hash)
		b.WriteByte('\n')
	}
	tmp, err := os.CreateTemp(dir, ".app-passwords-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.WriteString(b.String()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return err
	}
	cleanup = false
	// fsync parent directory so the rename is durable across power loss.
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}
