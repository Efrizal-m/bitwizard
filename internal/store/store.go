// Package store persists BitWizard's server state in a single SQLite file.
//
// Nothing stored here can decrypt a vault. Item blobs and the wrapped vault key are
// ciphertext produced by clients, and credentials are kept as hashes. The few secrets
// the server itself has to read back, such as the one for two-factor codes, arrive here
// already encrypted with a key that lives outside the database.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	_ "github.com/ncruces/go-sqlite3/driver" // pure Go SQLite, registered as "sqlite3"

	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

var (
	ErrNotFound = errors.New("store: not found")
	ErrExists   = errors.New("store: already exists")
	ErrConflict = errors.New("store: revision conflict")
	ErrTrashed  = errors.New("store: item is in the trash")
	ErrFull     = errors.New("store: no room for another attachment")
	// ErrNoAttachment is returned when an item is to have an attachment that is not there, or
	// that belongs to another item.
	ErrNoAttachment = errors.New("store: no such attachment")
	ErrInitialized  = errors.New("store: an account already exists")
)

// migrations are applied in order; PRAGMA user_version records how many have run.
// Never edit an entry that has shipped. Append a new one instead.
var migrations = [][]string{{
	`CREATE TABLE meta (
		key   TEXT PRIMARY KEY,
		value BLOB NOT NULL
	) STRICT`,
	`CREATE TABLE users (
		id                TEXT PRIMARY KEY,
		email             TEXT NOT NULL UNIQUE,
		kdf_alg           TEXT NOT NULL,
		kdf_mem_kib       INTEGER NOT NULL,
		kdf_time          INTEGER NOT NULL,
		kdf_threads       INTEGER NOT NULL,
		kdf_salt          BLOB NOT NULL,
		auth_hash         BLOB NOT NULL,
		wrapped_vault_key BLOB NOT NULL,
		rev               INTEGER NOT NULL DEFAULT 0,
		created_at        INTEGER NOT NULL,
		updated_at        INTEGER NOT NULL
	) STRICT`,
	`CREATE TABLE sessions (
		id           TEXT PRIMARY KEY,
		user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash   BLOB NOT NULL UNIQUE,
		device_name  TEXT NOT NULL,
		created_at   INTEGER NOT NULL,
		last_seen_at INTEGER NOT NULL,
		expires_at   INTEGER NOT NULL,
		ip           TEXT NOT NULL,
		user_agent   TEXT NOT NULL
	) STRICT`,
	`CREATE TABLE items (
		user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		id         TEXT NOT NULL,
		rev        INTEGER NOT NULL,
		blob       BLOB,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		deleted_at INTEGER,
		purged_at  INTEGER,
		PRIMARY KEY (user_id, id)
	) STRICT`,
	`CREATE INDEX items_by_rev ON items (user_id, rev)`,
	`CREATE TABLE audit_events (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id    TEXT NOT NULL,
		type       TEXT NOT NULL,
		at         INTEGER NOT NULL,
		ip         TEXT NOT NULL,
		user_agent TEXT NOT NULL,
		detail     TEXT NOT NULL
	) STRICT`,
}, {
	// Both are encrypted with the server's key. A NULL totp_secret means that there is no
	// authenticator app; a NULL backup_key that no client has supplied one yet.
	`ALTER TABLE users ADD COLUMN totp_secret BLOB`,
	`ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN backup_key BLOB`,
	`CREATE TABLE recovery_codes (
		user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		code_hash BLOB NOT NULL,
		used_at   INTEGER,
		PRIMARY KEY (user_id, code_hash)
	) STRICT`,
}, {
	// item_id is NULL until an item takes the attachment.
	`CREATE TABLE attachments (
		user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		id         TEXT NOT NULL,
		item_id    TEXT,
		created_at INTEGER NOT NULL,
		blob       BLOB NOT NULL,
		PRIMARY KEY (user_id, id)
	) STRICT`,
	`CREATE INDEX attachments_by_item ON attachments (user_id, item_id)`,
}, {
	`CREATE TABLE passkeys (
		user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		id            TEXT NOT NULL,
		credential_id BLOB NOT NULL UNIQUE,
		public_key    BLOB NOT NULL,
		origin        TEXT NOT NULL,
		transports    TEXT NOT NULL,
		name          TEXT NOT NULL,
		sign_count    INTEGER NOT NULL,
		created_at    INTEGER NOT NULL,
		used_at       INTEGER,
		PRIMARY KEY (user_id, id)
	) STRICT`,
}}

// Store is safe for concurrent use. It serialises all access through one connection,
// which is plenty for a personal vault and rules out write contention.
type Store struct {
	db *sql.DB
}

// Open opens or creates the database at path and brings its schema up to date.
func Open(path string) (*Store, error) {
	escaped := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	dsn := "file:" + escaped +
		"?_pragma=journal_mode(wal)&_pragma=synchronous(full)&_pragma=foreign_keys(on)" +
		"&_pragma=busy_timeout(5000)&_txlock=immediate"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: migrate %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

func migrate(db *sql.DB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than this binary supports (%d)", version, len(migrations))
	}
	for i := version; i < len(migrations); i++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		for _, stmt := range migrations[i] {
			if _, err := tx.Exec(stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("migration %d: %w", i+1, err)
			}
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Close checkpoints the write-ahead log and closes the database.
func (s *Store) Close() error {
	s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.db.Close()
}

// Ping reports whether the database answers.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

// ---- meta ----

func (s *Store) GetMeta(ctx context.Context, key string) ([]byte, error) {
	var v []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return v, err
}

func (s *Store) SetMeta(ctx context.Context, key string, value []byte) error {
	return setMeta(ctx, s.db, key, value)
}

// execer is the database, or a transaction in it.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func setMeta(ctx context.Context, db execer, key string, value []byte) error {
	_, err := db.ExecContext(ctx,
		`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// UpdateMeta replaces a value with what change makes of it, in one step even if another
// process has the database open. change gets nil if there is no value yet. It must not use
// the store. Nothing is written if the value stays the same.
func (s *Store) UpdateMeta(ctx context.Context, key string, change func([]byte) ([]byte, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old []byte
	err = tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&old)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	value, err := change(old)
	if err != nil || bytes.Equal(value, old) {
		return err
	}
	if err := setMeta(ctx, tx, key, value); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteMeta(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, key)
	return err
}

// ---- users ----

type User struct {
	ID              string
	Email           string
	KDF             vaultcrypto.KDFParams
	AuthHash        []byte
	WrappedVaultKey []byte
	Rev             int64
	CreatedAt       int64
	UpdatedAt       int64
	// TOTPSecret is the encrypted secret of the authenticator app, nil if there is none.
	TOTPSecret []byte
	// TOTPLastStep is the time step of the last accepted code. No code is accepted twice.
	TOTPLastStep int64
	// BackupKey is the encrypted key for backups, nil until a client has supplied it.
	BackupKey []byte
}

const userCols = `id, email, kdf_alg, kdf_mem_kib, kdf_time, kdf_threads, kdf_salt, auth_hash, wrapped_vault_key, rev, created_at, updated_at, totp_secret, totp_last_step, backup_key`

type scanner interface{ Scan(dest ...any) error }

func scanUser(row scanner) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.KDF.Alg, &u.KDF.MemKiB, &u.KDF.Time, &u.KDF.Threads, &u.KDF.Salt,
		&u.AuthHash, &u.WrappedVaultKey, &u.Rev, &u.CreatedAt, &u.UpdatedAt, &u.TOTPSecret, &u.TOTPLastStep, &u.BackupKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CreateFirstUser inserts the account, failing with ErrInitialized if one exists.
// The check and the insert happen in one transaction.
func (s *Store) CreateFirstUser(ctx context.Context, u User) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	u.UpdatedAt = u.CreatedAt
	if err := insertFirstUser(ctx, tx, u); err != nil {
		return err
	}
	return tx.Commit()
}

func insertFirstUser(ctx context.Context, tx *sql.Tx, u User) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrInitialized
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO users (`+userCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Email, u.KDF.Alg, u.KDF.MemKiB, u.KDF.Time, u.KDF.Threads, u.KDF.Salt,
		u.AuthHash, u.WrappedVaultKey, u.Rev, u.CreatedAt, u.UpdatedAt, u.TOTPSecret, u.TOTPLastStep, u.BackupKey)
	return err
}

// FirstUser returns the account of this server, or ErrNotFound while there is none.
func (s *Store) FirstUser(ctx context.Context) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users LIMIT 1`))
}

func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE email = ?`, email))
}

func (s *Store) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// UpdateCredentials replaces everything that depends on the master password: the KDF
// parameters, the authentication hash, the wrapped vault key and the backup key, which
// may be nil. It revokes every session except keepSessionID.
func (s *Store) UpdateCredentials(ctx context.Context, userID string, kdf vaultcrypto.KDFParams, authHash, wrapped, backupKey []byte, now int64, keepSessionID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET kdf_alg = ?, kdf_mem_kib = ?, kdf_time = ?, kdf_threads = ?, kdf_salt = ?,
		auth_hash = ?, wrapped_vault_key = ?, backup_key = ?, updated_at = ? WHERE id = ?`,
		kdf.Alg, kdf.MemKiB, kdf.Time, kdf.Threads, kdf.Salt, authHash, wrapped, backupKey, now, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id <> ?`, userID, keepSessionID); err != nil {
		return err
	}
	return tx.Commit()
}

// SetBackupKey stores the encrypted key for backups.
func (s *Store) SetBackupKey(ctx context.Context, userID string, sealed []byte) error {
	return s.updateUser(ctx, `UPDATE users SET backup_key = ? WHERE id = ?`, sealed, userID)
}

func (s *Store) updateUser(ctx context.Context, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- two-factor sign-in ----

// The second factor is an authenticator app, a passkey, or any of several. The recovery codes
// stand in for all of them: they come with the first one, and go with the last.

// EnableTOTP stores the secret of an authenticator app. step is the time step of the code that
// proved the app works. codeHashes belong to a fresh set of recovery codes. They are only taken
// if the app is the first factor, which EnableTOTP reports.
func (s *Store) EnableTOTP(ctx context.Context, userID string, sealed []byte, step int64, codeHashes [][]byte, now int64) (first bool, err error) {
	before, _, err := s.changeFactors(ctx, userID, codeHashes, now, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = ?, totp_last_step = ? WHERE id = ?`, sealed, step, userID)
		return err
	})
	return err == nil && before == 0, err
}

// RemoveTOTP forgets the authenticator app, and reports whether another factor is left.
func (s *Store) RemoveTOTP(ctx context.Context, userID string, now int64) (left bool, err error) {
	_, after, err := s.changeFactors(ctx, userID, nil, now, func(tx *sql.Tx) error { return removeTOTP(ctx, tx, userID) })
	return after > 0, err
}

func removeTOTP(ctx context.Context, tx *sql.Tx, userID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = NULL, totp_last_step = 0 WHERE id = ?`, userID)
	return err
}

// DisableTwoFactor forgets every factor, and the recovery codes with them.
func (s *Store) DisableTwoFactor(ctx context.Context, userID string, now int64) error {
	_, _, err := s.changeFactors(ctx, userID, nil, now, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_id = ?`, userID); err != nil {
			return err
		}
		return removeTOTP(ctx, tx, userID)
	})
	return err
}

// changeFactors applies a change to the factors, and returns how many there were and are.
func (s *Store) changeFactors(ctx context.Context, userID string, codeHashes [][]byte, now int64, change func(*sql.Tx) error) (before, after int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	if before, err = countFactors(ctx, tx, userID); err != nil {
		return 0, 0, err
	}
	if err := change(tx); err != nil {
		return 0, 0, err
	}
	if after, err = countFactors(ctx, tx, userID); err != nil {
		return 0, 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET updated_at = ? WHERE id = ?`, now, userID); err != nil {
		return 0, 0, err
	}
	if before == 0 || after == 0 {
		if err := setRecoveryCodes(ctx, tx, userID, codeHashes); err != nil {
			return 0, 0, err
		}
	}
	return before, after, tx.Commit()
}

func countFactors(ctx context.Context, tx *sql.Tx, userID string) (n int, err error) {
	err = tx.QueryRowContext(ctx, `SELECT (totp_secret IS NOT NULL) + (SELECT COUNT(*) FROM passkeys WHERE user_id = users.id)
		FROM users WHERE id = ?`, userID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return n, err
}

// ReplaceRecoveryCodes swaps all recovery codes for a new set.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, codeHashes [][]byte, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET updated_at = ? WHERE id = ?`, now, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := setRecoveryCodes(ctx, tx, userID, codeHashes); err != nil {
		return err
	}
	return tx.Commit()
}

func setRecoveryCodes(ctx context.Context, tx *sql.Tx, userID string, codeHashes [][]byte) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)`, userID, h); err != nil {
			return err
		}
	}
	return nil
}

// UseTOTPStep records that a code for this time step was used. It reports false if a code
// for this step or a later one was used before.
func (s *Store) UseTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	err := s.updateUser(ctx, `UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, userID, step)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// UseRecoveryCode spends a recovery code and reports whether it was valid and unused.
func (s *Store) UseRecoveryCode(ctx context.Context, userID string, hash []byte, now int64) (bool, error) {
	err := s.updateUser(ctx,
		`UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`, now, userID, hash)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// CountRecoveryCodes returns how many recovery codes are still unused.
func (s *Store) CountRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

// ---- sessions ----

type Session struct {
	ID         string
	UserID     string
	TokenHash  []byte
	DeviceName string
	CreatedAt  int64
	LastSeenAt int64
	ExpiresAt  int64
	IP         string
	UserAgent  string
}

const sessionCols = `id, user_id, token_hash, device_name, created_at, last_seen_at, expires_at, ip, user_agent`

func scanSession(row scanner) (*Session, error) {
	var x Session
	err := row.Scan(&x.ID, &x.UserID, &x.TokenHash, &x.DeviceName, &x.CreatedAt, &x.LastSeenAt, &x.ExpiresAt, &x.IP, &x.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &x, nil
}

func (s *Store) CreateSession(ctx context.Context, x Session) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (`+sessionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		x.ID, x.UserID, x.TokenHash, x.DeviceName, x.CreatedAt, x.LastSeenAt, x.ExpiresAt, x.IP, x.UserAgent)
	return err
}

// SessionByTokenHash returns the unexpired session for a token hash.
func (s *Store) SessionByTokenHash(ctx context.Context, tokenHash []byte, now int64) (*Session, error) {
	return scanSession(s.db.QueryRowContext(ctx,
		`SELECT `+sessionCols+` FROM sessions WHERE token_hash = ? AND expires_at > ?`, tokenHash, now))
}

func (s *Store) TouchSession(ctx context.Context, id string, lastSeen, expires int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id = ?`, lastSeen, expires, id)
	return err
}

func (s *Store) ListSessions(ctx context.Context, userID string, now int64) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+sessionCols+` FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC`, userID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		x, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// DeleteSession revokes one session and reports whether it existed.
func (s *Store) DeleteSession(ctx context.Context, userID, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id = ?`, userID, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) DeleteAllSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now)
	return err
}

// ---- items ----

type Item struct {
	ID        string
	Rev       int64
	Blob      []byte
	CreatedAt int64
	UpdatedAt int64
	DeletedAt *int64
	PurgedAt  *int64
}

const itemCols = `id, rev, blob, created_at, updated_at, deleted_at, purged_at`

func scanItem(row scanner) (*Item, error) {
	var it Item
	var deleted, purged sql.NullInt64
	err := row.Scan(&it.ID, &it.Rev, &it.Blob, &it.CreatedAt, &it.UpdatedAt, &deleted, &purged)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if deleted.Valid {
		it.DeletedAt = &deleted.Int64
	}
	if purged.Valid {
		it.PurgedAt = &purged.Int64
	}
	return &it, nil
}

// nextRev advances the account's revision counter. Every change to any item gets a
// new, strictly larger revision, which is what makes incremental sync possible.
func nextRev(ctx context.Context, tx *sql.Tx, userID string) (int64, error) {
	var rev int64
	err := tx.QueryRowContext(ctx, `UPDATE users SET rev = rev + 1 WHERE id = ? RETURNING rev`, userID).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return rev, err
}

// NewItem is an item about to be created, under an ID chosen by the client.
type NewItem struct {
	ID          string
	Blob        []byte
	Attachments []string
}

// CreateItem stores a new item.
func (s *Store) CreateItem(ctx context.Context, userID string, item NewItem, now int64) (*Item, error) {
	items, err := s.CreateItems(ctx, userID, []NewItem{item}, now)
	if err != nil {
		return nil, err
	}
	return &items[0], nil
}

// CreateItems stores several new items, all of them or none. If one of the IDs is taken
// it returns ErrExists.
func (s *Store) CreateItems(ctx context.Context, userID string, items []NewItem, now int64) ([]Item, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	out := make([]Item, 0, len(items))
	for _, x := range items {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM items WHERE user_id = ? AND id = ?`, userID, x.ID).Scan(&one)
		if err == nil {
			return nil, ErrExists
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		rev, err := nextRev(ctx, tx, userID)
		if err != nil {
			return nil, err
		}
		it := Item{ID: x.ID, Rev: rev, Blob: x.Blob, CreatedAt: now, UpdatedAt: now}
		if err := insertItem(ctx, tx, userID, it); err != nil {
			return nil, err
		}
		if len(x.Attachments) > 0 {
			if err := takeAttachments(ctx, tx, userID, x.ID, x.Attachments); err != nil {
				return nil, err
			}
		}
		out = append(out, it)
	}
	return out, tx.Commit()
}

func insertItem(ctx context.Context, tx *sql.Tx, userID string, it Item) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO items (user_id, `+itemCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, it.ID, it.Rev, it.Blob, it.CreatedAt, it.UpdatedAt, it.DeletedAt, it.PurgedAt)
	return err
}

// mutate applies change to an item if the caller's baseRev is still current.
// On a mismatch it returns the current item together with ErrConflict. change
// reports whether it modified anything; an unmodified item keeps its revision.
func (s *Store) mutate(ctx context.Context, userID, id string, baseRev, now int64, change func(*sql.Tx, *Item) (bool, error)) (*Item, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	it, err := scanItem(tx.QueryRowContext(ctx, `SELECT `+itemCols+` FROM items WHERE user_id = ? AND id = ?`, userID, id))
	if err != nil {
		return nil, err
	}
	if it.PurgedAt != nil {
		return nil, ErrNotFound
	}
	if it.Rev != baseRev {
		return it, ErrConflict
	}
	changed, err := change(tx, it)
	if err != nil {
		return nil, err
	}
	if !changed {
		return it, nil
	}
	if it.Rev, err = nextRev(ctx, tx, userID); err != nil {
		return nil, err
	}
	it.UpdatedAt = now
	if _, err := tx.ExecContext(ctx,
		`UPDATE items SET rev = ?, blob = ?, updated_at = ?, deleted_at = ?, purged_at = ? WHERE user_id = ? AND id = ?`,
		it.Rev, it.Blob, it.UpdatedAt, it.DeletedAt, it.PurgedAt, userID, id); err != nil {
		return nil, err
	}
	return it, tx.Commit()
}

// UpdateItem replaces an item's ciphertext. attachments are the IDs of those that it has
// from now on, or nil if they stay the same.
func (s *Store) UpdateItem(ctx context.Context, userID, id string, blob []byte, attachments []string, baseRev, now int64) (*Item, error) {
	return s.mutate(ctx, userID, id, baseRev, now, func(tx *sql.Tx, it *Item) (bool, error) {
		if it.DeletedAt != nil {
			return false, ErrTrashed
		}
		it.Blob = blob
		if attachments == nil {
			return true, nil
		}
		return true, takeAttachments(ctx, tx, userID, id, attachments)
	})
}

// TrashItem moves an item to the trash.
func (s *Store) TrashItem(ctx context.Context, userID, id string, baseRev, now int64) (*Item, error) {
	return s.mutate(ctx, userID, id, baseRev, now, func(_ *sql.Tx, it *Item) (bool, error) {
		if it.DeletedAt != nil {
			return false, nil
		}
		it.DeletedAt = &now
		return true, nil
	})
}

// RestoreItem takes an item out of the trash.
func (s *Store) RestoreItem(ctx context.Context, userID, id string, baseRev, now int64) (*Item, error) {
	return s.mutate(ctx, userID, id, baseRev, now, func(_ *sql.Tx, it *Item) (bool, error) {
		if it.DeletedAt == nil {
			return false, nil
		}
		it.DeletedAt = nil
		return true, nil
	})
}

// PurgeItem erases an item's ciphertext and its attachments, and leaves a tombstone so
// other devices learn about the deletion on their next sync.
func (s *Store) PurgeItem(ctx context.Context, userID, id string, baseRev, now int64) (*Item, error) {
	return s.mutate(ctx, userID, id, baseRev, now, func(tx *sql.Tx, it *Item) (bool, error) {
		it.Blob = nil
		it.PurgedAt = &now
		if it.DeletedAt == nil {
			it.DeletedAt = &now
		}
		return true, takeAttachments(ctx, tx, userID, id, nil)
	})
}

// ItemsSince returns the items changed after revision since, oldest change first,
// and the account's latest revision.
func (s *Store) ItemsSince(ctx context.Context, userID string, since int64) ([]Item, int64, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var latest int64
	if err := tx.QueryRowContext(ctx, `SELECT rev FROM users WHERE id = ?`, userID).Scan(&latest); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+itemCols+` FROM items WHERE user_id = ? AND rev > ? ORDER BY rev`, userID, since)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *it)
	}
	return out, latest, rows.Err()
}

// PurgeTrashedBefore purges every item that has been in the trash since before cutoff
// and returns how many it purged.
func (s *Store) PurgeTrashedBefore(ctx context.Context, cutoff, now int64) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx,
		`SELECT user_id, id FROM items WHERE deleted_at IS NOT NULL AND deleted_at < ? AND purged_at IS NULL`, cutoff)
	if err != nil {
		return 0, err
	}
	type key struct{ user, id string }
	var due []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.user, &k.id); err != nil {
			rows.Close()
			return 0, err
		}
		due = append(due, k)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	for _, k := range due {
		rev, err := nextRev(ctx, tx, k.user)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE items SET rev = ?, blob = NULL, updated_at = ?, purged_at = ? WHERE user_id = ? AND id = ?`,
			rev, now, now, k.user, k.id); err != nil {
			return 0, err
		}
		if err := takeAttachments(ctx, tx, k.user, k.id, nil); err != nil {
			return 0, err
		}
	}
	return len(due), tx.Commit()
}

// ---- attachments ----

// Attachment is a file that belongs to an item, encrypted by a client. The names of the
// files are in the item.
type Attachment struct {
	ID        string
	ItemID    string
	Size      int64
	CreatedAt int64
}

// AddAttachment stores an attachment that no item has taken yet. All of them together stay
// within limit. If there is no room, those that are still waiting for an item make some, the
// oldest first: they are most likely left over from an attempt that failed. If that is not
// enough, AddAttachment returns ErrFull.
func (s *Store) AddAttachment(ctx context.Context, userID, id string, blob []byte, now, limit int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var used int64
	var taken bool
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(length(blob)), 0), COALESCE(MAX(id = ?), 0) FROM attachments WHERE user_id = ?`, id, userID).Scan(&used, &taken)
	if err != nil {
		return err
	}
	if taken {
		return ErrExists
	}
	for used+int64(len(blob)) > limit {
		var freed int64
		err := tx.QueryRowContext(ctx, `DELETE FROM attachments WHERE rowid = (SELECT rowid FROM attachments
			WHERE user_id = ? AND item_id IS NULL ORDER BY created_at, rowid LIMIT 1) RETURNING length(blob)`, userID).Scan(&freed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFull
		}
		if err != nil {
			return err
		}
		used -= freed
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO attachments (user_id, id, created_at, blob) VALUES (?, ?, ?, ?)`, userID, id, now, blob); err != nil {
		return err
	}
	return tx.Commit()
}

// AttachmentBlob returns the ciphertext of an attachment.
func (s *Store) AttachmentBlob(ctx context.Context, userID, id string) ([]byte, error) {
	var blob []byte
	err := s.db.QueryRowContext(ctx, `SELECT blob FROM attachments WHERE user_id = ? AND id = ?`, userID, id).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return blob, err
}

// DeleteLooseAttachments deletes the attachments that have been waiting for an item since
// before a moment, and returns how many there were.
func (s *Store) DeleteLooseAttachments(ctx context.Context, before int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM attachments WHERE item_id IS NULL AND created_at < ?`, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// takeAttachments gives an item these attachments, and deletes all others that it had.
func takeAttachments(ctx context.Context, tx *sql.Tx, userID, itemID string, ids []string) error {
	args := []any{userID, itemID}
	for _, id := range ids {
		res, err := tx.ExecContext(ctx, `UPDATE attachments SET item_id = ? WHERE user_id = ? AND id = ? AND (item_id IS NULL OR item_id = ?)`,
			itemID, userID, id, itemID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNoAttachment
		}
		args = append(args, id)
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM attachments WHERE user_id = ? AND item_id = ? AND id NOT IN (`+
		strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`)`, args...)
	return err
}

// ---- audit ----

type AuditEvent struct {
	UserID    string
	Type      string
	At        int64
	IP        string
	UserAgent string
	Detail    string
}

func (s *Store) AddAudit(ctx context.Context, e AuditEvent) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_events (user_id, type, at, ip, user_agent, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		e.UserID, e.Type, e.At, e.IP, e.UserAgent, e.Detail)
	return err
}

// PruneAudit keeps only the newest keep events, so failed logins from the network
// cannot grow the database without bound.
func (s *Store) PruneAudit(ctx context.Context, keep int) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM audit_events WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM audit_events) - ?`, keep)
	return err
}

// ListAudit returns the most recent events for an account, newest first.
func (s *Store) ListAudit(ctx context.Context, userID string, limit int) ([]AuditEvent, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, type, at, ip, user_agent, detail FROM audit_events WHERE user_id = ? ORDER BY id DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.UserID, &e.Type, &e.At, &e.IP, &e.UserAgent, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
