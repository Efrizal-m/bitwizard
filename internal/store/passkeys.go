package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Passkey is the public half of a passkey. Browsers only offer it to pages of its origin.
type Passkey struct {
	ID           string
	CredentialID []byte // what browsers and authenticators call it
	PublicKey    []byte
	Origin       string
	// Transports are the ways to the authenticator, which browsers like to be told of.
	Transports []string
	Name       string
	// SignCount is how many signatures the passkey said it had made when it was last used.
	SignCount int64
	CreatedAt int64
	UsedAt    *int64
}

const passkeyCols = `id, credential_id, public_key, origin, transports, name, sign_count, created_at, used_at`

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func passkeys(ctx context.Context, db querier, userID string) ([]Passkey, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+passkeyCols+` FROM passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		var transports string
		if err := rows.Scan(&p.ID, &p.CredentialID, &p.PublicKey, &p.Origin, &transports, &p.Name, &p.SignCount, &p.CreatedAt, &p.UsedAt); err != nil {
			return nil, err
		}
		p.Transports = strings.Fields(transports)
		out = append(out, p)
	}
	return out, rows.Err()
}

func insertPasskey(ctx context.Context, tx *sql.Tx, userID string, p Passkey) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO passkeys (user_id, `+passkeyCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, p.ID, p.CredentialID, p.PublicKey, p.Origin, strings.Join(p.Transports, " "), p.Name, p.SignCount, p.CreatedAt, p.UsedAt)
	return err
}

// Passkeys returns the passkeys of an account, the oldest first.
func (s *Store) Passkeys(ctx context.Context, userID string) ([]Passkey, error) {
	return passkeys(ctx, s.db, userID)
}

// AddPasskey stores a new passkey. codeHashes belong to a fresh set of recovery codes. They are
// only taken if the passkey is the first factor, which AddPasskey reports. It returns ErrExists
// if the passkey is there already.
func (s *Store) AddPasskey(ctx context.Context, userID string, p Passkey, codeHashes [][]byte, now int64) (first bool, err error) {
	before, _, err := s.changeFactors(ctx, userID, codeHashes, now, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM passkeys WHERE credential_id = ?`, p.CredentialID).Scan(&one)
		if err == nil {
			return ErrExists
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return insertPasskey(ctx, tx, userID, p)
	})
	return err == nil && before == 0, err
}

// RemovePasskey forgets a passkey, and reports whether another factor is left.
func (s *Store) RemovePasskey(ctx context.Context, userID, id string, now int64) (left bool, err error) {
	_, after, err := s.changeFactors(ctx, userID, nil, now, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_id = ? AND id = ?`, userID, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
	return after > 0, err
}

// UsePasskey records that a passkey has signed something. A passkey that counts its signatures
// has to be ahead of the last time, or else there are two of it. UsePasskey reports false then.
func (s *Store) UsePasskey(ctx context.Context, userID, id string, signCount, now int64) (bool, error) {
	err := s.updateUser(ctx, `UPDATE passkeys SET sign_count = ?, used_at = ? WHERE user_id = ? AND id = ?
		AND (sign_count < ? OR (sign_count = 0 AND ? = 0))`, signCount, now, userID, id, signCount, signCount)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}
