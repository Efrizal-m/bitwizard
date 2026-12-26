package store

import (
	"context"
	"database/sql"
)

// maxSnapshotAudit limits how much of the audit log travels with a snapshot. The log is
// there for looking back, not for recovery.
const maxSnapshotAudit = 500

// RecoveryCode is a hashed recovery code and, once spent, the time it was used.
type RecoveryCode struct {
	Hash   []byte
	UsedAt *int64
}

// Snapshot is the content of the database that a backup keeps. Left out on purpose:
// sessions, because every device signs in again after a recovery; erased items, of which
// only a tombstone is left; and the meta table, which belongs to one installation.
type Snapshot struct {
	User          User
	Items         []Item
	RecoveryCodes []RecoveryCode
	Passkeys      []Passkey
	Audit         []AuditEvent // oldest first
	// Attachments are those that an item has. AttachmentBlob has their contents.
	Attachments []Attachment
}

// Snapshot reads one consistent state of the account. It returns ErrNotFound while there
// is no account.
func (s *Store) Snapshot(ctx context.Context) (*Snapshot, error) {
	// A read transaction sees the database as it was at one moment.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	user, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users LIMIT 1`))
	if err != nil {
		return nil, err
	}
	out := &Snapshot{User: *user}

	rows, err := tx.QueryContext(ctx, `SELECT `+itemCols+` FROM items WHERE user_id = ? AND purged_at IS NULL ORDER BY rev`, user.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, *it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	codes, err := tx.QueryContext(ctx, `SELECT code_hash, used_at FROM recovery_codes WHERE user_id = ? ORDER BY code_hash`, user.ID)
	if err != nil {
		return nil, err
	}
	defer codes.Close()
	for codes.Next() {
		var c RecoveryCode
		if err := codes.Scan(&c.Hash, &c.UsedAt); err != nil {
			return nil, err
		}
		out.RecoveryCodes = append(out.RecoveryCodes, c)
	}
	if err := codes.Err(); err != nil {
		return nil, err
	}
	if out.Passkeys, err = passkeys(ctx, tx, user.ID); err != nil {
		return nil, err
	}

	events, err := tx.QueryContext(ctx, `SELECT user_id, type, at, ip, user_agent, detail FROM
		(SELECT * FROM audit_events WHERE user_id = ? ORDER BY id DESC LIMIT ?) ORDER BY id`, user.ID, maxSnapshotAudit)
	if err != nil {
		return nil, err
	}
	defer events.Close()
	for events.Next() {
		var e AuditEvent
		if err := events.Scan(&e.UserID, &e.Type, &e.At, &e.IP, &e.UserAgent, &e.Detail); err != nil {
			return nil, err
		}
		out.Audit = append(out.Audit, e)
	}
	if err := events.Err(); err != nil {
		return nil, err
	}

	files, err := tx.QueryContext(ctx, `SELECT id, item_id, length(blob), created_at FROM attachments
		WHERE user_id = ? AND item_id IS NOT NULL ORDER BY created_at, id`, user.ID)
	if err != nil {
		return nil, err
	}
	defer files.Close()
	for files.Next() {
		var a Attachment
		if err := files.Scan(&a.ID, &a.ItemID, &a.Size, &a.CreatedAt); err != nil {
			return nil, err
		}
		out.Attachments = append(out.Attachments, a)
	}
	return out, files.Err()
}

// Restore fills an empty database from a snapshot, completely or not at all. It calls blob
// for the content of each attachment, one after another. It returns ErrInitialized if there
// is an account already.
func (s *Store) Restore(ctx context.Context, snap *Snapshot, blob func(Attachment) ([]byte, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertFirstUser(ctx, tx, snap.User); err != nil {
		return err
	}
	for _, it := range snap.Items {
		if err := insertItem(ctx, tx, snap.User.ID, it); err != nil {
			return err
		}
	}
	for _, c := range snap.RecoveryCodes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (user_id, code_hash, used_at) VALUES (?, ?, ?)`,
			snap.User.ID, c.Hash, c.UsedAt); err != nil {
			return err
		}
	}
	for _, p := range snap.Passkeys {
		if err := insertPasskey(ctx, tx, snap.User.ID, p); err != nil {
			return err
		}
	}
	for _, e := range snap.Audit {
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events (user_id, type, at, ip, user_agent, detail) VALUES (?, ?, ?, ?, ?, ?)`,
			snap.User.ID, e.Type, e.At, e.IP, e.UserAgent, e.Detail); err != nil {
			return err
		}
	}
	for _, a := range snap.Attachments {
		content, err := blob(a)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO attachments (user_id, id, item_id, created_at, blob) VALUES (?, ?, ?, ?, ?)`,
			snap.User.ID, a.ID, a.ItemID, a.CreatedAt, content); err != nil {
			return err
		}
	}
	return tx.Commit()
}
