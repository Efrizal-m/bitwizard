package backup

import (
	"context"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/notify"
	"github.com/Efrizal-m/bitwizard/internal/store"
)

// export gives a snapshot the form it has in a backup. The secrets that the database
// holds under this server's key are opened, because the next server has a key of its own.
func (r *Runner) export(ctx context.Context, snap *store.Snapshot, conn *api.DriveConnection, now time.Time) (*api.Snapshot, error) {
	u := snap.User
	out := &api.Snapshot{
		ServerVersion: r.Version, CreatedAt: now.UnixMilli(), Drive: conn,
		Account: api.SnapshotAccount{
			UserID: u.ID, Email: u.Email, KDF: u.KDF, AuthHash: u.AuthHash, WrappedVaultKey: u.WrappedVaultKey,
			Rev: u.Rev, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
		},
		Items: make([]api.Item, 0, len(snap.Items)),
	}
	if u.TOTPSecret != nil || len(snap.Passkeys) > 0 {
		tf := &api.SnapshotTwoFactor{LastStep: u.TOTPLastStep, RecoveryCodes: []api.SnapshotRecoveryCode{}}
		if u.TOTPSecret != nil {
			secret, err := r.Ring.Open(keyring.TOTP(u.ID), u.TOTPSecret)
			if err != nil {
				return nil, err
			}
			tf.Secret = secret
		}
		for _, p := range snap.Passkeys {
			tf.Passkeys = append(tf.Passkeys, api.SnapshotPasskey(p))
		}
		for _, c := range snap.RecoveryCodes {
			tf.RecoveryCodes = append(tf.RecoveryCodes, api.SnapshotRecoveryCode{Hash: c.Hash, UsedAt: c.UsedAt})
		}
		out.Account.TwoFactor = tf
	}
	for _, it := range snap.Items {
		out.Items = append(out.Items, api.Item{
			ID: it.ID, Rev: it.Rev, Blob: it.Blob, CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt, DeletedAt: it.DeletedAt,
		})
	}
	for _, e := range snap.Audit {
		out.Audit = append(out.Audit, api.AuditEvent{At: e.At, Type: e.Type, IP: e.IP, UserAgent: e.UserAgent, Detail: e.Detail})
	}
	for _, a := range snap.Attachments {
		out.Attachments = append(out.Attachments, api.SnapshotAttachment(a))
	}
	out.Finish()
	var err error
	out.Notify, err = notify.Load(ctx, r.Store, r.Ring)
	return out, err
}

// Recover fills this server's empty database from a snapshot. The caller has checked the
// snapshot. blob returns the content of the next attachment in it. Recover returns
// store.ErrInitialized if there is an account already.
func (r *Runner) Recover(ctx context.Context, in *api.Snapshot, blob func(store.Attachment) ([]byte, error)) error {
	a := in.Account
	snap := &store.Snapshot{User: store.User{
		ID: a.UserID, Email: a.Email, KDF: a.KDF, AuthHash: a.AuthHash, WrappedVaultKey: a.WrappedVaultKey,
		Rev: a.Rev, CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
	}}
	if tf := a.TwoFactor; tf != nil {
		if len(tf.Secret) > 0 {
			sealed, err := r.Ring.Seal(keyring.TOTP(a.UserID), tf.Secret)
			if err != nil {
				return err
			}
			snap.User.TOTPSecret, snap.User.TOTPLastStep = sealed, tf.LastStep
		}
		for _, p := range tf.Passkeys {
			snap.Passkeys = append(snap.Passkeys, store.Passkey(p))
		}
		for _, c := range tf.RecoveryCodes {
			snap.RecoveryCodes = append(snap.RecoveryCodes, store.RecoveryCode{Hash: c.Hash, UsedAt: c.UsedAt})
		}
	}
	for _, it := range in.Items {
		snap.Items = append(snap.Items, store.Item{
			ID: it.ID, Rev: it.Rev, Blob: it.Blob, CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt, DeletedAt: it.DeletedAt,
		})
	}
	for _, e := range in.Audit {
		snap.Audit = append(snap.Audit, store.AuditEvent{Type: e.Type, At: e.At, IP: e.IP, UserAgent: e.UserAgent, Detail: e.Detail})
	}
	for _, a := range in.Attachments {
		snap.Attachments = append(snap.Attachments, store.Attachment(a))
	}
	if err := r.Store.Restore(ctx, snap, blob); err != nil {
		return err
	}
	if in.Notify != nil {
		if err := notify.Save(ctx, r.Store, r.Ring, *in.Notify); err != nil {
			return err
		}
	}
	if in.Drive == nil {
		return nil
	}
	return r.saveConnection(ctx, in.Drive)
}
