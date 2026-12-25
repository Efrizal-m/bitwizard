package client

import (
	"context"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/totp"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// This file holds the account operations that need the master password once more: a
// session that was left open must not be enough for them.

// issuer is the name under which authenticator apps list the account.
const issuer = "BitWizard"

// NewTwoFactorSecret makes up a secret for two-factor sign-in, also as the URL that
// authenticator apps read from a QR code. Nothing changes until EnableTwoFactor.
func (v *Vault) NewTwoFactorSecret() (secret []byte, url string) {
	secret = totp.NewSecret()
	return secret, totp.URL(issuer, v.State.Email, secret)
}

// EnableTwoFactor turns two-factor sign-in on and returns the recovery codes. code comes
// from the authenticator app and proves that it has the secret.
func (v *Vault) EnableTwoFactor(ctx context.Context, password string, secret []byte, code string) ([]string, error) {
	proof, err := v.confirm(password)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(proof)
	var out api.RecoveryCodes
	err = v.API.do(ctx, methodPost, api.Prefix+"/two-factor", api.EnableTwoFactorRequest{AuthKey: proof, Secret: secret, Code: code}, &out)
	return out.Codes, err
}

// DisableTwoFactor turns two-factor sign-in off. code is a two-factor or recovery code.
func (v *Vault) DisableTwoFactor(ctx context.Context, password, code string) error {
	proof, err := v.confirm(password)
	if err != nil {
		return err
	}
	defer vaultcrypto.Zero(proof)
	return v.API.do(ctx, methodPost, api.Prefix+"/two-factor/disable", api.TwoFactorRequest{AuthKey: proof, Code: code}, nil)
}

// NewRecoveryCodes replaces the recovery codes.
func (v *Vault) NewRecoveryCodes(ctx context.Context, password, code string) ([]string, error) {
	proof, err := v.confirm(password)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(proof)
	var out api.RecoveryCodes
	err = v.API.do(ctx, methodPost, api.Prefix+"/two-factor/recovery-codes", api.TwoFactorRequest{AuthKey: proof, Code: code}, &out)
	return out.Codes, err
}

// ConnectDrive starts connecting the server's backups to Google Drive. The user finishes
// it by entering the returned code at Google; API.Backup tells how that went.
func (v *Vault) ConnectDrive(ctx context.Context, password, clientID, clientSecret string) (*api.DriveCode, error) {
	proof, err := v.confirm(password)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(proof)
	var out api.DriveCode
	err = v.API.doSlow(ctx, methodPost, api.Prefix+"/backup/drive", api.ConnectDriveRequest{AuthKey: proof, ClientID: clientID, ClientSecret: clientSecret}, &out)
	return &out, err
}

// ConnectNotify starts connecting a channel for notifications. The owner finishes it with
// the code that has gone out through it, or by opening the Telegram bot through the link in
// the answer. zone is the time zone that messages give the time in.
func (v *Vault) ConnectNotify(ctx context.Context, password string, channel api.NotifyChannel, zone string) (*api.NotifyStatus, error) {
	proof, err := v.confirm(password)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(proof)
	var out api.NotifyStatus
	err = v.API.doSlow(ctx, methodPost, api.Prefix+"/notify", api.ConnectNotifyRequest{AuthKey: proof, Zone: zone, Channel: channel}, &out)
	return &out, err
}

// DisconnectNotify ends the use of a channel, after a last message through it.
func (v *Vault) DisconnectNotify(ctx context.Context, password, kind string) (*api.NotifyStatus, error) {
	proof, err := v.confirm(password)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(proof)
	var out api.NotifyStatus
	err = v.API.doSlow(ctx, methodPost, api.Prefix+"/notify/disconnect", api.DisconnectNotifyRequest{AuthKey: proof, Kind: kind}, &out)
	return &out, err
}

// DisconnectDrive ends the connection to Google Drive. Backups that are there stay.
func (v *Vault) DisconnectDrive(ctx context.Context, password string) error {
	proof, err := v.confirm(password)
	if err != nil {
		return err
	}
	defer vaultcrypto.Zero(proof)
	return v.API.doSlow(ctx, methodPost, api.Prefix+"/backup/drive/disconnect", api.AuthKeyRequest{AuthKey: proof}, nil)
}
