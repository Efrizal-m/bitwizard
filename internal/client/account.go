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

// NewTwoFactorSecret makes up a secret for an authenticator app, also as the URL that apps
// read from a QR code. Nothing changes until EnableTwoFactor.
func (v *Vault) NewTwoFactorSecret() (secret []byte, url string) {
	secret = totp.NewSecret()
	return secret, totp.URL(issuer, v.State.Email, secret)
}

// EnableTwoFactor adds an authenticator app. code comes from the app and proves that it has the
// secret. second is one of the second factors that the account has already, if any. The first
// one comes with recovery codes, which EnableTwoFactor returns.
func (v *Vault) EnableTwoFactor(ctx context.Context, password string, secret []byte, code string, second api.SecondFactor) ([]string, error) {
	proof, err := v.confirm(password)
	if err != nil {
		return nil, err
	}
	defer vaultcrypto.Zero(proof)
	var out api.RecoveryCodes
	err = v.API.do(ctx, methodPost, api.Prefix+"/two-factor", api.EnableTwoFactorRequest{AuthKey: proof, Secret: secret, Code: code, Proof: second}, &out)
	return out.Codes, err
}

// aboutTwoFactor sends one of the requests that need nothing but both factors.
func (v *Vault) aboutTwoFactor(ctx context.Context, path, password string, second api.SecondFactor, out any) error {
	proof, err := v.confirm(password)
	if err != nil {
		return err
	}
	defer vaultcrypto.Zero(proof)
	return v.API.do(ctx, methodPost, api.Prefix+"/two-factor"+path, api.TwoFactorRequest{AuthKey: proof, SecondFactor: second}, out)
}

// DisableTwoFactor turns two-factor sign-in off: it removes the authenticator app and all
// passkeys.
func (v *Vault) DisableTwoFactor(ctx context.Context, password string, second api.SecondFactor) error {
	return v.aboutTwoFactor(ctx, "/disable", password, second, nil)
}

// RemoveApp removes the authenticator app. Passkeys stay.
func (v *Vault) RemoveApp(ctx context.Context, password string, second api.SecondFactor) error {
	return v.aboutTwoFactor(ctx, "/app/remove", password, second, nil)
}

// NewRecoveryCodes replaces the recovery codes.
func (v *Vault) NewRecoveryCodes(ctx context.Context, password string, second api.SecondFactor) ([]string, error) {
	var out api.RecoveryCodes
	err := v.aboutTwoFactor(ctx, "/recovery-codes", password, second, &out)
	return out.Codes, err
}

// AskPasskey asks for a passkey as the second factor for one of the other requests here. It
// checks the password first, so that nobody reaches for a device in vain.
func (v *Vault) AskPasskey(ctx context.Context, password string) (*api.PasskeyRequest, error) {
	if err := v.CheckPassword(password); err != nil {
		return nil, err
	}
	var out api.PasskeyRequest
	err := v.API.do(ctx, methodPost, api.Prefix+"/two-factor/passkeys/ask", nil, &out)
	return &out, err
}

// NewPasskey asks for what the browser needs to know to make a passkey. API.AddPasskey
// registers it then.
func (v *Vault) NewPasskey(ctx context.Context, password string, second api.SecondFactor) (*api.NewPasskeyRequest, error) {
	var out api.NewPasskeyRequest
	err := v.aboutTwoFactor(ctx, "/passkeys/new", password, second, &out)
	return &out, err
}

func (v *Vault) RemovePasskey(ctx context.Context, password, id string, second api.SecondFactor) error {
	proof, err := v.confirm(password)
	if err != nil {
		return err
	}
	defer vaultcrypto.Zero(proof)
	return v.API.do(ctx, methodPost, api.Prefix+"/two-factor/passkeys/remove",
		api.RemovePasskeyRequest{TwoFactorRequest: api.TwoFactorRequest{AuthKey: proof, SecondFactor: second}, ID: id}, nil)
}

// SignInCode exchanges the answer of a passkey for a code that takes its place on another
// device.
func (v *Vault) SignInCode(ctx context.Context, password string, second api.SecondFactor) (*api.SignInCode, error) {
	var out api.SignInCode
	err := v.aboutTwoFactor(ctx, "/sign-in-code", password, second, &out)
	return &out, err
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
