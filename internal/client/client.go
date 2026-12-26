// Package client talks to a BitWizard server and does all vault cryptography locally.
//
// It is the single implementation behind the CLI, the web vault and the end-to-end
// tests: vault keys never leave this package, and everything sent to the server is
// either the derived authentication key or ciphertext.
//
// The package builds for two worlds. Natively it speaks HTTP and can save an encrypted
// copy of the vault to a file; as WebAssembly it uses the browser's fetch and keeps
// everything in memory. Files ending in _js.go hold the browser half.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// The HTTP methods the client uses. net/http is left out of the shared code because it
// would more than double the size of the WebAssembly module.
const (
	methodGet    = "GET"
	methodPost   = "POST"
	methodPut    = "PUT"
	methodDelete = "DELETE"
)

const (
	typeJSON   = "application/json"
	typeBinary = "application/octet-stream"
)

// serverURL checks the address of a server and tidies it up. Plain http is only accepted
// for loopback addresses unless allowInsecure is set, because the authentication key and
// session token would otherwise cross the network in the clear.
func serverURL(raw string, allowInsecure bool) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid server URL %q (expected https://host[:port])", raw)
	}
	if u.Scheme == "http" && !allowInsecure && !isLoopback(u.Hostname()) {
		return "", fmt.Errorf("refusing plain http to %s: use https, or pass --insecure if the link is already protected (for example by a VPN)", u.Host)
	}
	return u.String(), nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// APIError is a non-2xx answer from the server.
type APIError struct {
	Status     int
	Code       string
	Message    string
	Item       *api.Item
	RetryAfter int
	Factors    *api.Factors
}

func (e *APIError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("server: %s (retry in %d s)", e.Message, e.RetryAfter)
	}
	return "server: " + e.Message
}

// IsCode reports whether err is an APIError with the given code.
func IsCode(err error, code string) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == code
}

// decodeError turns the body of a failed response into an APIError. A proxy that has no
// server behind it answers too, in its own words; for the caller nobody was there.
func decodeError(status int, body []byte) error {
	var e api.Error
	if json.Unmarshal(body, &e) != nil || e.Code == "" {
		if status >= 502 && status <= 504 {
			return &UnreachableError{Err: fmt.Errorf("the proxy in front of it answered with status %d", status)}
		}
		e = api.Error{Code: api.CodeInternal, Message: fmt.Sprintf("unexpected response with status %d", status)}
	}
	return &APIError{Status: status, Code: e.Code, Message: e.Message, Item: e.Item, RetryAfter: e.RetryAfter, Factors: e.Factors}
}

// UnreachableError means the request never got an answer from the server.
type UnreachableError struct{ Err error }

func (e *UnreachableError) Error() string { return "server unreachable: " + e.Err.Error() }
func (e *UnreachableError) Unwrap() error { return e.Err }

// IsUnreachable reports whether err means the server could not be contacted.
func IsUnreachable(err error) bool {
	var ue *UnreachableError
	return errors.As(err, &ue)
}

const (
	normalLimit = 30 * time.Second
	// slowLimit is for requests that carry a whole vault or a file, or wait for another
	// service, and bulkLimit for those that carry all the files that there are.
	slowLimit = 6 * time.Minute
	bulkLimit = 30 * time.Minute
)

// send is exchange with JSON on the way there and back. Both in and out may be nil.
func (a *API) send(ctx context.Context, limit time.Duration, method, path string, in, out any) error {
	var contentType string
	var body [][]byte
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		contentType, body = typeJSON, [][]byte{raw}
	}
	answer, err := a.exchange(ctx, limit, method, path, contentType, body...)
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(answer, out)
}

func (a *API) do(ctx context.Context, method, path string, in, out any) error {
	return a.send(ctx, normalLimit, method, path, in, out)
}

func (a *API) doSlow(ctx context.Context, method, path string, in, out any) error {
	return a.send(ctx, slowLimit, method, path, in, out)
}

func (a *API) Status(ctx context.Context) (api.Status, error) {
	return a.StatusFor(ctx, "", 0)
}

// StatusFor also asks whether the server still holds what a client has a copy of: a
// database, as of a revision.
func (a *API) StatusFor(ctx context.Context, database string, rev int64) (api.Status, error) {
	path := api.Prefix + "/status"
	if database != "" {
		path = fmt.Sprintf("%s?database=%s&rev=%d", path, url.QueryEscape(database), rev)
	}
	var out api.Status
	return out, a.do(ctx, methodGet, path, nil, &out)
}

// Session returns the session that the caller is signed in with, and what it takes to
// unlock its vault.
func (a *API) Session(ctx context.Context) (api.SessionInfo, error) {
	var out api.SessionInfo
	return out, a.do(ctx, methodGet, api.Prefix+"/session", nil, &out)
}

func (a *API) Sessions(ctx context.Context) ([]api.Session, error) {
	var out api.SessionList
	return out.Sessions, a.do(ctx, methodGet, api.Prefix+"/sessions", nil, &out)
}

func (a *API) RevokeSession(ctx context.Context, id string) error {
	if !vaultcrypto.ValidID(id) {
		return ErrNotFound
	}
	return a.do(ctx, methodDelete, api.Prefix+"/sessions/"+id, nil, nil)
}

func (a *API) RevokeAllSessions(ctx context.Context) error {
	return a.do(ctx, methodDelete, api.Prefix+"/sessions", nil, nil)
}

func (a *API) Audit(ctx context.Context, limit int) ([]api.AuditEvent, error) {
	var out api.AuditList
	return out.Events, a.do(ctx, methodGet, fmt.Sprintf("%s/audit?limit=%d", api.Prefix, limit), nil, &out)
}

func (a *API) TwoFactor(ctx context.Context) (api.TwoFactorStatus, error) {
	var out api.TwoFactorStatus
	err := a.do(ctx, methodGet, api.Prefix+"/two-factor", nil, &out)
	if out.Enabled && len(out.Passkeys) == 0 {
		out.App = true // a server from before there were passkeys does not say so
	}
	return out, err
}

// AddPasskey registers the passkey that the browser has made for Vault.NewPasskey. If it is the
// first second factor, it comes with recovery codes.
func (a *API) AddPasskey(ctx context.Context, made api.AddPasskeyRequest) ([]string, error) {
	var out api.RecoveryCodes
	err := a.do(ctx, methodPost, api.Prefix+"/two-factor/passkeys", made, &out)
	return out.Codes, err
}

func (a *API) Backup(ctx context.Context) (api.BackupStatus, error) {
	var out api.BackupStatus
	return out, a.do(ctx, methodGet, api.Prefix+"/backup", nil, &out)
}

// BackupNow makes the server write a backup and returns how it went.
func (a *API) BackupNow(ctx context.Context) (api.BackupStatus, error) {
	var out api.BackupStatus
	return out, a.send(ctx, bulkLimit, methodPost, api.Prefix+"/backup", nil, &out)
}

// LatestBackup fetches the newest backup, still encrypted, and gives the file a name.
func (a *API) LatestBackup(ctx context.Context) (name string, data []byte, err error) {
	data, err = a.exchange(ctx, bulkLimit, methodGet, api.Prefix+"/backup/latest/file", "")
	if err != nil {
		return "", nil, err
	}
	f, err := vaultcrypto.ParseFile(data)
	if err != nil {
		return "", nil, &FileError{Code: FileDamaged, Err: err}
	}
	return time.UnixMilli(f.CreatedAt).UTC().Format("bitwizard-2006-01-02.bitwizard"), data, nil
}

// Notify describes the channels that notifications go through.
func (a *API) Notify(ctx context.Context) (api.NotifyStatus, error) {
	var out api.NotifyStatus
	return out, a.do(ctx, methodGet, api.Prefix+"/notify", nil, &out)
}

// ConfirmNotify connects the pending channel with the code that has gone out through it.
func (a *API) ConfirmNotify(ctx context.Context, code string) (api.NotifyStatus, error) {
	var out api.NotifyStatus
	return out, a.do(ctx, methodPost, api.Prefix+"/notify/confirm", api.ConfirmNotifyRequest{Code: code}, &out)
}

// CancelNotify gives up on the pending channel.
func (a *API) CancelNotify(ctx context.Context) (api.NotifyStatus, error) {
	var out api.NotifyStatus
	return out, a.do(ctx, methodPost, api.Prefix+"/notify/cancel", nil, &out)
}

// TestNotify makes the server send a message now. The answer tells how that went.
func (a *API) TestNotify(ctx context.Context, kind string) (api.NotifyStatus, error) {
	var out api.NotifyStatus
	return out, a.doSlow(ctx, methodPost, api.Prefix+"/notify/test", api.NotifyKindRequest{Kind: kind}, &out)
}

// State is what a client keeps on disk between runs: where it is logged in, and an
// encrypted copy of the vault so it can still be read when the server is unreachable.
// Nothing in it can decrypt the vault without the master password. The session token
// does grant API access, so the file is written with owner-only permissions.
type State struct {
	Server string `json:"server"`
	// Insecure records that the user accepted plain http to a non-loopback server.
	Insecure        bool                  `json:"insecure,omitempty"`
	Email           string                `json:"email"`
	UserID          string                `json:"user_id"`
	SessionToken    string                `json:"session_token"`
	SessionID       string                `json:"session_id"`
	KDF             vaultcrypto.KDFParams `json:"kdf"`
	WrappedVaultKey []byte                `json:"wrapped_vault_key"`
	// Database names the server's database that LastRev counts the changes of.
	Database string              `json:"database,omitempty"`
	LastRev  int64               `json:"last_rev"`
	Items    map[string]api.Item `json:"items"`
}

// Seen is the latest revision in the state. It is ahead of LastRev after a change that
// this client made itself, until the next sync.
func (st *State) Seen() int64 {
	seen := st.LastRev
	for _, it := range st.Items {
		seen = max(seen, it.Rev)
	}
	return seen
}
