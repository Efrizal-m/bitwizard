// Package client talks to a BitWizard server and does all vault cryptography locally.
//
// It is the single implementation behind the CLI and the end-to-end tests: master
// passwords and vault keys never leave this package, and everything sent to the
// server is either the derived authentication key or ciphertext.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

// APIError is a non-2xx answer from the server.
type APIError struct {
	Status     int
	Code       string
	Message    string
	Item       *api.Item
	RetryAfter int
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

// API is a thin, typed HTTP client for the server's endpoints.
type API struct {
	BaseURL   string
	Token     string
	HTTP      *http.Client
	UserAgent string
}

// NewAPI validates the server URL and returns a client for it. Plain http is only
// accepted for loopback addresses unless allowInsecure is set, because the
// authentication key and session token would otherwise cross the network in the clear.
func NewAPI(rawURL string, allowInsecure bool) (*API, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(rawURL), "/"))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid server URL %q (expected https://host[:port])", rawURL)
	}
	if u.Scheme == "http" && !allowInsecure && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("refusing plain http to %s: use https, or pass --insecure if the link is already protected (for example by a VPN)", u.Host)
	}
	return &API{BaseURL: u.String(), HTTP: &http.Client{Timeout: 30 * time.Second}, UserAgent: "bwz"}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *API) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", a.UserAgent)
	if a.Token != "" {
		req.Header.Set("Authorization", "Bearer "+a.Token)
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return &UnreachableError{Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		var e api.Error
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if json.Unmarshal(raw, &e) != nil || e.Code == "" {
			e = api.Error{Code: api.CodeInternal, Message: "unexpected response: " + resp.Status}
		}
		return &APIError{Status: resp.StatusCode, Code: e.Code, Message: e.Message, Item: e.Item, RetryAfter: e.RetryAfter}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<30)).Decode(out)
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

func (a *API) Status(ctx context.Context) (api.Status, error) {
	var out api.Status
	return out, a.do(ctx, http.MethodGet, api.Prefix+"/status", nil, &out)
}

func (a *API) Sessions(ctx context.Context) ([]api.Session, error) {
	var out api.SessionList
	return out.Sessions, a.do(ctx, http.MethodGet, api.Prefix+"/sessions", nil, &out)
}

func (a *API) RevokeSession(ctx context.Context, id string) error {
	return a.do(ctx, http.MethodDelete, api.Prefix+"/sessions/"+url.PathEscape(id), nil, nil)
}

func (a *API) RevokeAllSessions(ctx context.Context) error {
	return a.do(ctx, http.MethodDelete, api.Prefix+"/sessions", nil, nil)
}

func (a *API) Audit(ctx context.Context, limit int) ([]api.AuditEvent, error) {
	var out api.AuditList
	return out.Events, a.do(ctx, http.MethodGet, fmt.Sprintf("%s/audit?limit=%d", api.Prefix, limit), nil, &out)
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
	LastRev         int64                 `json:"last_rev"`
	Items           map[string]api.Item   `json:"items"`
}

// LoadState reads a saved state. It returns an error wrapping os.ErrNotExist when
// there is none, which callers treat as "not logged in".
func LoadState(path string) (*State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", path, err)
	}
	if st.Items == nil {
		st.Items = map[string]api.Item{}
	}
	return &st, nil
}

// Save writes the state atomically with owner-only permissions.
func (s *State) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
