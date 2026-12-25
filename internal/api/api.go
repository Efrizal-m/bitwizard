// Package api defines the JSON messages exchanged between BitWizard clients and the server.
//
// Byte slices travel as standard base64. Timestamps are Unix milliseconds. The server
// treats every blob as opaque ciphertext.
package api

import "github.com/Efrizal-m/bitwizard/internal/vaultcrypto"

// Prefix is the path prefix of every versioned endpoint.
const Prefix = "/api/v1"

// Limits enforced by the server.
const (
	MaxBlobSize    = 512 * 1024
	MaxRequestSize = 1024 * 1024
)

// Error codes returned in Error.Code.
const (
	CodeBadRequest     = "bad_request"
	CodeUnauthorized   = "unauthorized"
	CodeNotFound       = "not_found"
	CodeConflict       = "conflict"
	CodeExists         = "exists"
	CodeTrashed        = "trashed"
	CodeRateLimited    = "rate_limited"
	CodeNotInitialized = "not_initialized"
	CodeInitialized    = "already_initialized"
	CodeCrossOrigin    = "cross_origin"
	CodeInternal       = "internal"
)

// Error is the body of every non-2xx response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Item is the server's current version, set on revision conflicts.
	Item *Item `json:"item,omitempty"`
	// RetryAfter is the number of seconds to wait, set when rate limited.
	RetryAfter int `json:"retry_after,omitempty"`
}

// Status describes a server before login.
type Status struct {
	Initialized bool   `json:"initialized"`
	Version     string `json:"version"`
}

// SetupRequest creates the first and only account. It is accepted once, with the
// setup token the server wrote to its data directory on first start.
type SetupRequest struct {
	SetupToken      string                `json:"setup_token"`
	UserID          string                `json:"user_id"`
	Email           string                `json:"email"`
	KDF             vaultcrypto.KDFParams `json:"kdf"`
	AuthKey         []byte                `json:"auth_key"`
	WrappedVaultKey []byte                `json:"wrapped_vault_key"`
}

type PreloginRequest struct {
	Email string `json:"email"`
}

type PreloginResponse struct {
	KDF vaultcrypto.KDFParams `json:"kdf"`
}

type LoginRequest struct {
	Email      string `json:"email"`
	AuthKey    []byte `json:"auth_key"`
	DeviceName string `json:"device_name"`
	// Web asks for a browser session: the token is set as an HttpOnly cookie and left
	// out of the response, so page scripts never see it.
	Web bool `json:"web,omitempty"`
}

type LoginResponse struct {
	SessionToken    string                `json:"session_token,omitempty"`
	SessionID       string                `json:"session_id"`
	ExpiresAt       int64                 `json:"expires_at"`
	UserID          string                `json:"user_id"`
	KDF             vaultcrypto.KDFParams `json:"kdf"`
	WrappedVaultKey []byte                `json:"wrapped_vault_key"`
}

// SessionInfo describes the caller's own session. A browser that still holds its
// session cookie after a reload uses it to unlock again with the master password alone.
type SessionInfo struct {
	SessionID       string                `json:"session_id"`
	ExpiresAt       int64                 `json:"expires_at"`
	UserID          string                `json:"user_id"`
	Email           string                `json:"email"`
	KDF             vaultcrypto.KDFParams `json:"kdf"`
	WrappedVaultKey []byte                `json:"wrapped_vault_key"`
}

// Item is one vault entry as the server sees it: metadata plus ciphertext.
type Item struct {
	ID        string `json:"id"`
	Rev       int64  `json:"rev"`
	Blob      []byte `json:"blob,omitempty"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
	// DeletedAt is set while the item is in the trash.
	DeletedAt *int64 `json:"deleted_at,omitempty"`
	// Purged marks a tombstone: the ciphertext is gone and clients should drop the item.
	Purged bool `json:"purged,omitempty"`
}

type CreateItemRequest struct {
	ID   string `json:"id"`
	Blob []byte `json:"blob"`
}

// UpdateItemRequest replaces an item's ciphertext. BaseRev is the revision the client
// last saw; the server refuses the update with a conflict if the item has moved on.
type UpdateItemRequest struct {
	Blob    []byte `json:"blob"`
	BaseRev int64  `json:"base_rev"`
}

// RevRequest carries the expected revision for trash, restore and purge.
type RevRequest struct {
	BaseRev int64 `json:"base_rev"`
}

// SyncResponse lists every item whose revision is greater than the requested one.
type SyncResponse struct {
	LatestRev int64  `json:"latest_rev"`
	Items     []Item `json:"items"`
}

// ChangePasswordRequest replaces the account's credentials. The vault key itself does
// not change, so items are not re-encrypted.
type ChangePasswordRequest struct {
	CurrentAuthKey  []byte                `json:"current_auth_key"`
	KDF             vaultcrypto.KDFParams `json:"kdf"`
	AuthKey         []byte                `json:"auth_key"`
	WrappedVaultKey []byte                `json:"wrapped_vault_key"`
}

type Session struct {
	ID         string `json:"id"`
	DeviceName string `json:"device_name"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt int64  `json:"last_seen_at"`
	ExpiresAt  int64  `json:"expires_at"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	Current    bool   `json:"current"`
}

type SessionList struct {
	Sessions []Session `json:"sessions"`
}

type AuditEvent struct {
	At        int64  `json:"at"`
	Type      string `json:"type"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	Detail    string `json:"detail,omitempty"`
}

type AuditList struct {
	Events []AuditEvent `json:"events"`
}
