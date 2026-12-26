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
	// MaxBulkSize applies to the requests that carry many items at once.
	MaxBulkSize = 64 * 1024 * 1024
	// MaxBatchItems is how many items one batch may create.
	MaxBatchItems = 5000
	// MaxAttachmentSize and MaxAttachmentTotal are for encrypted attachments. They have room
	// for files of 10 MB, and 50 MB of them, with what encryption adds. Every backup holds
	// all attachments, so there is a limit to what is sensible.
	MaxAttachmentSize  = 10_300_000
	MaxAttachmentTotal = 52_000_000
	// MaxItemAttachments is how many attachments one item may have.
	MaxItemAttachments = 100
	// MaxPasskeys is how many passkeys an account may have. Some security keys cannot tell
	// which of them is theirs if they are asked about more than eight.
	MaxPasskeys = 8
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

	CodeAttachmentSize    = "attachment_size"    // larger than MaxAttachmentSize
	CodeAttachmentsFull   = "attachments_full"   // no room left for another attachment
	CodeAttachmentMissing = "attachment_missing" // an item was to have an attachment that is not there

	// The master password was right, but the account also wants a second factor. Error.Factors
	// tells which.
	CodeTOTPRequired = "totp_required"
	// The two-factor code or recovery code was wrong or used before.
	CodeTOTPInvalid = "totp_invalid"
	// The account's second factors are not what the request assumed.
	CodeTOTPState = "totp_state"

	CodePasskeyAddress = "passkey_address" // passkeys do not work at the address of this page
	CodePasskeyExpired = "passkey_expired" // the passkey was not asked for, or too long ago
	CodePasskeyInvalid = "passkey_invalid" // not the right passkey, or not the right answer
	CodePasskeyLimit   = "passkey_limit"   // MaxPasskeys has been reached

	// What can go wrong with backups. These also appear in BackupStatus.Problem.
	CodeBackupNoKey      = "backup_no_key"      // no client has supplied the backup key yet
	CodeBackupFailed     = "backup_failed"      // see the message
	CodeDriveUnreachable = "drive_unreachable"  // Google could not be contacted
	CodeDriveClient      = "drive_client"       // wrong client ID or secret, or the wrong kind of client
	CodeDriveDisabled    = "drive_api_disabled" // the Drive API is not enabled in the project
	CodeDriveDenied      = "drive_denied"       // the user refused access
	CodeDriveExpired     = "drive_expired"      // the user did not confirm the code in time
	CodeDriveRevoked     = "drive_revoked"      // access was withdrawn or has expired
	CodeDriveFull        = "drive_full"         // no storage left
	CodeDriveFailed      = "drive_failed"       // any other answer from Google; see the message

	// What can go wrong with notifications. These also appear in NotifyState.Problem.
	CodeNotifySettings    = "notify_settings"    // one of the settings cannot be right; see the message
	CodeNotifyUnreachable = "notify_unreachable" // the service could not be contacted
	CodeNotifyRefused     = "notify_refused"     // the service did not take the message; see the message
	CodeNotifyLimited     = "notify_limited"     // the service wants fewer messages
	CodeNotifyCode        = "notify_code"        // not the code that was sent
	CodeNotifyExpired     = "notify_expired"     // the new channel was not confirmed in time
	CodeTelegramToken     = "telegram_token"     // Telegram knows no bot with this token
	CodeTelegramBusy      = "telegram_busy"      // another program reads the messages to this bot
	CodeTelegramBlocked   = "telegram_blocked"   // the owner has blocked the bot
	CodeNtfyDenied        = "ntfy_denied"        // the topic needs an access token, or another one
	CodeMailLogin         = "mail_login"         // the mail server refused the username or password
	CodeMailAddress       = "mail_address"       // the mail server refused the recipient
)

// Error is the body of every non-2xx response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Item is the server's current version, set on revision conflicts.
	Item *Item `json:"item,omitempty"`
	// RetryAfter is the number of seconds to wait, set when rate limited.
	RetryAfter int `json:"retry_after,omitempty"`
	// Factors is set with CodeTOTPRequired.
	Factors *Factors `json:"factors,omitempty"`
}

// Status describes a server before login.
type Status struct {
	Initialized bool   `json:"initialized"`
	Version     string `json:"version"`
	// Holds answers a client that keeps a copy of the vault and names the database and the
	// latest revision in it: this server still has all of that. The client asks when its
	// session has ended, before it deletes what might be the last copy.
	Holds bool `json:"holds,omitempty"`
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
	// Clients leave this out at first. The server answers CodeTOTPRequired if the account
	// needs it.
	SecondFactor
}

// SecondFactor shows, next to the master password, that it is the owner who asks.
type SecondFactor struct {
	// Code is from the authenticator app, or a recovery code, or a SignInCode.
	Code string `json:"code,omitempty"`
	// Passkey answers a PasskeyRequest.
	Passkey *PasskeyAnswer `json:"passkey,omitempty"`
}

// Factors tells what can be the second factor of an account.
type Factors struct {
	// App means that there is an authenticator app.
	App bool `json:"app"`
	// Passkeys means that there are passkeys, though they may be for another address.
	Passkeys bool `json:"passkeys"`
	// Request is for the web vault, if one of the passkeys is for its address.
	Request *PasskeyRequest `json:"request,omitempty"`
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

// An attachment is stored with PUT /attachments/{id}, whose body is the bare ciphertext, and
// fetched with GET. Then an item has to take it: every change to an item can name all the
// attachments that it has from now on. One that no item takes is deleted after a while,
// and so is one that its item does not name any more.

type CreateItemRequest struct {
	ID          string   `json:"id"`
	Blob        []byte   `json:"blob"`
	Attachments []string `json:"attachments,omitempty"`
}

// CreateItemsRequest creates many items at once, all of them or none.
type CreateItemsRequest struct {
	Items []CreateItemRequest `json:"items"`
}

// CreateItemsResponse lists the created items in the order of the request, without blobs.
type CreateItemsResponse struct {
	Items []Item `json:"items"`
}

// UpdateItemRequest replaces an item's ciphertext. BaseRev is the revision the client
// last saw; the server refuses the update with a conflict if the item has moved on.
type UpdateItemRequest struct {
	Blob    []byte `json:"blob"`
	BaseRev int64  `json:"base_rev"`
	// Attachments is left out by clients that do not change them. An empty list deletes all.
	Attachments []string `json:"attachments,omitzero"`
}

// RevRequest carries the expected revision for trash, restore and purge.
type RevRequest struct {
	BaseRev int64 `json:"base_rev"`
}

// SyncResponse lists every item whose revision is greater than the requested one.
type SyncResponse struct {
	LatestRev int64  `json:"latest_rev"`
	Items     []Item `json:"items"`
	// BackupKeyNeeded asks a client that has just used the master password to supply
	// the key for backups with BackupKeyRequest.
	BackupKeyNeeded bool `json:"backup_key_needed,omitempty"`
	// Database identifies the server's database. A server that was set up again or
	// recovered from a backup has another one, and with it another history.
	Database string `json:"database,omitempty"`
}

// ChangePasswordRequest replaces the account's credentials. The vault key itself does
// not change, so items are not re-encrypted.
type ChangePasswordRequest struct {
	CurrentAuthKey  []byte                `json:"current_auth_key"`
	KDF             vaultcrypto.KDFParams `json:"kdf"`
	AuthKey         []byte                `json:"auth_key"`
	WrappedVaultKey []byte                `json:"wrapped_vault_key"`
	// BackupKey belongs to the new password. Without it, backups pause until a client
	// supplies one.
	BackupKey []byte `json:"backup_key,omitempty"`
}

// Every request below that carries an AuthKey is refused unless the key is right: a
// session alone, such as one left open on a borrowed computer, is not enough for it.

// BackupKeyRequest supplies the key that backups are encrypted with. It is derived from
// the master password, independently of the key that opens the vault.
type BackupKeyRequest struct {
	AuthKey   []byte `json:"auth_key"`
	BackupKey []byte `json:"backup_key"`
}

// TwoFactorStatus describes two-factor sign-in, which is on as long as there is a second
// factor: an authenticator app, a passkey, or several of them.
type TwoFactorStatus struct {
	Enabled           bool      `json:"enabled"`
	RecoveryCodesLeft int       `json:"recovery_codes_left"`
	App               bool      `json:"app"`
	Passkeys          []Passkey `json:"passkeys"`
}

// Passkey describes a passkey. It only works on pages of its origin.
type Passkey struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Origin    string `json:"origin"`
	CreatedAt int64  `json:"created_at"`
	// UsedAt is when it was last used, zero if it never was.
	UsedAt int64 `json:"used_at,omitempty"`
}

// EnableTwoFactorRequest adds an authenticator app. The client makes up the secret and
// proves with a code that the app has it.
type EnableTwoFactorRequest struct {
	AuthKey []byte `json:"auth_key"`
	Secret  []byte `json:"secret"`
	Code    string `json:"code"`
	// Proof is needed if there is a second factor already.
	Proof SecondFactor `json:"proof,omitzero"`
}

// TwoFactorRequest changes something about two-factor sign-in. That takes a second factor
// too, unless there is none yet.
type TwoFactorRequest struct {
	AuthKey []byte `json:"auth_key"`
	SecondFactor
}

// RecoveryCodes is the only time the server hands these out; it keeps just their hashes.
// Codes is empty in the answer to a new factor if there were others before, because then the
// codes stay the same.
type RecoveryCodes struct {
	Codes []string `json:"codes"`
}

// Passkeys are dealt with by the browser, through the functions navigator.credentials.create
// and navigator.credentials.get. The messages below hold what a page passes on to them and
// what it gets back.

// PasskeyRef is what a browser needs to find a passkey.
type PasskeyRef struct {
	ID         []byte   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

// PasskeyRequest asks for an answer from one of these passkeys. It is good for one answer
// within a few minutes.
type PasskeyRequest struct {
	Challenge []byte       `json:"challenge"`
	Passkeys  []PasskeyRef `json:"passkeys"`
}

type PasskeyAnswer struct {
	ID                []byte `json:"id"`
	ClientData        []byte `json:"client_data"`
	AuthenticatorData []byte `json:"authenticator_data"`
	Signature         []byte `json:"signature"`
}

// NewPasskeyRequest asks for a new passkey. It is good for one within a few minutes.
type NewPasskeyRequest struct {
	Challenge  []byte `json:"challenge"`
	Algorithms []int  `json:"algorithms"`
	UserID     []byte `json:"user_id"`
	UserName   string `json:"user_name"`
	// Exclude lists the passkeys that are there. No device needs two.
	Exclude []PasskeyRef `json:"exclude"`
}

// AddPasskeyRequest registers the passkey that a NewPasskeyRequest has led to.
type AddPasskeyRequest struct {
	Name        string   `json:"name"`
	ClientData  []byte   `json:"client_data"`
	Attestation []byte   `json:"attestation"`
	Transports  []string `json:"transports"`
}

type RemovePasskeyRequest struct {
	TwoFactorRequest
	ID string `json:"id"`
}

// SignInCode takes the place of a passkey for one sign-in, where none can be used: on another
// device, in the browser extension, or on the command line. Making one takes a passkey.
type SignInCode struct {
	Code      string `json:"code"`
	ExpiresAt int64  `json:"expires_at"`
}

// ExportedRequest records an export in the audit log. Exports are made by the client, so
// this is a note for the owner and not a control.
type ExportedRequest struct {
	Encrypted bool `json:"encrypted"`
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

// BackupStatus describes the server's own backups.
type BackupStatus struct {
	// LastAt is when the newest backup was made, zero if there is none.
	LastAt int64 `json:"last_at"`
	// Size is that backup's size in bytes.
	Size int64 `json:"size"`
	// Problem is the error code of the last attempt if it failed, with the time it began
	// failing and a message for the log-minded.
	Problem        string `json:"problem,omitempty"`
	ProblemSince   int64  `json:"problem_since,omitempty"`
	ProblemMessage string `json:"problem_message,omitempty"`

	Drive DriveStatus `json:"drive"`
}

// DriveStatus describes the connection to Google Drive.
type DriveStatus struct {
	Connected bool   `json:"connected"`
	Account   string `json:"account,omitempty"`
	// LastAt is when a backup last reached Google Drive.
	LastAt int64 `json:"last_at,omitempty"`
	// Pending is set while the user still has to confirm access at Google.
	Pending *DriveCode `json:"pending,omitempty"`
	// Problem is the error code of the last attempt to connect, if it failed.
	Problem        string `json:"problem,omitempty"`
	ProblemMessage string `json:"problem_message,omitempty"`
}

// DriveCode is what the user enters at Google to give the server access.
type DriveCode struct {
	UserCode  string `json:"user_code"`
	URL       string `json:"url"`
	ExpiresAt int64  `json:"expires_at"`
}

// ConnectDriveRequest starts connecting Google Drive, with the user's own OAuth client.
type ConnectDriveRequest struct {
	AuthKey      []byte `json:"auth_key"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// AuthKeyRequest is a request that needs nothing but the master password.
type AuthKeyRequest struct {
	AuthKey []byte `json:"auth_key"`
}

// The kinds of channel that notifications can go through. There can be one of each.
const (
	NotifyTelegram = "telegram"
	NotifyNtfy     = "ntfy"
	NotifyEmail    = "email"
)

// NotifyChannel is a way to reach the owner outside BitWizard, and what it takes to use it.
type NotifyChannel struct {
	Kind string `json:"kind"`
	// Name is what the owner knows it by. The server fills it in.
	Name string `json:"name,omitempty"`

	// Token is that of the owner's Telegram bot, or an access token for the ntfy topic.
	Token string `json:"token,omitempty"`
	// ChatID is the owner's conversation with the bot. The server finds it out.
	ChatID int64 `json:"chat_id,omitempty"`

	// Server is the address of the ntfy server, or the host name of the mail server.
	Server string `json:"server,omitempty"`
	Topic  string `json:"topic,omitempty"`

	Port     int    `json:"port,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	To       string `json:"to,omitempty"`
}

// NotifyConfig is everything the server needs to notify the owner.
type NotifyConfig struct {
	// Zone is the owner's time zone, which the times in messages are given in.
	Zone     string          `json:"zone,omitempty"`
	Channels []NotifyChannel `json:"channels"`
}

// ConnectNotifyRequest starts connecting a channel. It replaces the one of the same kind
// once the owner has shown that messages arrive: with ConfirmNotifyRequest, or by opening
// the bot through the link in NotifyPending.
type ConnectNotifyRequest struct {
	AuthKey []byte        `json:"auth_key"`
	Zone    string        `json:"zone"`
	Channel NotifyChannel `json:"channel"`
}

// ConfirmNotifyRequest carries the code that was sent through the new channel.
type ConfirmNotifyRequest struct {
	Code string `json:"code"`
}

// NotifyKindRequest names a channel.
type NotifyKindRequest struct {
	Kind string `json:"kind"`
}

type DisconnectNotifyRequest struct {
	AuthKey []byte `json:"auth_key"`
	Kind    string `json:"kind"`
}

// NotifyStatus describes the channels, without their secrets.
type NotifyStatus struct {
	Channels []NotifyState `json:"channels"`
	// Pending is a channel that the owner still has to confirm.
	Pending *NotifyPending `json:"pending,omitempty"`
	// Problem is the error code of the last attempt to connect, if it failed later on.
	Problem        string `json:"problem,omitempty"`
	ProblemMessage string `json:"problem_message,omitempty"`
}

type NotifyState struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// LastAt is when a message last went out, zero if none has yet.
	LastAt int64 `json:"last_at,omitempty"`
	// Waiting is how many messages have not gone out yet.
	Waiting int `json:"waiting,omitempty"`
	// Problem is the error code of the last message if it did not go out, with the time it
	// began failing and a message for the log-minded.
	Problem        string `json:"problem,omitempty"`
	ProblemSince   int64  `json:"problem_since,omitempty"`
	ProblemMessage string `json:"problem_message,omitempty"`
}

type NotifyPending struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// URL opens the bot, or the page of the topic.
	URL       string `json:"url,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
}

// BackupFile is a backup as a sealed file; see vaultcrypto.ParseFile.
type BackupFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// The versions of the Snapshot layout. A program that knows nothing of passkeys must not take
// a snapshot with some for complete, because the account could end up without a second factor.
const (
	snapshotVersion         = 1
	snapshotVersionPasskeys = 2
)

// Finish gives a snapshot the lowest version that can hold what is in it, so that programs that
// are not up to date can read most of them.
func (s *Snapshot) Finish() {
	s.Version = snapshotVersion
	if tf := s.Account.TwoFactor; tf != nil && len(tf.Passkeys) > 0 {
		s.Version = snapshotVersionPasskeys
	}
}

// Readable reports whether this program knows the version of a snapshot.
func (s *Snapshot) Readable() bool {
	return s.Version >= snapshotVersion && s.Version <= snapshotVersionPasskeys
}

// Snapshot is the content of a backup: everything another server needs to take over. The
// vault in it is ciphertext, as in the database. The other parts are secrets of the
// server, which is one reason why backups are encrypted as a whole.
type Snapshot struct {
	Version       int              `json:"version"`
	ServerVersion string           `json:"server_version"`
	CreatedAt     int64            `json:"created_at"`
	Account       SnapshotAccount  `json:"account"`
	Items         []Item           `json:"items"`
	Audit         []AuditEvent     `json:"audit,omitempty"`
	Drive         *DriveConnection `json:"drive,omitempty"`
	Notify        *NotifyConfig    `json:"notify,omitempty"`
	// Attachments lists the parts of the backup file, in the same order.
	Attachments []SnapshotAttachment `json:"attachments,omitempty"`
}

// SnapshotAttachment describes an attachment. Its content is not in the snapshot, but in
// the file next to it; see vaultcrypto.SealedFile.
type SnapshotAttachment struct {
	ID        string `json:"id"`
	ItemID    string `json:"item_id"`
	Size      int64  `json:"size"` // of the ciphertext
	CreatedAt int64  `json:"created_at"`
}

type SnapshotAccount struct {
	UserID          string                `json:"user_id"`
	Email           string                `json:"email"`
	KDF             vaultcrypto.KDFParams `json:"kdf"`
	AuthHash        []byte                `json:"auth_hash"`
	WrappedVaultKey []byte                `json:"wrapped_vault_key"`
	Rev             int64                 `json:"rev"`
	CreatedAt       int64                 `json:"created_at"`
	UpdatedAt       int64                 `json:"updated_at"`
	TwoFactor       *SnapshotTwoFactor    `json:"two_factor,omitempty"`
}

type SnapshotTwoFactor struct {
	// Secret is that of the authenticator app, if there is one.
	Secret        []byte                 `json:"secret,omitempty"`
	LastStep      int64                  `json:"last_step"`
	RecoveryCodes []SnapshotRecoveryCode `json:"recovery_codes"`
	Passkeys      []SnapshotPasskey      `json:"passkeys,omitempty"`
}

type SnapshotPasskey struct {
	ID           string   `json:"id"`
	CredentialID []byte   `json:"credential_id"`
	PublicKey    []byte   `json:"public_key"`
	Origin       string   `json:"origin"`
	Transports   []string `json:"transports,omitempty"`
	Name         string   `json:"name"`
	SignCount    int64    `json:"sign_count"`
	CreatedAt    int64    `json:"created_at"`
	UsedAt       *int64   `json:"used_at,omitempty"`
}

type SnapshotRecoveryCode struct {
	Hash   []byte `json:"hash"`
	UsedAt *int64 `json:"used_at,omitempty"`
}

// DriveConnection is a working connection to Google Drive. It only gives access to the
// files this program created there.
type DriveConnection struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
	FolderID     string `json:"folder_id,omitempty"`
	Account      string `json:"account,omitempty"`
}

// RecoverRequest fills a new server from a backup. The client has decrypted the backup
// with the master password, which the server never sees. Like SetupRequest it needs the
// setup token and is refused once there is an account.
//
// If the snapshot lists attachments, their lines from the backup file follow in the body
// of the request, after a line end.
type RecoverRequest struct {
	SetupToken string   `json:"setup_token"`
	Snapshot   Snapshot `json:"snapshot"`
}
