//go:build js && wasm

// Command webvault is the web vault's cryptographic core, built for WebAssembly.
//
// It runs inside a dedicated Web Worker and is the only place in the browser that holds
// the vault key. The page asks it to do things through one function, bitwizardCall, and
// gets back only what it needs to show: the list carries no secrets, and one item's
// secrets are handed over when that item is opened. Locking the vault terminates the
// worker, which discards this module's entire memory.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"syscall/js"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/totp"
)

// core holds the signed-in vault. Calls are handled one at a time.
type core struct {
	mu    sync.Mutex
	api   *client.API
	vault *client.Vault
	// pending is a file that has been read and shown to the user, and not imported yet.
	pending *client.Import
}

// Codes for failures that do not come from the server. The page translates codes into
// messages; the English text is only a fallback.
const (
	codeLocked        = "locked"
	codeWrongPassword = "wrong_password"
	codeWeakPassword  = "weak_password"
	codeUnreachable   = "unreachable"
	codeInvalid       = "invalid"
)

type failure struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retry_after,omitempty"`
}

type reply struct {
	Result any      `json:"result,omitempty"`
	Error  *failure `json:"error,omitempty"`
}

// weakPassword marks a rejection by the master password check.
type weakPassword struct{ error }

func classify(err error) *failure {
	var ae *client.APIError
	var fe *client.FileError
	var weak weakPassword
	switch {
	case errors.As(err, &fe):
		return &failure{Code: fe.Code, Message: err.Error()}
	case errors.As(err, &ae):
		return &failure{Code: ae.Code, Message: ae.Message, RetryAfter: ae.RetryAfter}
	case errors.As(err, &weak):
		return &failure{Code: codeWeakPassword, Message: err.Error()}
	case errors.Is(err, client.ErrLocked):
		return &failure{Code: codeLocked, Message: err.Error()}
	case errors.Is(err, client.ErrWrongPassword):
		return &failure{Code: codeWrongPassword, Message: err.Error()}
	case errors.Is(err, client.ErrConflict):
		return &failure{Code: api.CodeConflict, Message: err.Error()}
	case errors.Is(err, client.ErrNotFound):
		return &failure{Code: api.CodeNotFound, Message: err.Error()}
	case client.IsUnreachable(err):
		return &failure{Code: codeUnreachable, Message: err.Error()}
	}
	return &failure{Code: codeInvalid, Message: err.Error()}
}

// summary is an item without its secrets, for the list.
type summary struct {
	ID        string   `json:"id"`
	Type      string   `json:"type"`
	Name      string   `json:"name"`
	Username  string   `json:"username"`
	URIs      []string `json:"uris"`
	Tags      []string `json:"tags"`
	Favorite  bool     `json:"favorite"`
	HasSecret bool     `json:"has_secret"`
	UpdatedAt int64    `json:"updated_at"`
	DeletedAt *int64   `json:"deleted_at"`
}

type list struct {
	Email  string    `json:"email"`
	Items  []summary `json:"items"`
	Broken int       `json:"broken"`
}

func (c *core) list() (*list, error) {
	entries, err := c.vault.Entries(true)
	if errors.Is(err, client.ErrLocked) {
		return nil, err
	}
	// Any other error means some items could not be decrypted. The rest are still shown,
	// together with the number of missing ones.
	out := &list{Email: c.vault.State.Email, Items: []summary{}, Broken: len(c.vault.State.Items) - len(entries)}
	for _, e := range entries {
		out.Items = append(out.Items, summary{
			ID: e.ID, Type: e.Type, Name: e.Name, Username: e.Username, URIs: e.URIs, Tags: e.Tags,
			Favorite: e.Favorite, HasSecret: e.Password != "", UpdatedAt: e.UpdatedAt, DeletedAt: e.DeletedAt,
		})
	}
	return out, nil
}

// args is the union of every method's parameters.
type args struct {
	Email        string             `json:"email"`
	Password     string             `json:"password"`
	Next         string             `json:"next"`
	Code         string             `json:"code"`
	Token        string             `json:"token"`
	Device       string             `json:"device"`
	ID           string             `json:"id"`
	Item         client.ItemData    `json:"item"`
	Options      *client.GenOptions `json:"options"`
	Words        int                `json:"words"`
	Secret       []byte             `json:"secret"`
	ClientID     string             `json:"client_id"`
	ClientSecret string             `json:"client_secret"`
	File         string             `json:"file"`
	WithDrive    bool               `json:"with_drive"`
}

// twoFactorSecret is a new secret in the forms that the page shows it in.
type twoFactorSecret struct {
	Secret []byte   `json:"secret"`
	Text   string   `json:"text"`
	URL    string   `json:"url"`
	QR     []string `json:"qr"` // rows of 0 and 1
}

func (c *core) newTwoFactorSecret() (*twoFactorSecret, error) {
	secret, url := c.vault.NewTwoFactorSecret()
	rows, err := client.QRCode(url)
	if err != nil {
		return nil, err
	}
	out := &twoFactorSecret{Secret: secret, Text: totp.Encode(secret), URL: url}
	for _, row := range rows {
		line := make([]byte, len(row))
		for x, dark := range row {
			line[x] = '0'
			if dark {
				line[x] = '1'
			}
		}
		out.QR = append(out.QR, string(line))
	}
	return out, nil
}

// backupInfo tells what is in a backup file.
type backupInfo struct {
	Email     string `json:"email"`
	CreatedAt int64  `json:"created_at"`
	Items     int    `json:"items"`
	Trashed   int    `json:"trashed"`
	Broken    int    `json:"broken"`
}

func describe(b *client.Backup) backupInfo {
	return backupInfo{Email: b.Snapshot.Account.Email, CreatedAt: b.Snapshot.CreatedAt, Items: b.Items, Trashed: b.Trashed, Broken: b.Broken}
}

// exported is an export, ready to be saved.
type exported struct {
	Content string `json:"content"`
	Items   int    `json:"items"`
	Broken  int    `json:"broken"`
}

// export writes the vault to a file. Without a password for the file it is readable.
func (c *core) export(ctx context.Context, password, filePassword string) (*exported, error) {
	if err := c.vault.CheckPassword(password); err != nil {
		return nil, err
	}
	var out *client.Export
	var err error
	if filePassword != "" {
		if err := client.CheckMasterPassword(filePassword); err != nil {
			return nil, weakPassword{err}
		}
		out, err = c.vault.Export(filePassword)
	} else {
		out, err = c.vault.ExportPlain()
	}
	if err != nil {
		return nil, err
	}
	// A session that was revoked gets nothing. A server that is down must not keep the
	// owner from saving what is on the screen.
	if err := c.vault.ReportExport(ctx, filePassword != ""); err != nil && !client.IsUnreachable(err) {
		return nil, err
	}
	return &exported{Content: string(out.Data), Items: out.Items, Broken: out.Broken}, nil
}

func (c *core) call(ctx context.Context, method string, a args) (any, error) {
	switch method {
	case "status":
		return c.api.Status(ctx)
	case "resume":
		v, err := client.Resume(ctx, c.api)
		if err != nil {
			return nil, err
		}
		c.vault = v
		return map[string]string{"email": v.State.Email}, nil
	case "setup":
		if err := client.CheckMasterPassword(a.Password); err != nil {
			return nil, weakPassword{err}
		}
		return nil, client.Setup(ctx, c.api, a.Email, a.Password, a.Token)
	case "checkBackup":
		b, err := client.OpenBackup([]byte(a.File), a.Password)
		if err != nil {
			return nil, err
		}
		return describe(b), nil
	case "recover":
		b, err := client.OpenBackup([]byte(a.File), a.Password)
		if err != nil {
			return nil, err
		}
		return describe(b), client.Recover(ctx, c.api, b, a.Token, a.WithDrive)
	case "login":
		v, err := client.Login(ctx, c.api, a.Email, a.Password, a.Code, a.Device)
		if err != nil {
			return nil, err
		}
		c.vault = v
		return nil, c.sync(ctx)
	case "generate":
		if a.Options == nil {
			return nil, errors.New("missing options")
		}
		return client.GeneratePassword(*a.Options)
	case "passphrase":
		return client.GeneratePassphrase(a.Words)
	}

	// Everything below needs a signed-in vault.
	if c.vault == nil {
		return nil, client.ErrLocked
	}
	v := c.vault
	switch method {
	case "unlock":
		if err := v.Unlock(a.Password); err != nil {
			return nil, err
		}
		return nil, c.sync(ctx)
	case "logout":
		return nil, v.Logout(ctx)
	case "sync":
		return nil, c.sync(ctx)
	case "list":
		return c.list()
	case "get":
		return v.Find(a.ID, true)
	case "add":
		return v.Add(ctx, a.Item)
	case "update":
		return v.Update(ctx, a.ID, a.Item)
	case "trash":
		return nil, v.Trash(ctx, a.ID)
	case "restore":
		return nil, v.Restore(ctx, a.ID)
	case "purge":
		return nil, v.Purge(ctx, a.ID)
	case "sessions":
		return c.api.Sessions(ctx)
	case "revoke":
		return nil, c.api.RevokeSession(ctx, a.ID)
	case "revokeAll":
		return nil, c.api.RevokeAllSessions(ctx)
	case "changePassword":
		if err := client.CheckMasterPassword(a.Next); err != nil {
			return nil, weakPassword{err}
		}
		return nil, v.ChangePassword(ctx, a.Password, a.Next)
	case "twoFactor":
		return c.api.TwoFactor(ctx)
	case "newTwoFactorSecret":
		return c.newTwoFactorSecret()
	case "enableTwoFactor":
		return v.EnableTwoFactor(ctx, a.Password, a.Secret, a.Code)
	case "disableTwoFactor":
		return nil, v.DisableTwoFactor(ctx, a.Password, a.Code)
	case "newRecoveryCodes":
		return v.NewRecoveryCodes(ctx, a.Password, a.Code)
	case "backup":
		return c.api.Backup(ctx)
	case "backupNow":
		return c.api.BackupNow(ctx)
	case "latestBackup":
		return c.api.LatestBackup(ctx)
	case "connectDrive":
		return v.ConnectDrive(ctx, a.Password, a.ClientID, a.ClientSecret)
	case "disconnectDrive":
		return nil, v.DisconnectDrive(ctx, a.Password)
	case "readImport":
		c.pending = nil
		// Only an up-to-date vault can tell what is new. This matters most for a second
		// attempt, when the first one was stored but its answer got lost.
		if err := c.sync(ctx); err != nil {
			return nil, err
		}
		im, err := v.ReadImport([]byte(a.File), a.Password)
		if err != nil {
			return nil, err
		}
		c.pending = im
		return im, nil
	case "import":
		if c.pending == nil {
			return nil, errors.New("no file has been read")
		}
		im := c.pending
		c.pending = nil
		return v.Import(ctx, im)
	case "export":
		return c.export(ctx, a.Password, a.Next)
	}
	return nil, fmt.Errorf("unknown method %q", method)
}

func (c *core) sync(ctx context.Context) error {
	_, err := c.vault.Sync(ctx)
	return err
}

func (c *core) handle(method, params string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var a args
	var out reply
	if err := json.Unmarshal([]byte(params), &a); err != nil {
		out.Error = &failure{Code: codeInvalid, Message: "malformed parameters"}
	} else if res, err := c.call(context.Background(), method, a); err != nil {
		out.Error = classify(err)
	} else {
		out.Result = res
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return `{"error":{"code":"invalid","message":"unencodable result"}}`
	}
	return string(raw)
}

func main() {
	c := &core{api: client.NewBrowserAPI()}
	// bitwizardCall(method, paramsJSON, done) answers by calling done(replyJSON). The work
	// happens on its own goroutine because network calls must not block the event loop.
	js.Global().Set("bitwizardCall", js.FuncOf(func(_ js.Value, in []js.Value) any {
		method, params, done := in[0].String(), in[1].String(), in[2]
		go func() { done.Invoke(c.handle(method, params)) }()
		return nil
	}))
	js.Global().Call("bitwizardReady")
	select {}
}
