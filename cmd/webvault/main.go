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
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/bridge"
	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/strength"
	"github.com/Efrizal-m/bitwizard/internal/totp"
)

// core holds the vault. Every call has mu for as long as it runs, except where it waits
// for something that the vault is not needed for; see away.
type core struct {
	mu    sync.Mutex
	api   *client.API
	vault *client.Vault
	// syncedAt is when the vault was last the same as the server's, 0 while it is empty.
	syncedAt int64
	// met means that the server has accepted this browser's session, and lost that it did
	// not answer the last time. While detached, the vault is a copy that has no server.
	met, lost, detached bool
	copy                keeper
	// pending is a file that has been read and shown to the user, and not imported yet.
	pending *client.Import
	// master is what makes the master password easy to guess, if anything does. The
	// password itself is gone once the vault is open.
	master strength.Reason
}

// checkPassword refuses passwords that are easy to guess for the account's owner.
func checkPassword(password, email string) error {
	if err := client.CheckMasterPassword(password, email); err != nil {
		return &bridge.Error{Code: "weak_password", Err: err}
	}
	return nil
}

// summary is an item without its secrets, for the list.
type summary struct {
	ID        string   `json:"id"`
	Type      string   `json:"type"`
	Name      string   `json:"name"`
	Detail    string   `json:"detail"` // see client.ItemData.Hint
	URIs      []string `json:"uris"`
	Tags      []string `json:"tags"`
	Favorite  bool     `json:"favorite"`
	HasSecret bool     `json:"has_secret"`
	Files     int      `json:"files"` // attachments, and how large they are together
	FilesSize int64    `json:"files_size"`
	UpdatedAt int64    `json:"updated_at"`
	DeletedAt *int64   `json:"deleted_at"`
}

type list struct {
	Email    string    `json:"email"`
	Items    []summary `json:"items"`
	Broken   int       `json:"broken"`
	SyncedAt int64     `json:"synced_at"`
	// Server is "ok", "waiting" for its first answer, "lost", or "none" for a mere copy.
	Server string `json:"server"`
	Copy   *about `json:"copy"`
}

func (c *core) server() string {
	switch {
	case c.detached:
		return "none"
	case c.lost:
		return "lost"
	case !c.met:
		return "waiting"
	}
	return "ok"
}

func (c *core) list() (*list, error) {
	entries, err := c.vault.Entries(true)
	if errors.Is(err, client.ErrLocked) {
		return nil, err
	}
	// Any other error means some items could not be decrypted. The rest are still shown,
	// together with the number of missing ones.
	out := &list{
		Email: c.vault.State.Email, Items: []summary{}, Broken: len(c.vault.State.Items) - len(entries),
		SyncedAt: c.syncedAt, Server: c.server(), Copy: c.copy.about,
	}
	for _, e := range entries {
		s := summary{
			ID: e.ID, Type: e.Type, Name: e.Name, Detail: e.Hint(), URIs: e.URIs, Tags: e.Tags,
			Favorite: e.Favorite, HasSecret: e.Quick() != "", Files: len(e.Attachments), UpdatedAt: e.UpdatedAt, DeletedAt: e.DeletedAt,
		}
		for _, a := range e.Attachments {
			s.FilesSize += a.Size
		}
		out.Items = append(out.Items, s)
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
	Attachment   string             `json:"attachment"`
	Name         string             `json:"name"`
	Item         client.ItemData    `json:"item"`
	Options      *client.GenOptions `json:"options"`
	Words        int                `json:"words"`
	Secret       []byte             `json:"secret"`
	ClientID     string             `json:"client_id"`
	ClientSecret string             `json:"client_secret"`
	TakeOver     bool               `json:"take_over"`
	Kind         string             `json:"kind"`
	Channel      api.NotifyChannel  `json:"channel"`
	Zone         string             `json:"zone"`
	// Passkey is an answer from a passkey, in place of Code, and Made a passkey that is new.
	Passkey *api.PasskeyAnswer    `json:"passkey"`
	Made    api.AddPasskeyRequest `json:"made"`
	// Proof is for adding an authenticator app, where Code comes from that app.
	Proof api.SecondFactor `json:"proof"`
	// File is the file that has come along with the parameters.
	File []byte `json:"-"`
}

func (a args) second() api.SecondFactor { return api.SecondFactor{Code: a.Code, Passkey: a.Passkey} }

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
	return &twoFactorSecret{Secret: secret, Text: totp.Encode(secret), URL: url, QR: drawn(rows)}, nil
}

// drawn writes the rows of a QR code as 0 and 1.
func drawn(rows [][]bool) []string {
	var out []string
	for _, row := range rows {
		line := make([]byte, len(row))
		for x, dark := range row {
			line[x] = '0'
			if dark {
				line[x] = '1'
			}
		}
		out = append(out, string(line))
	}
	return out
}

// channels is the state of the notifications, with the link to a new bot as a QR code.
type channels struct {
	*api.NotifyStatus
	QR []string `json:"qr,omitempty"`
}

func withQR(status *api.NotifyStatus, err error) (*channels, error) {
	if err != nil {
		return nil, err
	}
	out := &channels{NotifyStatus: status}
	if p := status.Pending; p != nil && p.Kind == api.NotifyTelegram {
		rows, err := client.QRCode(p.URL)
		if err != nil {
			return nil, err
		}
		out.QR = drawn(rows)
	}
	return out, nil
}

// askNotify makes a request about notifications that does not need the vault.
func (c *core) askNotify(ask func() (api.NotifyStatus, error)) (*channels, error) {
	return away(c, func() (*channels, error) {
		status, err := ask()
		return withQR(&status, err)
	})
}

// backupInfo tells what is in a backup file.
type backupInfo struct {
	Email       string `json:"email"`
	CreatedAt   int64  `json:"created_at"`
	Items       int    `json:"items"`
	Trashed     int    `json:"trashed"`
	Broken      int    `json:"broken"`
	Files       int    `json:"files"`
	FilesBroken int    `json:"files_broken"`
}

func describe(b *client.Backup) backupInfo {
	return backupInfo{
		Email: b.Snapshot.Account.Email, CreatedAt: b.Snapshot.CreatedAt, Items: b.Items, Trashed: b.Trashed, Broken: b.Broken,
		Files: b.Files, FilesBroken: b.FilesBroken,
	}
}

// exported tells what is in an export.
type exported struct {
	Items        int `json:"items"`
	Broken       int `json:"broken"`
	Files        int `json:"files"`
	FilesMissing int `json:"files_missing"`
}

// export writes the vault to a file. Without a password for the file it is readable.
func (c *core) export(ctx context.Context, password, filePassword string) (any, error) {
	v := c.vault
	if err := v.CheckPassword(password); err != nil {
		return nil, err
	}
	if filePassword != "" {
		if err := checkPassword(filePassword, v.State.Email); err != nil {
			return nil, err
		}
	}
	// A session that was revoked gets nothing. A server that is down must not keep the
	// owner from saving what is on the screen.
	var offline error = &client.UnreachableError{Err: errors.New("this is only a copy")}
	if !c.detached {
		if offline = c.reach(ctx); offline != nil && !client.IsUnreachable(offline) {
			return nil, offline
		}
	}
	var out *client.Export
	var err error
	if filePassword != "" {
		out, err = v.Export(filePassword, func(id string) ([]byte, error) {
			if offline != nil {
				return nil, offline
			}
			return c.fetch(ctx, id)
		})
	} else {
		out, err = v.ExportPlain()
	}
	if err != nil {
		return nil, err
	}
	if offline == nil {
		if err := v.ReportExport(ctx, filePassword != ""); err != nil && !client.IsUnreachable(err) {
			return nil, err
		}
	}
	return bridge.File{
		Info:    exported{Items: out.Items, Broken: out.Broken, Files: out.Files, FilesMissing: out.FilesMissing},
		Content: out.Data,
	}, nil
}

// ---- attachments ----

// fetch gets the content of an attachment, still encrypted.
func (c *core) fetch(ctx context.Context, id string) ([]byte, error) {
	return away(c, func() ([]byte, error) { return c.api.Attachment(ctx, id) })
}

// send brings an attachment to the server. If the vault was closed in the meantime, there
// is nothing to attach it to any more.
func (c *core) send(ctx context.Context, up *client.Upload) error {
	v := c.vault
	_, err := away(c, func() (any, error) { return nil, up.Send(ctx, c.api) })
	if err == nil && c.vault != v {
		err = client.ErrLocked
	}
	return err
}

// attach encrypts a file and gives it to an item.
func (c *core) attach(ctx context.Context, id, name string, content []byte) (*client.Entry, error) {
	v := c.vault
	up, err := v.NewUpload(name, content)
	if err != nil {
		return nil, err
	}
	if err := c.send(ctx, up); err != nil {
		return nil, err
	}
	return v.Attach(ctx, id, up)
}

// attachment returns the content of one of an item's files.
func (c *core) attachment(ctx context.Context, itemID, id string) (any, error) {
	v := c.vault
	e, err := v.Find(itemID, true)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(e.Attachments, func(a client.Attachment) bool { return a.ID == id })
	if i < 0 {
		return nil, client.ErrNotFound
	}
	sealed, err := c.fetch(ctx, id)
	if err != nil {
		return nil, err
	}
	content, err := v.OpenAttachment(e.Attachments[i], sealed)
	return bridge.File{Content: content}, err
}

// away lets go of the vault while work waits for the network, so that the rest of it can
// be used in the meantime.
func away[T any](c *core, work func() (T, error)) (T, error) {
	c.mu.Unlock()
	defer c.mu.Lock()
	return work()
}

// call answers the page, and brings the copy in this browser up to date if there is one.
func (c *core) call(ctx context.Context, method string, a args, file []byte) (any, error) {
	a.File = file
	out, err := c.answer(ctx, method, a)
	c.keep()
	return out, err
}

func (c *core) answer(ctx context.Context, method string, a args) (any, error) {
	switch method {
	case "begin":
		return c.begin(), nil
	case "contact":
		return c.contact(ctx)
	case "openCopy":
		return c.openCopy()
	case "copyState":
		return c.copyState()
	case "dropCopy":
		return nil, c.drop(false)
	case "setup":
		if err := checkPassword(a.Password, a.Email); err != nil {
			return nil, err
		}
		return nil, client.Setup(ctx, c.api, a.Email, a.Password, a.Token)
	case "checkBackup":
		b, err := client.OpenBackup(a.File, a.Password)
		if err != nil {
			return nil, err
		}
		return describe(b), nil
	case "recover":
		b, err := client.OpenBackup(a.File, a.Password)
		if err != nil {
			return nil, err
		}
		return describe(b), client.Recover(ctx, c.api, b, a.Token, a.TakeOver)
	case "login":
		v, err := client.Login(ctx, c.api, a.Email, a.Password, a.second(), a.Device)
		if err != nil {
			return nil, err
		}
		c.vault, c.syncedAt, c.copy.base = v, 0, false
		c.met, c.lost = true, false
		c.judgeMaster(a.Password)
		return nil, c.sync(ctx)
	case "generate":
		if a.Options == nil {
			return nil, errors.New("missing options")
		}
		return client.GeneratePassword(*a.Options)
	case "passphrase":
		return client.GeneratePassphrase(a.Words)
	}

	// Everything below needs a vault, but no server.
	if c.vault == nil {
		return nil, client.ErrLocked
	}
	v := c.vault
	switch method {
	case "unlock":
		if err := v.Unlock(a.Password); err != nil {
			return nil, err
		}
		c.judgeMaster(a.Password)
		if c.syncedAt != 0 {
			return nil, nil // there is a copy to show, and the page asks for what is new
		}
		return nil, c.sync(ctx)
	case "list":
		return c.list()
	case "get":
		return v.Find(a.ID, true)
	case "code":
		e, err := v.Find(a.ID, true)
		if err != nil {
			return nil, err
		}
		return totp.Now(e.TOTP, time.Now())
	case "health":
		return c.health()
	case "checkLeaks":
		return c.checkLeaks(ctx)
	case "newTwoFactorSecret":
		return c.newTwoFactorSecret()
	case "export":
		return c.export(ctx, a.Password, a.Next)
	case "keepCopy":
		return c.keepCopy()
	}

	// And this is what the server has to do.
	if err := c.reach(ctx); err != nil {
		return nil, err
	}
	out, err := c.remote(ctx, method, a)
	c.lost = client.IsUnreachable(err)
	return out, err
}

// remote carries out what needs the server. Changes to the vault hold on to it until the
// server has answered.
func (c *core) remote(ctx context.Context, method string, a args) (any, error) {
	v := c.vault
	switch method {
	case "sync":
		return nil, c.sync(ctx)
	case "logout":
		if err := v.Logout(ctx); err != nil {
			return nil, err
		}
		return nil, c.drop(false)
	case "add":
		return v.Add(ctx, a.Item)
	case "update":
		return v.Update(ctx, a.ID, a.Item)
	case "setPassword":
		return v.Change(ctx, a.ID, func(d *client.ItemData) { d.Password = a.Password })
	case "forgetHistory":
		return v.ForgetHistory(ctx, a.ID)
	case "attach":
		return c.attach(ctx, a.ID, a.Name, a.File)
	case "attachment":
		return c.attachment(ctx, a.ID, a.Attachment)
	case "detach":
		return v.Detach(ctx, a.ID, a.Attachment)
	case "trash":
		return nil, v.Trash(ctx, a.ID)
	case "restore":
		return nil, v.Restore(ctx, a.ID)
	case "purge":
		return nil, v.Purge(ctx, a.ID)
	case "sessions":
		return away(c, func() (any, error) { return c.api.Sessions(ctx) })
	case "revoke":
		return away(c, func() (any, error) { return nil, c.api.RevokeSession(ctx, a.ID) })
	case "revokeAll":
		if err := c.api.RevokeAllSessions(ctx); err != nil {
			return nil, err
		}
		return nil, c.drop(false)
	case "changePassword":
		if err := checkPassword(a.Next, v.State.Email); err != nil {
			return nil, err
		}
		if err := v.ChangePassword(ctx, a.Password, a.Next); err != nil {
			return nil, err
		}
		c.judgeMaster(a.Next)
		c.keepWithNewPassword()
		return nil, nil
	case "twoFactor":
		return away(c, func() (any, error) { return c.api.TwoFactor(ctx) })
	case "enableTwoFactor":
		return v.EnableTwoFactor(ctx, a.Password, a.Secret, a.Code, a.Proof)
	case "disableTwoFactor":
		return nil, v.DisableTwoFactor(ctx, a.Password, a.second())
	case "removeApp":
		return nil, v.RemoveApp(ctx, a.Password, a.second())
	case "newRecoveryCodes":
		return v.NewRecoveryCodes(ctx, a.Password, a.second())
	case "askPasskey":
		return v.AskPasskey(ctx, a.Password)
	case "newPasskey":
		return v.NewPasskey(ctx, a.Password, a.second())
	case "addPasskey":
		return away(c, func() (any, error) { return c.api.AddPasskey(ctx, a.Made) })
	case "removePasskey":
		return nil, v.RemovePasskey(ctx, a.Password, a.ID, a.second())
	case "signInCode":
		return v.SignInCode(ctx, a.Password, a.second())
	case "backup":
		return away(c, func() (any, error) { return c.api.Backup(ctx) })
	case "backupNow":
		return away(c, func() (any, error) { return c.api.BackupNow(ctx) })
	case "latestBackup":
		return away(c, func() (any, error) {
			name, content, err := c.api.LatestBackup(ctx)
			return bridge.File{Info: map[string]string{"name": name}, Content: content}, err
		})
	case "connectDrive":
		return v.ConnectDrive(ctx, a.Password, a.ClientID, a.ClientSecret)
	case "disconnectDrive":
		return nil, v.DisconnectDrive(ctx, a.Password)
	case "notify":
		return c.askNotify(func() (api.NotifyStatus, error) { return c.api.Notify(ctx) })
	case "connectNotify":
		return withQR(v.ConnectNotify(ctx, a.Password, a.Channel, a.Zone))
	case "confirmNotify":
		return c.askNotify(func() (api.NotifyStatus, error) { return c.api.ConfirmNotify(ctx, a.Code) })
	case "cancelNotify":
		return c.askNotify(func() (api.NotifyStatus, error) { return c.api.CancelNotify(ctx) })
	case "testNotify":
		return c.askNotify(func() (api.NotifyStatus, error) { return c.api.TestNotify(ctx, a.Kind) })
	case "disconnectNotify":
		return withQR(v.DisconnectNotify(ctx, a.Password, a.Kind))
	case "readImport":
		c.pending = nil
		// Only an up-to-date vault can tell what is new. This matters most for a second
		// attempt, when the first one was stored but its answer got lost.
		if err := c.sync(ctx); err != nil {
			return nil, err
		}
		im, err := v.ReadImport(a.File, a.Password)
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
		return v.Import(ctx, im, func(up *client.Upload) error { return c.send(ctx, up) })
	}
	return nil, fmt.Errorf("unknown method %q", method)
}

// report is the health of the vault's passwords, and of the one that opens it.
type report struct {
	*client.Health
	Master strength.Reason `json:"master"`
}

func (c *core) health() (*report, error) {
	h, err := c.vault.Health()
	return &report{Health: h, Master: c.master}, err
}

// judgeMaster notes how good the password is that has just opened the vault.
func (c *core) judgeMaster(password string) {
	c.master = strength.Weakness(password, strength.Personals(c.vault.State.Email))
}

// checkLeaks compares a few more passwords with those that were leaked. The page asks
// again until there are none left. The vault stays usable while the answers are awaited.
func (c *core) checkLeaks(ctx context.Context) (*report, error) {
	v := c.vault
	check, err := v.StartLeakCheck(8)
	if err != nil {
		return nil, err
	}
	_, err = away(c, func() (any, error) { return nil, check.Fetch(ctx) })
	v.Learn(check)
	if err != nil {
		return nil, err
	}
	return c.health()
}

func (c *core) sync(ctx context.Context) error {
	v := c.vault
	pull := v.StartSync()
	changes, err := away(c, func() (*client.Changes, error) { return pull.Fetch(ctx) })
	if c.lost = client.IsUnreachable(err); err != nil {
		return err
	}
	if c.vault != v {
		return client.ErrLocked // signed out in the meantime
	}
	if changes.Rebuilt() {
		c.copy.base = false
	}
	v.Apply(changes)
	c.syncedAt, c.copy.fresh = time.Now().UnixMilli(), true
	return nil
}

func main() {
	c := &core{api: client.NewBrowserAPI()}
	bridge.Serve(&c.mu, c.call)
}
