//go:build js && wasm

// Command extension is the browser extension's cryptographic core, built for WebAssembly.
//
// It runs in the extension's background script and is the only place that decrypts the
// vault. The browser stops that script whenever it has nothing to do, so the core can be
// put back to where it was: from the encrypted copy of the vault, which the extension
// keeps on disk, and from the key of an unlocked vault, which it keeps in memory only.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/bridge"
	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/fill"
	"github.com/Efrizal-m/bitwizard/internal/site"
	"github.com/Efrizal-m/bitwizard/internal/totp"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

type core struct {
	mu    sync.Mutex
	vault *client.Vault // nil while signed out
}

// session is an unlocked vault's key, for the time that the background script is stopped.
type session struct {
	Key    []byte `json:"key"`
	Sealed []byte `json:"sealed"`
}

type args struct {
	Server   string             `json:"server"`
	Email    string             `json:"email"`
	Password string             `json:"password"`
	Code     string             `json:"code"`
	Device   string             `json:"device"`
	State    string             `json:"state"`
	Session  *session           `json:"session"`
	URL      string             `json:"url"`
	ID       string             `json:"id"`
	Username string             `json:"username"`
	Name     string             `json:"name"`
	Options  *client.GenOptions `json:"options"`
	Words    int                `json:"words"`
}

type status struct {
	SignedIn bool   `json:"signed_in"`
	Unlocked bool   `json:"unlocked"`
	Server   string `json:"server"`
	Email    string `json:"email"`
}

func (c *core) status() status {
	if c.vault == nil {
		return status{}
	}
	return status{SignedIn: true, Unlocked: c.vault.Unlocked(), Server: c.vault.State.Server, Email: c.vault.State.Email}
}

// restore brings back a vault that was handed out by state and unlocked before.
func (c *core) restore(state string, s *session) error {
	c.vault = nil
	if state == "" {
		return nil
	}
	var st client.State
	if err := json.Unmarshal([]byte(state), &st); err != nil {
		return &bridge.Error{Code: "damaged", Err: err}
	}
	if st.Items == nil {
		st.Items = map[string]api.Item{}
	}
	a, err := client.NewExtensionAPI(st.Server)
	if err != nil {
		return &bridge.Error{Code: "damaged", Err: err}
	}
	c.vault = client.Open(a, &st)
	if s != nil && c.vault.Takeover(s.Key, s.Sealed) != nil {
		c.vault.Lock() // the master password opens it again
	}
	return nil
}

func (c *core) session() (*session, error) {
	key := vaultcrypto.NewVaultKey()
	sealed, err := c.vault.Handover(key)
	return &session{Key: key, Sealed: sealed}, err
}

// sync lets go of the vault while it waits for the server, so that a popup can show what
// is there already.
func (c *core) sync(ctx context.Context) (int, error) {
	v := c.vault
	pull := v.StartSync()
	c.mu.Unlock()
	changes, err := pull.Fetch(ctx)
	c.mu.Lock()
	if err != nil {
		return 0, err
	}
	if c.vault != v {
		return 0, client.ErrLocked // signed out in the meantime
	}
	return v.Apply(changes), nil
}

// errOtherSite keeps a login from pages that it does not belong to.
var errOtherSite = &bridge.Error{Code: "other_site", Err: errors.New("this login is stored for another site")}

// login is what goes into a page. Origin is the only one that may get it.
type login struct {
	Origin   string `json:"origin"`
	Username string `json:"username"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (c *core) login(id, pageURL string) (*login, error) {
	e, err := c.vault.Find(id, false)
	if err != nil {
		return nil, err
	}
	if fill.Fits(e, pageURL) == site.None {
		return nil, errOtherSite
	}
	out := &login{Origin: site.Origin(pageURL), Username: e.Username, Password: e.Password}
	if e.TOTP != "" {
		// A secret that no codes can be made from must not get in the way of the rest.
		if now, err := totp.Now(e.TOTP, time.Now()); err == nil {
			out.Code = now.Code
		}
	}
	return out, nil
}

func (c *core) call(ctx context.Context, method string, a args, _ []byte) (any, error) {
	switch method {
	case "restore":
		err := c.restore(a.State, a.Session)
		return c.status(), err
	case "status":
		return c.status(), nil
	case "signIn":
		conn, err := client.NewExtensionAPI(a.Server)
		if err != nil {
			return nil, err
		}
		v, err := client.Login(ctx, conn, a.Email, a.Password, api.SecondFactor{Code: a.Code}, a.Device)
		if err != nil {
			return nil, err
		}
		c.vault = v
		return c.session()
	case "generate":
		if a.Options == nil {
			return nil, errors.New("missing options")
		}
		return client.GeneratePassword(*a.Options)
	case "passphrase":
		return client.GeneratePassphrase(a.Words)
	}

	// Everything below needs a signed-in vault.
	v := c.vault
	if v == nil {
		return nil, client.ErrLocked
	}
	switch method {
	case "unlock":
		if err := v.Unlock(a.Password); err != nil {
			return nil, err
		}
		return c.session()
	case "lock":
		v.Lock()
		return nil, nil
	case "signOut":
		c.vault = nil
		return nil, v.Logout(ctx)
	case "state":
		raw, err := json.Marshal(v.State)
		return string(raw), err
	case "sync":
		return c.sync(ctx)
	case "get":
		return v.Find(a.ID, false)
	case "login":
		return c.login(a.ID, a.URL)
	case "code":
		e, err := v.Find(a.ID, false)
		if err != nil {
			return nil, err
		}
		return totp.Now(e.TOTP, time.Now())
	case "add":
		d := fill.Draft(a.URL, a.Username, a.Password)
		if name := strings.TrimSpace(a.Name); name != "" {
			d.Name = name
		}
		return v.Add(ctx, d)
	case "setPassword":
		return v.Change(ctx, a.ID, func(d *client.ItemData) { d.Password = a.Password })
	case "addAddress":
		origin := site.Origin(a.URL)
		if origin == "" {
			return nil, errOtherSite
		}
		return v.Change(ctx, a.ID, func(d *client.ItemData) {
			if !slices.Contains(d.URIs, origin) {
				d.URIs = append(d.URIs, origin)
			}
		})
	}

	entries, err := v.Entries(false)
	if errors.Is(err, client.ErrLocked) {
		return nil, err
	}
	// Any other error means some items could not be decrypted; the rest are still useful.
	switch method {
	case "list":
		return fill.List(entries), nil
	case "look":
		return fill.Look(entries, a.URL), nil
	case "judge":
		return fill.Judge(entries, a.URL, a.Username, a.Password), nil
	}
	return nil, fmt.Errorf("unknown method %q", method)
}

func main() {
	c := &core{}
	bridge.Serve(&c.mu, c.call)
}
