//go:build js && wasm

package main

import (
	"context"
	"encoding/json"
	"errors"
	"syscall/js"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/bridge"
	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/promise"
	"github.com/Efrizal-m/bitwizard/internal/strength"
)

// This file looks after the copy of the vault that the browser keeps for times without a
// server, if the owner wants that on this device. It holds what the server holds, so the
// master password is needed to read it. Nothing is ever changed in the copy alone.
//
// The copy goes when the owner signs out, and when a server that has all of it says that
// this device is no longer signed in. It stays when the server does not have all of it,
// as after a loss of data there: it may be the last copy then.

// about is what can be told about the copy without the master password.
type about struct {
	Email    string `json:"email"`
	UserID   string `json:"user_id"`
	Database string `json:"database"`
	Rev      int64  `json:"rev"` // the latest one in the copy
	Items    int    `json:"items"`
	Size     int    `json:"size"`
	SyncedAt int64  `json:"synced_at"`
	// Missing counts the items in the copy that the server has lost. As long as there are
	// any, the copy is left as it is, and no other one is made.
	Missing int `json:"missing"`
}

// keeper is what the core knows about the stored copy.
type keeper struct {
	about *about
	// base means that the vault started from the stored copy, or was stored there before.
	// Storing it again cannot lose anything then.
	base bool
	// fresh means that the vault has just been synced, and is complete.
	fresh   bool
	unsaved bool
	triedAt int64 // the vault's syncedAt when it was last stored, or should have been
	problem string
	// refused means that this browser does not even say whether there is a copy. Asking
	// again could take long, so it is only done when the owner wants to see.
	refused bool
}

func storage(method string, args ...any) (js.Value, error) {
	return promise.Await(js.Global().Get("offlineCopy").Call(method, args...))
}

// look reads what is known about the stored copy, and whether the owner wants one.
func look() (wanted bool, found *about, err error) {
	res, err := storage("look")
	if err != nil || res.IsNull() {
		return false, nil, err
	}
	if raw := res.Index(0); !raw.IsNull() {
		found = &about{}
		err = json.Unmarshal([]byte(raw.String()), found)
	}
	return true, found, err
}

// load reads the stored copy. It returns nil if there is none, or none that can be read.
func load() (*client.State, error) {
	res, err := storage("load")
	if err != nil || res.IsNull() {
		return nil, err
	}
	st := &client.State{}
	if json.Unmarshal([]byte(res.String()), st) != nil {
		return nil, nil
	}
	if st.Items == nil {
		st.Items = map[string]api.Item{}
	}
	return st, nil
}

func (a *about) store(vault any) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = storage("save", string(raw), vault)
	return err
}

// begin looks for a copy when the worker starts. It becomes the vault, still locked, unless
// the server lacks some of it: then the owner has to ask for it with openCopy.
func (c *core) begin() *copyState {
	wanted, found, err := look()
	if err != nil || found == nil {
		c.copy.refused = err != nil
		return &copyState{Wanted: wanted || err != nil} // not to know is no reason to clean up
	}
	if c.copy.about = found; found.Missing == 0 {
		if st, err := load(); err != nil || st == nil {
			c.copy.about = nil
		} else {
			c.adopt(st)
			c.copy.base, c.copy.triedAt = true, c.syncedAt
		}
	}
	return &copyState{Wanted: true, Copy: c.copy.about}
}

func (c *core) adopt(st *client.State) {
	c.vault, c.syncedAt = client.Open(c.api, st), c.copy.about.SyncedAt
}

var errNoCopy = &bridge.Error{Code: "no_copy", Err: errors.New("there is no copy on this device")}

// openCopy makes the copy the vault, whatever the server says. It cannot be changed.
func (c *core) openCopy() (*about, error) {
	_, found, err := look()
	if err != nil || found == nil {
		return nil, errNoCopy
	}
	st, err := load()
	if err != nil || st == nil {
		return nil, errNoCopy
	}
	c.copy, c.detached = keeper{about: found}, true
	c.adopt(st)
	return found, nil
}

// keep stores the vault if it has changed since it was last stored, and if a copy is
// wanted. It runs after every call.
func (c *core) keep() {
	v, k := c.vault, &c.copy
	fresh := k.fresh
	k.fresh = false
	if v == nil || c.detached || c.syncedAt == 0 || k.refused {
		return
	}
	changed := v.Changed()
	k.unsaved = k.unsaved || changed
	if !changed && c.syncedAt == k.triedAt {
		return
	}
	k.triedAt = c.syncedAt
	wanted, stored, err := look()
	switch {
	case err != nil:
		k.refused = true
	case wanted:
		err = c.save(stored, fresh)
	default:
		// Another tab may turn it on. The next sync asks again, and starts from nothing.
		k.base, k.unsaved = false, false
	}
	k.problem = ""
	if err != nil {
		k.problem = err.Error()
	}
}

func (c *core) save(stored *about, fresh bool) error {
	v, k := c.vault, &c.copy
	next := &about{Email: v.State.Email, UserID: v.State.UserID, Database: v.State.Database, Rev: v.State.Seen(), SyncedAt: c.syncedAt}
	switch {
	case stored == nil:
		k.unsaved = true
	case k.base && stored.UserID == next.UserID:
		if stored.Rev > next.Rev {
			return nil // another tab is ahead, and the next sync brings this one there too
		}
		next.Size = stored.Size
	case !fresh:
		return nil // only a complete vault can tell whether the other one is still needed
	default:
		old, err := load()
		if err != nil {
			return err
		}
		if old != nil {
			if stored.Missing = v.Missing(old); stored.Missing > 0 {
				k.about, k.base, k.unsaved = stored, false, false
				return stored.store(nil)
			}
		}
		k.unsaved = true
	}
	for _, it := range v.State.Items {
		if it.DeletedAt == nil {
			next.Items++
		}
	}
	var vault any // null leaves what is stored
	if k.unsaved {
		raw, err := json.Marshal(v.State)
		if err != nil {
			return err
		}
		vault, next.Size = string(raw), len(raw)
	}
	if err := next.store(vault); err != nil {
		return err
	}
	k.about, k.base, k.unsaved = next, true, false
	return nil
}

// keepWithNewPassword stores the vault after a change of the master password. Rather no
// copy than one that the old password still opens, unless the server has lost some of it.
func (c *core) keepWithNewPassword() {
	if c.keep(); !c.copy.unsaved || c.copy.refused {
		return
	}
	if _, stored, err := look(); err == nil && stored != nil && stored.Missing == 0 {
		c.drop(true)
	}
}

// drop deletes the copy. If one is still wanted, the next call that has a vault makes a
// new one.
func (c *core) drop(stillWanted bool) error {
	method := "remove"
	if stillWanted {
		method = "clear"
	}
	had := c.copy.about != nil
	_, err := storage(method)
	c.copy = keeper{}
	if err != nil && had {
		return &bridge.Error{Code: "storage", Err: err}
	}
	return nil // a browser that stores nothing refuses this as well
}

// copyState is what the page for offline access shows.
type copyState struct {
	Wanted  bool            `json:"wanted"`
	Copy    *about          `json:"copy"`
	Problem string          `json:"problem"`
	Master  strength.Reason `json:"master"`
}

func (c *core) copyState() (*copyState, error) {
	wanted, found, err := look()
	if err != nil {
		return nil, &bridge.Error{Code: "storage", Err: err}
	}
	return &copyState{Wanted: wanted, Copy: found, Problem: c.copy.problem, Master: c.master}, nil
}

// keepCopy makes the first copy on this device.
func (c *core) keepCopy() (*copyState, error) {
	_, err := storage("want")
	if err == nil {
		c.copy = keeper{}
		if c.keep(); c.copy.problem != "" {
			err = errors.New(c.copy.problem)
			c.drop(false)
		}
	}
	if err != nil {
		return nil, &bridge.Error{Code: "storage", Err: err}
	}
	return c.copyState()
}

// standing is where this browser stands with the server.
type standing struct {
	SignedIn    bool   `json:"signed_in"`
	Initialized bool   `json:"initialized"`
	Email       string `json:"email"`
	// Unlocked is false after all if the open vault was that of another account.
	Unlocked bool   `json:"unlocked"`
	Copy     *about `json:"copy"`
}

// patience is how long to wait for a server when there is a copy to show instead.
const patience = 10 * time.Second

// contact asks the server whether this browser is still signed in.
func (c *core) contact(ctx context.Context) (*standing, error) {
	if c.syncedAt != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, patience)
		defer cancel()
	}
	var info api.SessionInfo
	var database string
	var rev int64
	// A copy that has more than the server is not up for deletion, so nobody asks.
	if known := c.copy.about; known != nil && known.Missing == 0 {
		database, rev = known.Database, known.Rev
	}
	status, err := away(c, func() (status api.Status, err error) {
		info, err = c.api.Session(ctx)
		if client.IsCode(err, api.CodeUnauthorized) {
			return c.api.StatusFor(ctx, database, rev)
		}
		return api.Status{Initialized: true}, err
	})
	if c.lost = err != nil; err != nil {
		return nil, err
	}
	out := &standing{SignedIn: info.UserID != "", Initialized: status.Initialized, Email: info.Email}
	c.met = out.SignedIn
	switch {
	case !out.SignedIn && status.Holds:
		c.drop(true) // if this fails, there is another try the next time
		c.vault, c.syncedAt = nil, 0
	case !out.SignedIn:
	case c.vault != nil && c.vault.State.UserID == info.UserID:
		c.vault.Renew(info)
	default:
		c.vault, c.syncedAt, c.copy.base = client.Resume(c.api, info), 0, false
	}
	out.Unlocked, out.Copy = c.vault != nil && c.vault.Unlocked(), c.copy.about
	return out, nil
}

// reach makes sure of the server and the session before a call relies on them. While
// everything is well there is nothing to do.
func (c *core) reach(ctx context.Context) error {
	if c.detached {
		return &bridge.Error{Code: "detached", Err: errors.New("this is only a copy")}
	}
	if c.met && !c.lost {
		return nil
	}
	at, err := c.contact(ctx)
	if err == nil && !at.SignedIn {
		err = &bridge.Error{Code: api.CodeUnauthorized, Err: errors.New("this device is not signed in any more")}
	}
	return err
}
