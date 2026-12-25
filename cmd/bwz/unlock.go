package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/client"
)

// After `bwz unlock`, the vault key lies in the state directory, encrypted with a random
// key that only the shell knows, in BWZ_SESSION. Neither half is of use without the other,
// and the file goes away when it has not been used for a while.

type unlocked struct {
	ExpiresAt int64  `json:"expires_at"`
	Minutes   int    `json:"minutes"`
	Sealed    []byte `json:"sealed"`
}

func unlockedPath(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "unlocked.json")
}

func (u unlocked) save(path string) error {
	u.ExpiresAt = time.Now().Add(time.Duration(u.Minutes) * time.Minute).UnixMilli()
	raw, err := json.Marshal(u)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// takeover opens the vault with BWZ_SESSION and reports whether that worked.
func takeover(v *client.Vault, statePath string) bool {
	session := os.Getenv("BWZ_SESSION")
	if session == "" {
		return false
	}
	path := unlockedPath(statePath)
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var u unlocked
	key, keyErr := base64.RawURLEncoding.DecodeString(session)
	if json.Unmarshal(raw, &u) != nil || keyErr != nil {
		return false
	}
	if time.Now().UnixMilli() > u.ExpiresAt {
		os.Remove(path)
		fmt.Fprintln(os.Stderr, "bwz: the vault has locked itself; run `bwz unlock` again to avoid being asked every time")
		return false
	}
	if v.Takeover(key, u.Sealed) != nil {
		return false
	}
	u.save(path) // the time starts again with every use
	return true
}

func cmdUnlock(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	minutes := fs.Int("minutes", 15, "lock again after this many minutes without use")
	raw := fs.Bool("raw", false, "print only the session key, for shells without export")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	if *minutes < 1 || *minutes > 24*60 {
		return errors.New("--minutes must be between 1 and 1440")
	}
	st, path, err := loadState()
	if err != nil {
		return err
	}
	pw, err := masterPassword()
	if err != nil {
		return err
	}
	v := client.Open(nil, st)
	if err := v.Unlock(pw); err != nil {
		return err
	}
	key := make([]byte, 32)
	rand.Read(key)
	sealed, err := v.Handover(key)
	if err != nil {
		return err
	}
	if err := (unlocked{Minutes: *minutes, Sealed: sealed}).save(unlockedPath(path)); err != nil {
		return err
	}
	session := base64.RawURLEncoding.EncodeToString(key)
	if *raw {
		fmt.Println(session)
		return nil
	}
	fmt.Printf("export BWZ_SESSION=%s\n", session)
	fmt.Fprintf(os.Stderr, "Unlocked until %d minutes after its last use. To let this shell use it, run: eval \"$(bwz unlock)\"\n", *minutes)
	return nil
}

func cmdLock(ctx context.Context, args []string) error {
	_, path, err := loadState()
	if err != nil {
		return err
	}
	if err := os.Remove(unlockedPath(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("Locked.")
	return nil
}
