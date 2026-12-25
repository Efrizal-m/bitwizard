// Package backup makes the server's own backups: one encrypted file a day, renewed within
// the hour when something changes, kept on the server and, once connected, in the
// owner's Google Drive.
//
// A backup is encrypted with a key that a client derived from the master password and
// handed to the server. The server needs that key to write backups unattended; the owner
// needs only the master password to read them, and has no extra key to lose.
package backup

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

const (
	every       = 24 * time.Hour // without changes
	afterChange = time.Hour      // with changes
	retryAfter  = time.Hour      // after a failure

	keepLocal      = 7                   // files on the server
	keepRemote     = 30 * 24 * time.Hour // age of files in Google Drive
	keepRemoteLast = 7                   // of which the newest stay, whatever their age

	runTimeout = 5 * time.Minute

	metaRecord = "backup_record"
	metaDrive  = "drive"
)

// One file per day. Its name sorts by date and says in UTC which day it is from.
const nameLayout = "bitwizard-2006-01-02.bitwizard"

var namePattern = regexp.MustCompile(`^bitwizard-(\d{4}-\d{2}-\d{2})\.bitwizard$`)

// ErrNone is returned when there is no backup yet.
var ErrNone = errors.New("backup: none yet")

// Config holds a Runner's dependencies.
type Config struct {
	Store   *store.Store
	Ring    *keyring.Ring
	Dir     string // where the encrypted files go
	Logger  *slog.Logger
	Version string
	Now     func() time.Time
	// GoogleURL replaces Google's addresses in tests.
	GoogleURL string
}

// Runner makes backups on a schedule and on request.
type Runner struct {
	Config
	base  context.Context // ends when the server shuts down
	drive *drive
	kick  chan struct{}

	running sync.Mutex // held while a backup is being made

	mu      sync.Mutex // guards the fields below
	pending *api.DriveCode
	cancel  context.CancelFunc // gives up waiting for the pending code
	refused *Problem           // how the last attempt to connect ended
}

// New returns a runner. Work it does in the background ends with ctx.
func New(ctx context.Context, cfg Config) *Runner {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Runner{Config: cfg, base: ctx, drive: newDrive(cfg.GoogleURL), kick: make(chan struct{}, 1)}
}

// record is what the runner remembers between runs.
type record struct {
	LastAt  int64 `json:"last_at"`  // when the newest file was made
	Size    int64 `json:"size"`     // its size
	DriveAt int64 `json:"drive_at"` // when one last reached Google Drive

	DoneAt    int64 `json:"done_at"` // when everything last worked, and what was covered then
	Rev       int64 `json:"rev"`
	UpdatedAt int64 `json:"updated_at"`

	TriedAt int64  `json:"tried_at"`
	Problem string `json:"problem,omitempty"`
	Message string `json:"message,omitempty"`
	Since   int64  `json:"since,omitempty"`
}

func (r *Runner) load(ctx context.Context) (record, error) {
	var rec record
	raw, err := r.Store.GetMeta(ctx, metaRecord)
	if errors.Is(err, store.ErrNotFound) {
		return rec, nil
	}
	if err != nil {
		return rec, err
	}
	return rec, json.Unmarshal(raw, &rec)
}

func (r *Runner) save(ctx context.Context, rec record) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return r.Store.SetMeta(ctx, metaRecord, raw)
}

// ---- schedule ----

// Loop makes backups as they fall due until ctx ends.
func (r *Runner) Loop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		r.RunIfDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.kick:
			r.Run(ctx)
		}
	}
}

// Soon asks the loop for a backup without waiting for the schedule.
func (r *Runner) Soon() {
	select {
	case r.kick <- struct{}{}:
	default: // one is already on its way
	}
}

// RunIfDue makes a backup if the schedule calls for one.
func (r *Runner) RunIfDue(ctx context.Context) {
	due, err := r.due(ctx)
	if err != nil {
		r.Logger.Error("backup: read the schedule", "err", err)
	}
	if due {
		r.Run(ctx)
	}
}

func (r *Runner) due(ctx context.Context) (bool, error) {
	user, err := r.Store.FirstUser(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil || user.BackupKey == nil {
		return false, err
	}
	rec, err := r.load(ctx)
	if err != nil {
		return false, err
	}
	since := func(at int64) time.Duration {
		d := r.Now().Sub(time.UnixMilli(at))
		if d < 0 { // the clock was set back; do not wait for it to catch up
			return every
		}
		return d
	}
	if rec.Problem != "" {
		return since(rec.TriedAt) >= retryAfter, nil
	}
	changed := rec.Rev != user.Rev || rec.UpdatedAt != user.UpdatedAt
	return since(rec.DoneAt) >= every || (changed && since(rec.DoneAt) >= afterChange), nil
}

// ---- making a backup ----

// Run makes a backup now and records how it went.
func (r *Runner) Run(ctx context.Context) error {
	r.running.Lock()
	defer r.running.Unlock()
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	rec, err := r.load(ctx)
	if err != nil {
		r.Logger.Error("backup: read the last record", "err", err)
	}
	rec.TriedAt = r.Now().UnixMilli()
	err = r.run(ctx, &rec)
	if ctx.Err() != nil && r.base.Err() != nil {
		return err // shutting down is not a failure to report
	}
	if err == nil {
		rec.Problem, rec.Message, rec.Since = "", "", 0
		r.Logger.Info("backup made", "bytes", rec.Size, "in_google_drive", rec.DriveAt == rec.LastAt)
	} else {
		p := asProblem(err)
		if rec.Problem == "" {
			rec.Since = rec.TriedAt
		}
		rec.Problem, rec.Message = p.Code, p.Error()
		r.Logger.Error("backup failed", "code", p.Code, "err", err)
	}
	if saveErr := r.save(context.WithoutCancel(ctx), rec); saveErr != nil {
		r.Logger.Error("backup: save the record", "err", saveErr)
	}
	return err
}

func asProblem(err error) *Problem {
	var p *Problem
	if errors.As(err, &p) {
		return p
	}
	return &Problem{Code: api.CodeBackupFailed, Err: err}
}

func (r *Runner) run(ctx context.Context, rec *record) error {
	snap, err := r.Store.Snapshot(ctx)
	if err != nil {
		return err
	}
	if snap.User.BackupKey == nil {
		return problem(api.CodeBackupNoKey, "no client has supplied the key for backups yet")
	}
	conn, err := r.connection(ctx)
	if err != nil {
		return err
	}
	now := r.Now()
	file, err := r.seal(ctx, snap, conn, now)
	if err != nil {
		return err
	}
	name := now.UTC().Format(nameLayout)
	if err := r.writeFile(name, file); err != nil {
		return err
	}
	rec.LastAt, rec.Size = now.UnixMilli(), int64(len(file))
	if err := r.pruneLocal(); err != nil {
		r.Logger.Warn("backup: remove old files", "err", err)
	}
	if conn != nil {
		if err := r.store(ctx, conn, name, file, now); err != nil {
			return err
		}
		rec.DriveAt = now.UnixMilli()
	}
	rec.DoneAt, rec.Rev, rec.UpdatedAt = now.UnixMilli(), snap.User.Rev, snap.User.UpdatedAt
	return nil
}

// seal turns a snapshot into an encrypted file.
func (r *Runner) seal(ctx context.Context, snap *store.Snapshot, conn *api.DriveConnection, now time.Time) ([]byte, error) {
	key, err := r.Ring.Open(keyring.BackupKey(snap.User.ID), snap.User.BackupKey)
	if err != nil {
		return nil, err
	}
	out, err := r.export(ctx, snap, conn, now)
	if err != nil {
		return nil, err
	}
	doc, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return vaultcrypto.SealFile(key, vaultcrypto.FileHeader{
		Format: vaultcrypto.FileBackup, CreatedAt: now.UnixMilli(), KDF: snap.User.KDF,
	}, doc)
}

func (r *Runner) writeFile(name string, data []byte) error {
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(r.Dir, ".new-*") // readable by this user only
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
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
	return os.Rename(tmp.Name(), filepath.Join(r.Dir, name))
}

// localFiles lists the backups on this server, newest first.
func (r *Runner) localFiles() ([]string, error) {
	entries, err := os.ReadDir(r.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && namePattern.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	slices.Reverse(names)
	return names, nil
}

func (r *Runner) pruneLocal() error {
	names, err := r.localFiles()
	if err != nil || len(names) <= keepLocal {
		return err
	}
	var failures []error
	for _, name := range names[keepLocal:] {
		failures = append(failures, os.Remove(filepath.Join(r.Dir, name)))
	}
	return errors.Join(failures...)
}

// Latest returns the newest backup on this server.
func (r *Runner) Latest() (*api.BackupFile, error) {
	names, err := r.localFiles()
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, ErrNone
	}
	data, err := os.ReadFile(filepath.Join(r.Dir, names[0]))
	return &api.BackupFile{Name: names[0], Content: string(data)}, err
}

// Status describes the backups.
func (r *Runner) Status(ctx context.Context) (*api.BackupStatus, error) {
	rec, err := r.load(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := r.connection(ctx)
	if err != nil {
		return nil, err
	}
	out := &api.BackupStatus{
		LastAt: rec.LastAt, Size: rec.Size, Problem: rec.Problem, ProblemMessage: rec.Message, ProblemSince: rec.Since,
	}
	user, err := r.Store.FirstUser(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if user != nil && user.BackupKey == nil {
		out.Problem = api.CodeBackupNoKey
	}
	if conn != nil {
		out.Drive = api.DriveStatus{Connected: true, Account: conn.Account, LastAt: rec.DriveAt}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out.Drive.Pending = r.pending
	if r.refused != nil {
		out.Drive.Problem, out.Drive.ProblemMessage = r.refused.Code, r.refused.Error()
	}
	return out, nil
}

// ---- Google Drive ----

// store puts a backup into Google Drive and clears out old ones.
func (r *Runner) store(ctx context.Context, conn *api.DriveConnection, name string, data []byte, now time.Time) error {
	token, err := r.drive.accessToken(ctx, conn)
	if err != nil {
		return err
	}
	folder, err := r.drive.folder(ctx, token, conn.FolderID)
	if err != nil {
		return err
	}
	if folder != conn.FolderID || conn.Account == "" {
		conn.FolderID = folder
		if account, err := r.drive.account(ctx, token); err == nil {
			conn.Account = account
		}
		if err := r.saveConnection(ctx, conn); err != nil {
			return err
		}
	}
	files, err := r.drive.listFolder(ctx, token, folder)
	if err != nil {
		return err
	}
	if err := r.drive.upload(ctx, token, folder, files, name, data); err != nil {
		return err
	}
	for _, f := range outdated(files, now) {
		if err := r.drive.trash(ctx, token, f.ID); err != nil {
			r.Logger.Warn("backup: remove an old file from Google Drive", "file", f.Name, "err", err)
		}
	}
	return nil
}

// outdated picks the backups that are older than the retention period, but never one of
// the newest few. If backups stop for a while, the last good ones stay.
func outdated(files []driveFile, now time.Time) []driveFile {
	files = slices.DeleteFunc(slices.Clone(files), func(f driveFile) bool { return !namePattern.MatchString(f.Name) })
	slices.SortFunc(files, func(a, b driveFile) int {
		if a.Name > b.Name {
			return -1
		}
		return 1
	})
	if len(files) <= keepRemoteLast {
		return nil
	}
	limit := now.UTC().Add(-keepRemote).Format(nameLayout)
	return slices.DeleteFunc(files[keepRemoteLast:], func(f driveFile) bool { return f.Name >= limit })
}

// connection returns the stored connection to Google Drive, or nil.
func (r *Runner) connection(ctx context.Context) (*api.DriveConnection, error) {
	sealed, err := r.Store.GetMeta(ctx, metaDrive)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := r.Ring.Open(keyring.Drive, sealed)
	if err != nil {
		return nil, err
	}
	var conn api.DriveConnection
	return &conn, json.Unmarshal(raw, &conn)
}

func (r *Runner) saveConnection(ctx context.Context, conn *api.DriveConnection) error {
	raw, err := json.Marshal(conn)
	if err != nil {
		return err
	}
	sealed, err := r.Ring.Seal(keyring.Drive, raw)
	if err != nil {
		return err
	}
	return r.Store.SetMeta(ctx, metaDrive, sealed)
}

// ConnectDrive asks Google for access and returns the code that the user has to enter
// there. It waits for the user in the background; Status tells how it went.
func (r *Runner) ConnectDrive(ctx context.Context, clientID, clientSecret string) (*api.DriveCode, error) {
	code, err := r.drive.requestAccess(ctx, clientID)
	if err != nil {
		return nil, err
	}
	wait, cancel := context.WithCancel(r.base)
	pending := &api.DriveCode{
		UserCode: code.UserCode, URL: code.URL, ExpiresAt: r.Now().Add(time.Duration(code.ExpiresIn) * time.Second).UnixMilli(),
	}
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel() // a new attempt replaces the previous one
	}
	r.pending, r.cancel, r.refused = pending, cancel, nil
	r.mu.Unlock()

	go func() {
		defer cancel()
		conn := &api.DriveConnection{ClientID: clientID, ClientSecret: clientSecret}
		token, err := r.drive.awaitAccess(wait, conn, code)
		if err == nil {
			// Only for display. If this fails, the backup below will say what is wrong.
			conn.Account, _ = r.drive.account(wait, token)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.pending != pending {
			return // replaced in the meantime
		}
		if err == nil {
			err = r.saveConnection(wait, conn)
		}
		r.pending = nil
		if err != nil {
			r.refused = asProblem(err)
			r.Logger.Warn("connecting Google Drive failed", "code", r.refused.Code, "err", err)
			return
		}
		r.Logger.Info("connected Google Drive")
		r.Soon()
	}()
	return pending, nil
}

// DisconnectDrive forgets the connection and withdraws the access at Google. The files
// that are already there stay.
func (r *Runner) DisconnectDrive(ctx context.Context) error {
	r.running.Lock() // let a backup that is under way finish first
	defer r.running.Unlock()
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel()
	}
	r.pending, r.cancel, r.refused = nil, nil, nil
	r.mu.Unlock()

	conn, err := r.connection(ctx)
	if err == nil && conn != nil {
		if err := r.drive.revoke(ctx, conn); err != nil {
			r.Logger.Warn("withdraw access to Google Drive", "err", err)
		}
	}
	if err := r.Store.DeleteMeta(ctx, metaDrive); err != nil {
		return err
	}
	// A problem with Google Drive is not one any more.
	rec, err := r.load(ctx)
	if err != nil {
		return err
	}
	rec.Problem, rec.Message, rec.Since, rec.DriveAt = "", "", 0, 0
	return r.save(ctx, rec)
}
