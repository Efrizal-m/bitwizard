// Package notify tells the owner, outside BitWizard, what happens to the account: sign-ins,
// attempts that fail, changes to its security, and backups that fail. Messages go through a
// Telegram bot of the owner's own, an ntfy topic or a mailbox.
//
// These services can read what they pass on. A message therefore has the name of a device,
// an address and a time, never anything from the vault, and never a link, so that the owner
// can tell a forged one. Messages wait in the database until they have gone out. Neither a
// restart nor an outage loses them.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/store"
)

const (
	metaConfig = "notify"        // the channels with their secrets, encrypted
	metaRecord = "notify_record" // what waits to be sent, and what has been counted

	sendLimit = 20 * time.Second
	keepFor   = 7 * 24 * time.Hour // how long a message waits for its channel to come back
	maxQueue  = 200

	// Wrong passwords and codes are worth a message once there are this many within a day.
	manyWrong   = 5
	wrongWithin = 24 * time.Hour
	// Whoever enters the right password has this long for the two-factor code.
	codeWithin = 10 * time.Minute
	// Both kinds of message come at most this often, however busy an attacker is.
	quiet = time.Hour

	backupPatience = 2 * time.Hour      // before a failing backup is worth a message
	backupReminder = 7 * 24 * time.Hour // and another one
)

// waits are the pauses after a channel has failed. The last one is for all that follow.
var waits = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// Problem is a failure that has a code from package api, so that the owner can be told what
// to do about it.
type Problem struct {
	Code string
	Err  error
	// Wait is how long the service wants to be left alone.
	Wait time.Duration
}

func (p *Problem) Error() string { return p.Err.Error() }
func (p *Problem) Unwrap() error { return p.Err }

func problem(code, format string, args ...any) *Problem {
	return &Problem{Code: code, Err: fmt.Errorf(format, args...)}
}

func asProblem(err error) *Problem {
	var p *Problem
	if errors.As(err, &p) {
		return p
	}
	return &Problem{Code: api.CodeNotifyRefused, Err: err}
}

// Config holds a Notifier's dependencies.
type Config struct {
	Store  *store.Store
	Ring   *keyring.Ring
	Logger *slog.Logger
	Now    func() time.Time
	// Backups tells how the backups are doing. Nil leaves them out.
	Backups func(context.Context) (*api.BackupStatus, error)
	// TelegramURL replaces Telegram's address in tests.
	TelegramURL string
}

// Notifier sends notifications.
type Notifier struct {
	Config
	base context.Context // ends when the server shuts down
	kick chan struct{}
	services
	// lines has one lock per kind of channel, held while something is on its way there.
	lines map[string]*sync.Mutex

	mu       sync.Mutex // guards the fields below
	pending  *pending
	failed   *Problem // how the last attempt to connect ended, if it ended badly
	failedAt time.Time
	// reached is the last message that got through to each kind of channel. It is in the
	// record too, unless the disk is full, and then nothing must be sent again and again.
	reached map[string]int64
}

// New returns a notifier. Work it does in the background ends with ctx.
func New(ctx context.Context, cfg Config) *Notifier {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	n := &Notifier{Config: cfg, base: ctx, kick: make(chan struct{}, 1), lines: map[string]*sync.Mutex{}, reached: map[string]int64{},
		services: services{telegramURL: telegramURL, implicitTLS: 465, pause: pause, http: &http.Client{
			// A redirected message has not been delivered.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}}
	if cfg.TelegramURL != "" {
		n.telegramURL = cfg.TelegramURL
	}
	for kind := range channelNames {
		n.lines[kind] = &sync.Mutex{}
	}
	return n
}

// ---- channels ----

// Load returns the channels that are connected, or nil if there are none.
func Load(ctx context.Context, st *store.Store, ring *keyring.Ring) (*api.NotifyConfig, error) {
	sealed, err := st.GetMeta(ctx, metaConfig)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cfg, err := open(ring, sealed)
	if err != nil || len(cfg.Channels) == 0 {
		return nil, err
	}
	return cfg, nil
}

// Save stores the channels from a backup. It leaves out what this program cannot use,
// because nothing about notifications may stand in the way of recovering a vault.
func Save(ctx context.Context, st *store.Store, ring *keyring.Ring, cfg api.NotifyConfig) error {
	cfg.Channels = slices.DeleteFunc(slices.Clone(cfg.Channels), func(ch api.NotifyChannel) bool {
		return check(&ch) != nil || ch.Name == "" || (ch.Kind == api.NotifyTelegram && ch.ChatID == 0)
	})
	return changeConfig(ctx, st, ring, func(now *api.NotifyConfig) { *now = cfg })
}

func changeConfig(ctx context.Context, st *store.Store, ring *keyring.Ring, change func(*api.NotifyConfig)) error {
	return st.UpdateMeta(ctx, metaConfig, func(sealed []byte) ([]byte, error) {
		cfg, err := open(ring, sealed)
		if err != nil {
			return nil, err
		}
		change(cfg)
		raw, err := json.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		return ring.Seal(keyring.Notify, raw)
	})
}

func open(ring *keyring.Ring, sealed []byte) (*api.NotifyConfig, error) {
	cfg := &api.NotifyConfig{}
	if sealed == nil {
		return cfg, nil
	}
	raw, err := ring.Open(keyring.Notify, sealed)
	if err != nil {
		return nil, err
	}
	return cfg, json.Unmarshal(raw, cfg)
}

// config is Load for what follows. Without a channel it returns nil.
func (n *Notifier) config(ctx context.Context) (*api.NotifyConfig, error) {
	return Load(ctx, n.Store, n.Ring)
}

// channel returns one of the channels, or ErrUnknown, together with all of them.
func (n *Notifier) channel(ctx context.Context, kind string) (*api.NotifyConfig, *api.NotifyChannel, error) {
	cfg, err := n.config(ctx)
	if err != nil {
		return nil, nil, err
	}
	ch := find(cfg, kind)
	if ch == nil {
		return nil, nil, ErrUnknown
	}
	return cfg, ch, nil
}

func zoneOf(cfg *api.NotifyConfig) *time.Location {
	if cfg != nil && cfg.Zone != "" {
		if loc, err := time.LoadLocation(cfg.Zone); err == nil {
			return loc
		}
	}
	return time.Local
}

func find(cfg *api.NotifyConfig, kind string) *api.NotifyChannel {
	if cfg == nil {
		return nil
	}
	i := slices.IndexFunc(cfg.Channels, func(ch api.NotifyChannel) bool { return ch.Kind == kind })
	if i < 0 {
		return nil
	}
	return &cfg.Channels[i]
}

// kinds lists the connected kinds of channel, except one.
func kinds(cfg *api.NotifyConfig, except string) []string {
	var out []string
	for _, ch := range cfg.Channels {
		if ch.Kind != except {
			out = append(out, ch.Kind)
		}
	}
	return out
}

// ---- memory ----

// record is what the notifier remembers between runs. It holds nothing that is not in the
// audit log as well, so it is not encrypted.
type record struct {
	LastID   int64                `json:"last_id"`
	Queue    []queued             `json:"queue,omitempty"`
	Channels map[string]*delivery `json:"channels,omitempty"`

	Wrong      tally `json:"wrong"`      // wrong passwords and codes
	Unfinished tally `json:"unfinished"` // the right password, but no code after it

	BackupSince  int64 `json:"backup_since,omitempty"` // when backups began to fail
	BackupToldAt int64 `json:"backup_told_at,omitempty"`
}

// queued is a message on its way.
type queued struct {
	ID      int64    `json:"id"`
	At      int64    `json:"at"`
	To      []string `json:"to"` // the kinds of channel that it has not reached yet
	Message message  `json:"message"`
}

// delivery is how things stand with one kind of channel.
type delivery struct {
	LastAt  int64  `json:"last_at,omitempty"`
	Problem string `json:"problem,omitempty"`
	Message string `json:"message,omitempty"`
	Since   int64  `json:"since,omitempty"`
	Tries   int    `json:"tries,omitempty"`
	TriedAt int64  `json:"tried_at,omitempty"`
	Wait    int64  `json:"wait,omitempty"` // before the next try, in milliseconds
}

// tally collects attempts that the owner is told about together.
type tally struct {
	Attempts []attempt `json:"attempts,omitempty"`
	ToldAt   int64     `json:"told_at,omitempty"`
}

type attempt struct {
	At int64  `json:"at"`
	IP string `json:"ip"`
}

func (n *Notifier) recall(ctx context.Context) (*record, error) {
	raw, err := n.Store.GetMeta(ctx, metaRecord)
	if errors.Is(err, store.ErrNotFound) {
		return &record{}, nil
	}
	if err != nil {
		return nil, err
	}
	rec := &record{}
	return rec, json.Unmarshal(raw, rec)
}

func (n *Notifier) change(ctx context.Context, change func(*record)) error {
	return n.Store.UpdateMeta(ctx, metaRecord, func(raw []byte) ([]byte, error) {
		rec := &record{}
		if raw != nil {
			if err := json.Unmarshal(raw, rec); err != nil {
				return nil, err
			}
		}
		change(rec)
		return json.Marshal(rec)
	})
}

// age is the time since a moment. It is negative if the clock was set back since then.
func (n *Notifier) age(at int64) time.Duration { return n.Now().Sub(time.UnixMilli(at)) }

// passed tells whether a pause is over. If the clock was set back since it began, it is, so
// that nothing waits for the clock to catch up.
func (n *Notifier) passed(since int64, pause time.Duration) bool {
	age := n.age(since)
	return age < 0 || age >= pause
}

func (n *Notifier) queue(rec *record, m message, to []string) {
	if len(to) == 0 || len(rec.Queue) >= maxQueue {
		return
	}
	rec.LastID++
	rec.Queue = append(rec.Queue, queued{ID: rec.LastID, At: n.Now().UnixMilli(), To: to, Message: m})
}

// ---- events ----

// Tell notes an event of the account. If it is worth a message, one goes out soon.
func (n *Notifier) Tell(ctx context.Context, e Event) {
	cfg, err := n.config(ctx)
	if err == nil && cfg != nil {
		err = n.change(ctx, func(rec *record) {
			switch e.Type {
			case "login_failed", "two_factor_failed", "confirmation_failed":
				rec.Wrong.add(e)
			case "login_success":
				// Whoever has just come in from there was the one who started before.
				rec.Unfinished.Attempts = slices.DeleteFunc(rec.Unfinished.Attempts, func(a attempt) bool { return a.IP == e.IP })
			}
			if m := compose(e, zoneOf(cfg)); m != nil {
				n.queue(rec, *m, kinds(cfg, ""))
			}
			n.sum(rec, cfg)
		})
		n.soon()
	}
	if err != nil {
		n.Logger.Error("notify: note an event", "type", e.Type, "err", err)
	}
}

// PasswordAccepted notes that somebody has given the right master password and still owes
// the two-factor code. The owner hears of it if none follows: they have all the more reason
// to change a password that a stranger knows.
func (n *Notifier) PasswordAccepted(ctx context.Context, e Event) {
	cfg, err := n.config(ctx)
	if err == nil && cfg != nil {
		err = n.change(ctx, func(rec *record) {
			if !slices.ContainsFunc(rec.Unfinished.Attempts, func(a attempt) bool { return a.IP == e.IP }) {
				rec.Unfinished.add(e)
			}
		})
	}
	if err != nil {
		n.Logger.Error("notify: note a sign-in without a code", "err", err)
	}
}

func (t *tally) add(e Event) {
	const limit = 500
	if len(t.Attempts) >= limit {
		t.Attempts = t.Attempts[1:]
	}
	t.Attempts = append(t.Attempts, attempt{At: e.At, IP: e.IP})
}

// sum turns what has been collected into messages once it amounts to something.
func (n *Notifier) sum(rec *record, cfg *api.NotifyConfig) {
	zone, to := zoneOf(cfg), kinds(cfg, "")
	wrong := &rec.Wrong
	wrong.Attempts = slices.DeleteFunc(wrong.Attempts, func(a attempt) bool { return n.age(a.At) > wrongWithin })
	if len(wrong.Attempts) >= manyWrong && n.passed(wrong.ToldAt, quiet) {
		n.queue(rec, wrongGuesses(wrong.Attempts, zone), to)
		*wrong = tally{ToldAt: n.Now().UnixMilli()}
	}

	half, late := &rec.Unfinished, 0
	for late < len(half.Attempts) && n.passed(half.Attempts[late].At, codeWithin) {
		late++
	}
	if late > 0 && n.passed(half.ToldAt, quiet) {
		n.queue(rec, passwordKnown(half.Attempts[:late], zone), to)
		*half = tally{Attempts: half.Attempts[late:], ToldAt: n.Now().UnixMilli()}
	}
}

// watch looks after backups that keep failing.
func (n *Notifier) watch(rec *record, cfg *api.NotifyConfig, backups *api.BackupStatus) {
	zone, to := zoneOf(cfg), kinds(cfg, "")
	switch {
	case backups.Problem == "":
		if rec.BackupToldAt != 0 {
			n.queue(rec, backupWorks(backups.LastAt, zone), to)
		}
		rec.BackupSince, rec.BackupToldAt = 0, 0
	case rec.BackupSince == 0:
		rec.BackupSince = n.Now().UnixMilli()
		if backups.ProblemSince != 0 {
			rec.BackupSince = backups.ProblemSince
		}
	}
	if rec.BackupSince != 0 && n.passed(rec.BackupSince, backupPatience) && n.passed(rec.BackupToldAt, backupReminder) {
		n.queue(rec, backupFails(backups.Problem, rec.BackupSince, backups.LastAt, zone), to)
		rec.BackupToldAt = n.Now().UnixMilli()
	}
}

// ---- schedule ----

// Loop sends messages as they come up until ctx ends.
func (n *Notifier) Loop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		n.Run(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-n.kick:
		}
	}
}

// soon wakes the loop.
func (n *Notifier) soon() {
	select {
	case n.kick <- struct{}{}:
	default: // it has been told already
	}
}

// Run looks for what only time brings about, and sends what is waiting.
func (n *Notifier) Run(ctx context.Context) {
	if err := n.check(ctx); err != nil && ctx.Err() == nil {
		n.Logger.Error("notify: look for news", "err", err)
	}
	n.deliver(ctx)
}

func (n *Notifier) check(ctx context.Context) error {
	cfg, err := n.config(ctx)
	if err != nil || cfg == nil {
		return err
	}
	var backups *api.BackupStatus
	if n.Backups != nil {
		backups, err = n.Backups(ctx)
	}
	return errors.Join(err, n.change(ctx, func(rec *record) {
		rec.Queue = slices.DeleteFunc(rec.Queue, func(q queued) bool { return n.age(q.At) > keepFor })
		n.sum(rec, cfg)
		if backups != nil {
			n.watch(rec, cfg, backups)
		}
	}))
}

// ---- delivery ----

// deliver sends what is waiting, to all channels at the same time, so that one that does
// not answer cannot keep the others waiting.
func (n *Notifier) deliver(ctx context.Context) {
	cfg, err := n.config(ctx)
	if err != nil && ctx.Err() == nil {
		n.Logger.Error("notify: read the channels", "err", err)
	}
	if cfg == nil {
		return
	}
	var wg sync.WaitGroup
	for _, kind := range kinds(cfg, "") {
		wg.Go(func() {
			n.lines[kind].Lock()
			defer n.lines[kind].Unlock()
			n.deliverTo(ctx, kind)
		})
	}
	wg.Wait()
}

// deliverTo sends what is waiting for one kind of channel, oldest first, until nothing is
// left or the channel fails. The caller holds its line.
func (n *Notifier) deliverTo(ctx context.Context, kind string) {
	for ctx.Err() == nil {
		_, ch, err := n.channel(ctx, kind)
		if errors.Is(err, ErrUnknown) {
			return // disconnected in the meantime
		}
		var rec *record
		if err == nil {
			rec, err = n.recall(ctx)
		}
		if err != nil {
			n.Logger.Error("notify: read what is waiting", "err", err)
			return
		}
		next := n.next(rec, kind)
		if next == nil {
			return
		}
		err = n.send(ctx, *ch, next.Message)
		if err != nil && ctx.Err() != nil {
			return // shutting down is not a failure of the channel
		}
		if _, now, _ := n.channel(context.WithoutCancel(ctx), kind); now == nil || *now != *ch {
			continue // it was replaced while this was under way, so this is for the new one
		}
		if !n.note(ctx, kind, next.ID, err) || err != nil {
			return
		}
	}
}

// next picks the oldest message for a kind of channel, unless that is resting.
func (n *Notifier) next(rec *record, kind string) *queued {
	if d := rec.Channels[kind]; d != nil && d.Tries > 0 && !n.passed(d.TriedAt, time.Duration(d.Wait)*time.Millisecond) {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, q := range rec.Queue {
		if slices.Contains(q.To, kind) && q.ID > n.reached[kind] {
			return &rec.Queue[i]
		}
	}
	return nil
}

// note records how it went with a message, or with a trial if the ID is 0. It reports
// whether that could be stored.
func (n *Notifier) note(ctx context.Context, kind string, id int64, failure error) bool {
	if failure == nil && id != 0 {
		n.mu.Lock()
		n.reached[kind] = id
		n.mu.Unlock()
	}
	now := n.Now().UnixMilli()
	err := n.change(context.WithoutCancel(ctx), func(rec *record) {
		if rec.Channels == nil {
			rec.Channels = map[string]*delivery{}
		}
		d := rec.Channels[kind]
		if d == nil {
			d = &delivery{}
			rec.Channels[kind] = d
		}
		if failure == nil {
			*d = delivery{LastAt: now}
			rec.drop(kind, id)
			return
		}
		p := asProblem(failure)
		if d.Problem == "" {
			d.Since = now
		}
		d.Problem, d.Message, d.TriedAt = p.Code, p.Error(), now
		d.Wait = max(waits[min(d.Tries, len(waits)-1)], p.Wait).Milliseconds()
		d.Tries++
	})
	if failure != nil {
		n.Logger.Warn("notify: a message did not go out", "channel", kind, "code", asProblem(failure).Code, "err", failure)
	}
	if err != nil {
		n.Logger.Error("notify: store how it went", "err", err)
	}
	return err == nil
}

// drop takes the messages up to an ID off the queue of one kind of channel.
func (rec *record) drop(kind string, id int64) {
	for i, q := range rec.Queue {
		if q.ID <= id {
			rec.Queue[i].To = slices.DeleteFunc(q.To, func(k string) bool { return k == kind })
		}
	}
	rec.Queue = slices.DeleteFunc(rec.Queue, func(q queued) bool { return len(q.To) == 0 })
}

// send passes one message to a service and waits for its answer.
func (n *Notifier) send(ctx context.Context, ch api.NotifyChannel, m message) error {
	ctx, cancel := context.WithTimeout(ctx, sendLimit)
	defer cancel()
	switch ch.Kind {
	case api.NotifyTelegram:
		return n.sendTelegram(ctx, ch, m)
	case api.NotifyNtfy:
		return n.sendNtfy(ctx, ch, m)
	case api.NotifyEmail:
		return n.sendEmail(ctx, ch, m)
	}
	return problem(api.CodeNotifySettings, "unknown kind of channel %q", ch.Kind)
}

// Status describes the channels.
func (n *Notifier) Status(ctx context.Context) (*api.NotifyStatus, error) {
	cfg, err := n.config(ctx)
	if err != nil {
		return nil, err
	}
	rec, err := n.recall(ctx)
	if err != nil {
		return nil, err
	}
	out := &api.NotifyStatus{Channels: []api.NotifyState{}}
	if cfg != nil {
		for _, ch := range cfg.Channels {
			s := api.NotifyState{Kind: ch.Kind, Name: shownName(ch)}
			if d := rec.Channels[ch.Kind]; d != nil {
				s.LastAt, s.Problem, s.ProblemSince, s.ProblemMessage = d.LastAt, d.Problem, d.Since, d.Message
			}
			for _, q := range rec.Queue {
				if slices.Contains(q.To, ch.Kind) {
					s.Waiting++
				}
			}
			out.Channels = append(out.Channels, s)
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.expire()
	if p := n.pending; p != nil {
		out.Pending = &api.NotifyPending{Kind: p.channel.Kind, Name: p.channel.Name, URL: p.url, ExpiresAt: p.expires.UnixMilli()}
	}
	if n.failed != nil && n.Now().Sub(n.failedAt) < confirmWithin { // later it is no news
		out.Problem, out.ProblemMessage = n.failed.Code, n.failed.Error()
	}
	return out, nil
}
