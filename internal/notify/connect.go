package notify

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
)

const (
	confirmWithin = 15 * time.Minute
	maxGuesses    = 5
)

// ErrUnknown is returned for a channel that is not connected.
var ErrUnknown = errors.New("notify: no such channel")

// pending is a channel that the owner has yet to confirm.
type pending struct {
	channel api.NotifyChannel
	zone    string
	by      Event
	code    string // comes back from the owner
	url     string
	guesses int
	expires time.Time
	cancel  context.CancelFunc
}

var (
	botToken  = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{20,100}$`)
	topicName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// Google shows an app password in four groups, but only the letters belong to it. The
	// space between them can be one that does not break the line.
	appPassword = regexp.MustCompile(`^\s*([a-z]{4})[ \x{a0}]([a-z]{4})[ \x{a0}]([a-z]{4})[ \x{a0}]([a-z]{4})\s*$`)
	hostName    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// check tidies up the settings of a channel and refuses those that cannot work.
func check(ch *api.NotifyChannel) error {
	for _, s := range []*string{&ch.Token, &ch.Server, &ch.Topic, &ch.Username, &ch.To} {
		*s = strings.TrimSpace(*s)
	}
	bad := func(what string) error { return problem(api.CodeNotifySettings, "%s", what) }
	switch ch.Kind {
	case api.NotifyTelegram:
		if !botToken.MatchString(ch.Token) {
			return problem(api.CodeTelegramToken, "this is not the token of a Telegram bot")
		}
	case api.NotifyNtfy:
		u, err := url.Parse(strings.TrimRight(ch.Server, "/"))
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname()))) {
			return bad("the ntfy server needs an address that starts with https://")
		}
		ch.Server = u.String()
		if !topicName.MatchString(ch.Topic) {
			return bad("the topic can only have letters, digits, underscores and hyphens")
		}
		if len(ch.Token) > 200 || strings.ContainsFunc(ch.Token, func(c rune) bool { return c <= ' ' || c > '~' }) {
			return bad("this is not an access token of ntfy")
		}
	case api.NotifyEmail:
		ch.Password = appPassword.ReplaceAllString(ch.Password, "$1$2$3$4")
		to, err := mail.ParseAddress(ch.To)
		if err != nil || to.Address != ch.To || strings.ContainsFunc(ch.To, func(c rune) bool { return c <= ' ' || c > '~' }) {
			return bad("the address to send to is not an e-mail address")
		}
		if !hostName.MatchString(ch.Server) || ch.Port < 1 || ch.Port > 65535 {
			return bad("the mail server needs a host name and a port")
		}
		if ch.Username == "" || ch.Password == "" || len(ch.Username) > 300 || len(ch.Password) > 300 {
			return bad("the mail server needs a username and a password")
		}
	default:
		return bad("unknown kind of channel")
	}
	return nil
}

// Connect starts connecting a channel. The owner has to confirm it: by opening the bot
// through a link, which the notifier waits for in the background, or with a code that has
// gone out through the channel. That way a channel is only in use if messages arrive.
func (n *Notifier) Connect(ctx context.Context, ch api.NotifyChannel, zone string, by Event) error {
	ch.Name, ch.ChatID = "", 0
	if err := check(&ch); err != nil {
		return err
	}
	if _, err := time.LoadLocation(zone); err != nil {
		zone = ""
	}
	wait, cancel := context.WithTimeout(n.base, confirmWithin)
	p := &pending{channel: ch, zone: zone, by: by, expires: n.Now().Add(confirmWithin), cancel: cancel}
	if err := n.begin(ctx, p); err != nil {
		cancel()
		return err
	}
	n.mu.Lock()
	n.forget() // a new attempt replaces the previous one
	n.pending = p
	n.mu.Unlock()
	if ch.Kind == api.NotifyTelegram {
		go n.awaitOwner(wait, p)
	}
	return nil
}

// begin gives the channel its name and does what the owner has to answer to.
func (n *Notifier) begin(ctx context.Context, p *pending) error {
	ch := &p.channel
	switch ch.Kind {
	case api.NotifyTelegram:
		username, err := n.botName(ctx, ch.Token)
		if err != nil {
			return err
		}
		ch.Name, p.code = "@"+username, secretCode()
		p.url = "https://t.me/" + username + "?start=" + p.code
		return nil
	case api.NotifyNtfy:
		ch.Name = ch.Topic
		if ch.Server != ntfyURL {
			ch.Name += " di " + strings.TrimPrefix(strings.TrimPrefix(ch.Server, "https://"), "http://")
		}
		p.url = ch.Server + "/" + ch.Topic
	case api.NotifyEmail:
		ch.Name = ch.To
	}
	p.code = shortCode()
	return n.send(ctx, *ch, confirmation(p.code))
}

// secretCode is for a link. Telegram takes 64 characters of this alphabet.
func secretCode() string {
	raw := make([]byte, 24)
	rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// shortCode is for typing.
func shortCode() string {
	i, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err) // the system has no random numbers
	}
	return fmt.Sprintf("%06d", i)
}

// awaitOwner waits until the owner has opened the bot, and connects it then.
func (n *Notifier) awaitOwner(ctx context.Context, p *pending) {
	defer p.cancel()
	chat, err := n.awaitStart(ctx, p.channel.Token, p.code)
	n.mu.Lock()
	if n.pending != p {
		n.mu.Unlock()
		return // cancelled or replaced in the meantime
	}
	if err != nil {
		if n.base.Err() == nil {
			n.giveUp(asProblem(err))
			n.Logger.Warn("notify: connecting Telegram failed", "code", n.failed.Code, "err", err)
		}
		n.mu.Unlock()
		return
	}
	p.channel.ChatID = chat
	if err := n.finish(context.WithoutCancel(ctx), p); err != nil {
		n.Logger.Error("notify: connect Telegram", "err", err)
		n.giveUp(asProblem(err))
	}
	n.mu.Unlock()
}

// Confirm connects the pending channel if code is the one that went out through it.
func (n *Notifier) Confirm(ctx context.Context, code string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.expire()
	p := n.pending
	if p == nil || p.channel.Kind == api.NotifyTelegram {
		return problem(api.CodeNotifyExpired, "nothing is waiting for a code")
	}
	code = strings.Join(strings.Fields(code), "")
	if subtle.ConstantTimeCompare([]byte(code), []byte(p.code)) != 1 {
		if p.guesses++; p.guesses >= maxGuesses {
			n.forget()
			return problem(api.CodeNotifyExpired, "too many wrong codes")
		}
		return problem(api.CodeNotifyCode, "this is not the code that was sent")
	}
	return n.finish(ctx, p)
}

// Cancel gives up on the pending channel.
func (n *Notifier) Cancel() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.forget()
}

// forget drops the pending channel and the outcome of the attempt before. The caller holds
// mu.
func (n *Notifier) forget() {
	if n.pending != nil {
		n.pending.cancel()
	}
	n.pending, n.failed = nil, nil
}

// expire gives up on a pending channel that nobody has confirmed in time. The caller holds
// mu.
func (n *Notifier) expire() {
	if n.pending != nil && !n.Now().Before(n.pending.expires) {
		n.giveUp(problem(api.CodeNotifyExpired, "nobody confirmed the channel in time"))
	}
}

// giveUp ends the attempt to connect a channel with a problem. The caller holds mu.
func (n *Notifier) giveUp(p *Problem) {
	n.forget()
	n.failed, n.failedAt = p, n.Now()
}

// finish puts a confirmed channel to use, and tells the owner through the one that it
// replaces, and through all others. The caller holds mu.
func (n *Notifier) finish(ctx context.Context, p *pending) error {
	n.forget()
	p.by.At = n.Now().UnixMilli()
	var old *api.NotifyChannel
	var now api.NotifyConfig
	err := changeConfig(ctx, n.Store, n.Ring, func(cfg *api.NotifyConfig) {
		if ch := find(cfg, p.channel.Kind); ch != nil {
			replaced := *ch
			old = &replaced
		}
		cfg.Channels = append(without(cfg, p.channel.Kind), p.channel)
		if p.zone != "" {
			cfg.Zone = p.zone
		}
		now = *cfg
	})
	if err != nil {
		return err
	}
	err = n.change(ctx, func(rec *record) {
		// What the old channel of this kind could not deliver goes out through the new one.
		delete(rec.Channels, p.channel.Kind)
		if p.channel.Kind == api.NotifyTelegram {
			n.queue(rec, welcome(), []string{p.channel.Kind})
		}
		n.queue(rec, added(p.channel, p.by, zoneOf(&now)), kinds(&now, p.channel.Kind))
	})
	n.audit(ctx, p.by, "notify_connected", p.channel.Kind)
	n.soon()
	if old != nil && (old.Name != p.channel.Name || old.ChatID != p.channel.ChatID) {
		go n.bidFarewell(n.base, *old, p.by, zoneOf(&now))
	}
	return err
}

// without lists the channels of all kinds but one.
func without(cfg *api.NotifyConfig, kind string) []api.NotifyChannel {
	return slices.DeleteFunc(slices.Clone(cfg.Channels), func(ch api.NotifyChannel) bool { return ch.Kind == kind })
}

// bidFarewell tells the owner through a channel that nothing will follow there. If that
// fails there is nothing more to be done.
func (n *Notifier) bidFarewell(ctx context.Context, ch api.NotifyChannel, by Event, zone *time.Location) {
	if err := n.send(ctx, ch, farewell(by, zone)); err != nil {
		n.Logger.Warn("notify: the last message did not go out", "channel", ch.Kind, "code", asProblem(err).Code, "err", err)
	}
}

// Disconnect ends the use of a channel, after what is still waiting for it and a last
// message have gone out.
func (n *Notifier) Disconnect(ctx context.Context, kind string, by Event) error {
	cfg, err := n.config(ctx)
	if err != nil {
		return err
	}
	ch := find(cfg, kind)
	if ch == nil {
		return ErrUnknown
	}
	line := n.lines[kind]
	line.Lock()
	defer line.Unlock()
	by.At = n.Now().UnixMilli()
	n.deliverTo(ctx, *ch)
	n.bidFarewell(ctx, *ch, by, zoneOf(cfg))
	err = changeConfig(ctx, n.Store, n.Ring, func(cfg *api.NotifyConfig) { cfg.Channels = without(cfg, kind) })
	if err != nil {
		return err
	}
	err = n.change(ctx, func(rec *record) {
		delete(rec.Channels, kind)
		rec.drop(kind, rec.LastID)
		n.queue(rec, removed(*ch, by, zoneOf(cfg)), kinds(cfg, kind))
	})
	n.audit(ctx, by, "notify_disconnected", kind)
	n.soon()
	return err
}

// Test sends a message now. Status tells how it went.
func (n *Notifier) Test(ctx context.Context, kind string) error {
	cfg, err := n.config(ctx)
	if err != nil {
		return err
	}
	ch := find(cfg, kind)
	if ch == nil {
		return ErrUnknown
	}
	line := n.lines[kind]
	line.Lock()
	defer line.Unlock()
	err = n.send(ctx, *ch, trial(n.Now().UnixMilli(), zoneOf(cfg)))
	n.note(ctx, kind, 0, err)
	if err == nil {
		n.soon() // what has been waiting can go out now
	}
	return nil
}

func (n *Notifier) audit(ctx context.Context, by Event, typ, detail string) {
	by.Type, by.Detail = typ, detail
	if err := n.Store.AddAudit(ctx, by.AuditEvent); err != nil {
		n.Logger.Error("write audit event", "type", typ, "err", err)
	}
}
