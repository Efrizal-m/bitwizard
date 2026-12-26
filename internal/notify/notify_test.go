package notify

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/store"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

const topic = "bitwizard-k3v9x2m7q8w4"

// The times in messages must not depend on where the server is.
func init() { time.Local = time.UTC }

type bench struct {
	*Notifier
	t       *testing.T
	dir     string
	log     *bytes.Buffer
	now     time.Time
	backups api.BackupStatus
}

// newBench returns a notifier on an empty database, with a clock that stands still.
func newBench(t *testing.T, telegram *fakeTelegram) *bench {
	t.Helper()
	b := &bench{t: t, dir: t.TempDir(), log: &bytes.Buffer{}, now: time.Date(2027, 1, 31, 15, 38, 0, 0, time.UTC)}
	b.start(telegram, keyring.New(vaultcrypto.NewVaultKey()))
	return b
}

// start puts a new notifier on the same database, as a restart of the server does.
func (b *bench) start(telegram *fakeTelegram, ring *keyring.Ring) {
	b.t.Helper()
	st, err := store.Open(filepath.Join(b.dir, "bitwizard.db"))
	if err != nil {
		b.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.t.Cleanup(func() { cancel(); st.Close() })
	cfg := Config{
		Store: st, Ring: ring, Logger: slog.New(slog.NewTextHandler(b.log, nil)), Now: func() time.Time { return b.now },
		Backups: func(context.Context) (*api.BackupStatus, error) { s := b.backups; return &s, nil },
	}
	if telegram != nil {
		cfg.TelegramURL = telegram.URL
	}
	b.Notifier = New(ctx, cfg)
	b.pause = func(ctx context.Context, _ time.Duration) error { return pause(ctx, time.Millisecond) }
}

func (b *bench) must(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) wantCode(err error, code string) {
	b.t.Helper()
	var p *Problem
	if !errors.As(err, &p) || p.Code != code {
		b.t.Errorf("error = %v, want %s", err, code)
	}
}

func (b *bench) status() *api.NotifyStatus {
	b.t.Helper()
	s, err := b.Status(b.t.Context())
	b.must(err)
	return s
}

func (b *bench) by() Event {
	return Event{AuditEvent: store.AuditEvent{UserID: "u", At: b.now.UnixMilli(), IP: "100.64.1.2", UserAgent: "test"}, Device: "Firefox di Windows"}
}

func (b *bench) event(typ, detail string) Event {
	e := b.by()
	e.Type, e.Detail = typ, detail
	return e
}

// turn does what the loop does every minute.
func (b *bench) turn() { b.Run(b.t.Context()) }

func (b *bench) later(d time.Duration) *bench {
	b.now = b.now.Add(d)
	b.turn()
	return b
}

var digits = regexp.MustCompile(`\d{6}`)

func (b *bench) connectNtfy(f *fakeNtfy) {
	b.t.Helper()
	b.must(b.Connect(b.t.Context(), api.NotifyChannel{Kind: api.NotifyNtfy, Server: f.URL + "/", Topic: topic}, "Asia/Jakarta", b.by()))
	sent := f.messages()
	b.must(b.Confirm(b.t.Context(), digits.FindString(sent[len(sent)-1].Title)))
	f.mu.Lock()
	f.sent = nil
	f.mu.Unlock()
}

func (b *bench) connectTelegram(f *fakeTelegram) {
	b.t.Helper()
	b.must(b.Connect(b.t.Context(), api.NotifyChannel{Kind: api.NotifyTelegram, Token: botTokenForTests}, "Asia/Jakarta", b.by()))
	_, code, _ := strings.Cut(b.status().Pending.URL, "?start=")
	f.write(100, 42, "private", "/start "+code)
	b.settle()
	b.turn()
	f.mu.Lock()
	f.sent = nil
	f.mu.Unlock()
}

// settle waits until nothing is pending any more.
func (b *bench) settle() {
	b.t.Helper()
	b.eventually(func() bool { return b.status().Pending == nil })
}

func (b *bench) eventually(done func() bool) {
	b.t.Helper()
	for range 1000 {
		if done() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	b.t.Fatal("it did not happen")
}

func titles(messages []ntfyMessage) string {
	var out []string
	for _, m := range messages {
		out = append(out, strings.TrimPrefix(m.Title, "BitWizard: "))
	}
	return strings.Join(out, "|")
}

func TestTelegramIsConnectedByOpeningTheBot(t *testing.T) {
	f := newTelegram(t)
	b := newBench(t, f)
	connect := func(token string) error {
		return b.Connect(t.Context(), api.NotifyChannel{Kind: api.NotifyTelegram, Token: token, Name: "x", ChatID: 7}, "Asia/Jakarta", b.by())
	}
	b.wantCode(connect("rahasia"), api.CodeTelegramToken)
	b.wantCode(connect("123456789:a-token-of-somebody-else"), api.CodeTelegramToken)
	b.must(connect(" " + botTokenForTests + "\n"))
	p := b.status().Pending
	base, code, _ := strings.Cut(p.URL, "?start=")
	if p.Kind != api.NotifyTelegram || p.Name != "@budi_vault_bot" || base != "https://t.me/budi_vault_bot" || !regexp.MustCompile(`^[\w-]{32}$`).MatchString(code) {
		t.Fatalf("pending = %+v", p)
	}
	b.wantCode(b.Confirm(t.Context(), code), api.CodeNotifyExpired) // only the bot can confirm this

	// Strangers can write to the bot too, and the owner can use it in a group.
	f.write(1, 13, "private", "/start")
	f.write(2, 13, "private", "/start "+strings.Repeat("a", 32))
	f.write(3, -5, "group", "/start "+code)
	b.eventually(func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.updates) == 0 })
	if s := b.status(); s.Pending == nil || len(s.Channels) != 0 {
		t.Fatalf("connected to a stranger: %+v", s)
	}
	f.write(4, 42, "private", "/start "+code)
	b.settle()
	s := b.status()
	if len(s.Channels) != 1 || s.Channels[0].Kind != api.NotifyTelegram || s.Channels[0].Name != "@budi_vault_bot" || s.Problem != "" {
		t.Fatalf("status = %+v", s)
	}
	b.turn()
	f.mu.Lock()
	welcome := f.sent[0]
	f.mu.Unlock()
	if welcome["chat_id"].(float64) != 42 || !strings.HasPrefix(welcome["text"].(string), "<b>BitWizard terhubung</b>\n") {
		t.Errorf("welcome = %v", welcome)
	}

	b.Tell(t.Context(), b.event("login_success", "Chrome <b>di</b> Android"))
	b.turn()
	want := "<b>Login baru</b>\nChrome b di b Android masuk ke BitWizard.\n\nWaktu: <code>31 Jan 2027, 22.38 WIB</code>\nAlamat IP: <code>100.64.1.2</code>\n\n" +
		"Kalau ini bukan kamu, keluarkan perangkat itu di Akun, Perangkat, lalu ganti master password."
	if got := f.texts(); len(got) != 2 || got[1] != want {
		t.Errorf("message = %q", got)
	}
	f.mu.Lock()
	if m := f.sent[1]; m["parse_mode"] != "HTML" || m["link_preview_options"].(map[string]any)["is_disabled"] != true {
		t.Errorf("message = %v", m)
	}
	f.mu.Unlock()
	if at := b.status().Channels[0].LastAt; at != b.now.UnixMilli() {
		t.Errorf("last message at %d", at)
	}
	events, _ := b.Store.ListAudit(t.Context(), "u", 10)
	if len(events) != 1 || events[0].Type != "notify_connected" || events[0].Detail != "telegram" || events[0].IP != "100.64.1.2" {
		t.Errorf("audit = %+v", events)
	}
}

func TestTelegramRefusesToListen(t *testing.T) {
	f := newTelegram(t)
	b := newBench(t, f)
	f.refusing("getUpdates", 409, "Conflict: can't use getUpdates method while webhook is active", 0)
	connect := func() {
		b.must(b.Connect(t.Context(), api.NotifyChannel{Kind: api.NotifyTelegram, Token: botTokenForTests}, "", b.by()))
	}
	connect()
	b.settle()
	if s := b.status(); s.Problem != api.CodeTelegramBusy || len(s.Channels) != 0 {
		t.Errorf("status = %+v", s)
	}
	// A new attempt makes the old outcome go away, and giving up leaves nothing behind.
	f.refusing("getUpdates", 0, "", 0)
	connect()
	if s := b.status(); s.Problem != "" || s.Pending == nil {
		t.Errorf("status = %+v", s)
	}
	b.Cancel()
	if s := b.status(); s.Problem != "" || s.Pending != nil {
		t.Errorf("status = %+v", s)
	}
	connect()
	b.now = b.now.Add(confirmWithin)
	if s := b.status(); s.Problem != api.CodeNotifyExpired || s.Pending != nil {
		t.Errorf("status = %+v", s)
	}
	b.now = b.now.Add(time.Hour)
	if s := b.status(); s.Problem != "" {
		t.Errorf("an hour later: status = %+v", s)
	}
}

func TestNtfyIsConnectedWithACode(t *testing.T) {
	f := newNtfy(t)
	b := newBench(t, nil)
	ch := api.NotifyChannel{Kind: api.NotifyNtfy, Server: f.URL + "/", Topic: topic, Token: "tk_rahasia"}
	for name, change := range map[string]func(*api.NotifyChannel){
		"no address":     func(ch *api.NotifyChannel) { ch.Server = "" },
		"plain http":     func(ch *api.NotifyChannel) { ch.Server = "http://ntfy.example" },
		"other scheme":   func(ch *api.NotifyChannel) { ch.Server = "file:///etc/passwd" },
		"credentials":    func(ch *api.NotifyChannel) { ch.Server = "https://a:b@ntfy.example" },
		"topic with /":   func(ch *api.NotifyChannel) { ch.Topic = "a/b" },
		"long topic":     func(ch *api.NotifyChannel) { ch.Topic = strings.Repeat("a", 65) },
		"token in lines": func(ch *api.NotifyChannel) { ch.Token = "tk\r\nX: y" },
		"kind":           func(ch *api.NotifyChannel) { ch.Kind = "sms" },
	} {
		bad := ch
		change(&bad)
		if err := b.Connect(t.Context(), bad, "", b.by()); asProblem(err).Code != api.CodeNotifySettings {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.answer(403)
	b.wantCode(b.Connect(t.Context(), ch, "", b.by()), api.CodeNtfyDenied)
	if s := b.status(); s.Pending != nil {
		t.Errorf("status = %+v", s)
	}
	f.answer(200)
	b.must(b.Connect(t.Context(), ch, "Asia/Jakarta", b.by()))
	p := b.status().Pending
	if p.Kind != api.NotifyNtfy || !strings.HasPrefix(p.Name, topic+" di 127.0.0.1:") || p.URL != f.URL+"/"+topic {
		t.Errorf("pending = %+v", p)
	}
	if f.auth[len(f.auth)-1] != "Bearer tk_rahasia" {
		t.Errorf("authorization = %q", f.auth)
	}
	m := f.messages()[0]
	code := digits.FindString(m.Title)
	if m.Topic != topic || m.Title != "BitWizard: Kode "+code || code == "" {
		t.Errorf("message = %+v", m)
	}
	b.Tell(t.Context(), b.event("login_success", "laptop")) // too early
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	b.wantCode(b.Confirm(t.Context(), wrong), api.CodeNotifyCode)
	b.must(b.Confirm(t.Context(), " "+code[:3]+" "+code[3:]))
	b.wantCode(b.Confirm(t.Context(), code), api.CodeNotifyExpired) // it works once
	b.turn()
	if len(f.messages()) != 1 {
		t.Errorf("messages = %+v", f.messages())
	}
	if s := b.status().Channels; len(s) != 1 || !strings.HasPrefix(s[0].Name, "bitwizard-k3v9… di ") {
		t.Errorf("the whole name of the topic is shown: %+v", s)
	}

	b.Tell(t.Context(), b.event("password_changed", ""))
	b.Tell(t.Context(), b.event("two_factor_enabled", ""))
	b.turn()
	sent := f.messages()[1:]
	if titles(sent) != "Master password diganti|Verifikasi dua langkah diaktifkan" || sent[0].Priority != 4 || sent[1].Priority != 3 {
		t.Fatalf("messages = %+v", sent)
	}
	want := "Master password diganti dari Firefox di Windows, dan perangkat lain sudah dikeluarkan.\n\nWaktu: 31 Jan 2027, 22.38 WIB\nAlamat IP: 100.64.1.2\n\nKalau ini bukan kamu, "
	if !strings.HasPrefix(sent[0].Message, want) {
		t.Errorf("message = %q", sent[0].Message)
	}

	// Guessing the code is pointless.
	b.must(b.Connect(t.Context(), ch, "", b.by()))
	for i := range maxGuesses {
		want := api.CodeNotifyCode
		if i == maxGuesses-1 {
			want = api.CodeNotifyExpired
		}
		b.wantCode(b.Confirm(t.Context(), "x"), want)
	}
	if b.status().Pending != nil {
		t.Error("it still waits for a code after too many wrong ones")
	}
}

func TestEmail(t *testing.T) {
	for _, implicit := range []bool{false, true} {
		for _, mechanisms := range []string{"PLAIN LOGIN", "LOGIN"} {
			f := newMail(t, implicit)
			f.mechanisms = mechanisms
			b := newBench(t, nil)
			b.roots = f.roots
			if implicit {
				b.implicitTLS = f.port
			}
			ch := api.NotifyChannel{Kind: api.NotifyEmail, Server: "localhost", Port: f.port, Username: "budi@gmail.example", To: "budi@example.com",
				Password: "abcd efgh\u00a0ijkl mnop\n"} // the way it comes from Google's page
			b.must(b.Connect(t.Context(), ch, "Asia/Jakarta", b.by()))
			subject, _ := new(mime.WordDecoder).DecodeHeader(f.letters[0].Header.Get("Subject"))
			b.must(b.Confirm(t.Context(), digits.FindString(subject)))
			b.Tell(t.Context(), b.event("login_success", "Ponsel Ayu 📱"))
			b.turn()
			if f.count() != 2 {
				t.Fatalf("%d letters: %s", f.count(), b.log)
			}
			l := f.letters[1]
			body, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(f.bodies[1])))
			if l.Header.Get("From") != "BitWizard <budi@gmail.example>" || l.Header.Get("To") != "<budi@example.com>" || f.froms[1] != "budi@gmail.example" ||
				l.Header.Get("Subject") != "BitWizard: Login baru" || !strings.HasPrefix(string(body), "Ponsel Ayu masuk ke BitWizard.\r\n\r\nWaktu: 31 Jan 2027, 22.38 WIB\r\n") {
				t.Errorf("letter = %+v\n%s", l.Header, body)
			}
			if _, err := l.Header.Date(); err != nil {
				t.Error(err)
			}
			if clear := strings.Join(f.clear, "\n"); strings.Contains(clear, "AUTH") || strings.Contains(clear, "MAIL") {
				t.Errorf("said without encryption: %s", clear)
			}
		}
	}
}

func TestEmailIsRefused(t *testing.T) {
	f := newMail(t, false)
	b := newBench(t, nil)
	b.roots = f.roots
	ch := api.NotifyChannel{Kind: api.NotifyEmail, Server: "localhost", Port: f.port, Username: "budi@gmail.example", Password: mailPassword, To: "budi@example.com"}
	try := func(change func(*api.NotifyChannel)) error {
		bad := ch
		change(&bad)
		return b.Connect(t.Context(), bad, "", b.by())
	}
	for name, change := range map[string]func(*api.NotifyChannel){
		"recipient":      func(ch *api.NotifyChannel) { ch.To = "budi" },
		"more than one":  func(ch *api.NotifyChannel) { ch.To = "a@example.com, b@example.com" },
		"extra commands": func(ch *api.NotifyChannel) { ch.To = "a@example.com>\r\nRCPT TO:<b@example.com" },
		"with a name":    func(ch *api.NotifyChannel) { ch.To = "Budi <budi@example.com>" },
		"host":           func(ch *api.NotifyChannel) { ch.Server = "https://smtp.example" },
		"port":           func(ch *api.NotifyChannel) { ch.Port = 0 },
		"no password":    func(ch *api.NotifyChannel) { ch.Password = "" },
	} {
		if err := try(change); asProblem(err).Code != api.CodeNotifySettings {
			t.Errorf("%s: %v", name, err)
		}
	}
	b.wantCode(try(func(ch *api.NotifyChannel) { ch.Password = "salah" }), api.CodeMailLogin)
	b.wantCode(try(func(ch *api.NotifyChannel) { ch.Port = 1 }), api.CodeNotifyUnreachable)
	f.refuseTo = true
	b.wantCode(try(func(*api.NotifyChannel) {}), api.CodeMailAddress)
	f.refuseTo, f.mechanisms = false, "XOAUTH2"
	b.wantCode(try(func(*api.NotifyChannel) {}), api.CodeMailLogin)

	// A server without encryption never sees the password, nor does one that cannot prove
	// who it is.
	f.mechanisms, f.plaintext, f.clear = "PLAIN LOGIN", true, nil
	b.wantCode(try(func(*api.NotifyChannel) {}), api.CodeNotifyRefused)
	f.plaintext, b.roots = false, nil
	b.wantCode(try(func(*api.NotifyChannel) {}), api.CodeNotifyUnreachable)
	if clear := strings.Join(f.clear, "\n"); strings.Contains(clear, "AUTH") {
		t.Errorf("said without encryption: %s", clear)
	}
	if f.count() != 0 {
		t.Errorf("%d letters went out", f.count())
	}
}

func TestRepeatedFailuresComeInOneMessage(t *testing.T) {
	f := newNtfy(t)
	b := newBench(t, nil)
	b.connectNtfy(f)
	fail := func(times int, ip string) {
		for range times {
			e := b.event("login_failed", "")
			e.IP = ip
			b.Tell(t.Context(), e)
		}
		b.turn()
	}
	fail(manyWrong-1, "203.0.113.5")
	if n := len(f.messages()); n != 0 {
		t.Fatalf("%d messages after a few failures", n)
	}
	b.Tell(t.Context(), b.event("two_factor_failed", ""))
	b.turn()
	m := f.messages()
	if len(m) != 1 || !strings.Contains(m[0].Message, "dimasukkan 5 kali") || !strings.Contains(m[0].Message, "Alamat IP: 100.64.1.2, 203.0.113.5") {
		t.Fatalf("messages = %+v", m)
	}
	// Whoever goes on trying does not get to ring the phone all night, and is not forgotten.
	fail(40, "203.0.113.6")
	b.later(59 * time.Minute)
	if n := len(f.messages()); n != 1 {
		t.Fatalf("%d messages within an hour", n)
	}
	b.later(time.Minute)
	if m := f.messages(); len(m) != 2 || !strings.Contains(m[1].Message, "dimasukkan 40 kali") || !strings.Contains(m[1].Message, "Alamat IP: 203.0.113.6\n") {
		t.Fatalf("messages = %+v", m)
	}
	// A few typing errors on different days add up to nothing.
	for range 4 {
		b.later(25 * time.Hour)
		fail(2, "100.64.1.2")
	}
	if n := len(f.messages()); n != 2 {
		t.Errorf("%d messages in the end", n)
	}
	b.later(25 * time.Hour)
	for i := range 5 {
		fail(1, "203.0.113."+string(rune('1'+i)))
	}
	if m := f.messages(); len(m) != 3 || !strings.Contains(m[2].Message, "Alamat IP: 203.0.113.5, 203.0.113.4, 203.0.113.3, dan 2 lainnya\n") {
		t.Errorf("messages = %+v", m[2:])
	}
}

func TestARightPasswordWithoutACodeIsReported(t *testing.T) {
	f := newNtfy(t)
	b := newBench(t, nil)
	b.connectNtfy(f)
	from := func(typ, ip string) Event {
		e := b.event(typ, "x")
		e.IP = ip
		return e
	}
	// The owner takes a moment to find the phone.
	b.PasswordAccepted(t.Context(), from("", "100.64.1.2"))
	b.later(9 * time.Minute)
	b.Tell(t.Context(), from("login_success", "100.64.1.2"))
	b.later(time.Hour)
	if got := titles(f.messages()); got != "Login baru" {
		t.Fatalf("messages = %s", got)
	}
	// Somebody else gives up there, while the owner signs in from another address.
	b.PasswordAccepted(t.Context(), from("", "203.0.113.5"))
	b.later(5 * time.Minute)
	b.PasswordAccepted(t.Context(), from("", "203.0.113.5")) // trying again gains no time
	b.Tell(t.Context(), from("login_success", "100.64.1.2"))
	b.later(5 * time.Minute)
	m := f.messages()
	if titles(m) != "Login baru|Login baru|Master password-mu dipakai" || !strings.Contains(m[2].Message, "Alamat IP: 203.0.113.5\n") || m[2].Priority != 4 {
		t.Fatalf("messages = %+v", m)
	}
	b.PasswordAccepted(t.Context(), from("", "203.0.113.5"))
	b.later(20 * time.Minute)
	if n := len(f.messages()); n != 3 {
		t.Fatalf("%d messages within an hour", n)
	}
	b.later(40 * time.Minute)
	if n := len(f.messages()); n != 4 {
		t.Fatalf("%d messages after an hour", n)
	}
}

func TestBackupsThatFail(t *testing.T) {
	f := newNtfy(t)
	b := newBench(t, nil)
	b.connectNtfy(f)
	good := b.now.UnixMilli()
	b.backups = api.BackupStatus{LastAt: good}
	b.later(time.Hour)
	b.backups.Problem, b.backups.ProblemSince = api.CodeDriveUnreachable, b.now.UnixMilli()
	b.later(119 * time.Minute)
	if n := len(f.messages()); n != 0 {
		t.Fatal("a hiccup was reported")
	}
	b.later(time.Minute)
	m := f.messages()
	if len(m) != 1 || !strings.Contains(m[0].Message, "Sejak: 31 Jan 2027, 23.38 WIB\nFile terakhir: 31 Jan 2027, 22.38 WIB\n") {
		t.Fatalf("messages = %+v", m)
	}
	for range 6 {
		b.later(24 * time.Hour)
	}
	if n := len(f.messages()); n != 1 {
		t.Fatalf("%d messages within a week", n)
	}
	b.later(24 * time.Hour)
	b.backups = api.BackupStatus{LastAt: b.now.UnixMilli()}
	b.later(time.Minute)
	b.later(time.Minute)
	if got := titles(f.messages()); got != "Backup gagal|Backup gagal|Backup berjalan lagi" {
		t.Fatalf("messages = %s", got)
	}
	b.backups = api.BackupStatus{Problem: api.CodeBackupNoKey}
	b.later(0).later(2 * time.Hour)
	if m := f.messages(); len(m) != 4 || !strings.Contains(m[3].Message, "menunggu kunci backup") || !strings.Contains(m[3].Message, "File terakhir: belum ada") {
		t.Fatalf("messages = %+v", m)
	}
}

func TestMessagesSurviveOutagesAndRestarts(t *testing.T) {
	telegram, ntfy := newTelegram(t), newNtfy(t)
	b := newBench(t, telegram)
	b.connectTelegram(telegram)
	b.connectNtfy(ntfy)
	b.turn()
	telegram.sent = nil

	// One service is down. The other one gets its messages at once.
	ntfy.answer(500)
	for _, name := range []string{"satu", "dua", "tiga"} {
		b.Tell(t.Context(), b.event("login_success", name))
		b.turn()
	}
	if n := len(telegram.texts()); n != 3 {
		t.Fatalf("%d messages through Telegram", n)
	}
	s := b.status().Channels
	if s[0].Problem != "" || s[0].Waiting != 0 || s[1].Problem != api.CodeNotifyRefused || s[1].Waiting != 3 || s[1].ProblemSince != b.now.UnixMilli() {
		t.Fatalf("status = %+v", s)
	}
	attempts := len(ntfy.auth)
	b.turn()
	if len(ntfy.auth) != attempts {
		t.Error("it does not wait before it tries again")
	}
	since := b.now.UnixMilli()
	b.later(time.Minute)
	if len(ntfy.auth) != attempts+1 {
		t.Error("it did not try again after a minute")
	}

	// The server starts again, and later the service is back.
	ring := b.Ring
	b.Store.Close()
	b.start(telegram, ring)
	if s := b.status().Channels[1]; s.Waiting != 3 || s.ProblemSince != since {
		t.Fatalf("after the restart: %+v", s)
	}
	ntfy.answer(200)
	b.later(time.Minute) // the pause has become longer
	if n := len(ntfy.messages()); n != 0 {
		t.Fatalf("%d messages before the pause was over", n)
	}
	b.later(time.Minute)
	var got []string
	for _, m := range ntfy.messages() {
		word, _, _ := strings.Cut(m.Message, " ")
		got = append(got, word)
	}
	if !slices.Equal(got, []string{"satu", "dua", "tiga"}) {
		t.Errorf("messages = %v", got)
	}
	if s := b.status().Channels[1]; s.Problem != "" || s.Waiting != 0 || s.LastAt != b.now.UnixMilli() {
		t.Errorf("status = %+v", s)
	}
	if n := len(telegram.texts()); n != 3 {
		t.Errorf("Telegram got %d messages in the end", n)
	}

	// Nobody wants to hear a week later.
	ntfy.answer(500)
	b.Tell(t.Context(), b.event("login_success", "lama"))
	b.later(0)
	b.now = b.now.Add(keepFor + time.Hour)
	b.must(b.check(t.Context()))
	if s := b.status().Channels[1]; s.Waiting != 0 {
		t.Errorf("status = %+v", s)
	}
}

func TestAServiceSaysHowLongToWait(t *testing.T) {
	telegram, ntfy := newTelegram(t), newNtfy(t)
	b := newBench(t, telegram)
	b.connectTelegram(telegram)
	b.connectNtfy(ntfy)
	b.turn()
	telegram.refusing("sendMessage", 429, "Too Many Requests: retry after 600", 600)
	ntfy.answer(429) // for two hours
	b.Tell(t.Context(), b.event("login_success", "x"))
	b.turn()
	for _, s := range b.status().Channels {
		if s.Problem != api.CodeNotifyLimited {
			t.Errorf("status = %+v", s)
		}
	}
	telegram.refusing("sendMessage", 0, "", 0)
	ntfy.answer(200)
	telegram.sent, ntfy.sent = nil, nil
	b.later(9 * time.Minute)
	if len(telegram.sent) != 0 {
		t.Error("Telegram was not left alone")
	}
	b.later(time.Minute)
	b.later(109 * time.Minute)
	if len(telegram.sent) != 1 || len(ntfy.sent) != 0 {
		t.Errorf("%d and %d messages", len(telegram.sent), len(ntfy.sent))
	}
	b.later(time.Minute)
	if len(ntfy.sent) != 1 {
		t.Error("nothing came after the pause")
	}
	for code, description := range map[int]string{403: "Forbidden: bot was blocked by the user", 400: "Bad Request: chat not found"} {
		telegram.refusing("sendMessage", code, description, 0)
		b.must(b.Test(t.Context(), api.NotifyTelegram))
		if s := b.status().Channels[0]; s.Problem != api.CodeTelegramBlocked {
			t.Errorf("status = %+v", s)
		}
	}
}

func TestASilentServiceHoldsUpNobody(t *testing.T) {
	telegram, ntfy := newTelegram(t), newNtfy(t)
	b := newBench(t, telegram)
	b.connectNtfy(ntfy)
	b.connectTelegram(telegram)
	b.turn()
	telegram.sent, ntfy.silent = nil, make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { b.Loop(ctx); close(done) }()
	b.Tell(t.Context(), b.event("login_success", "x"))
	b.eventually(func() bool { return len(telegram.texts()) == 1 })
	// Shutting down does not wait for it either, and is not held against it.
	cancel()
	<-done
	if s := b.status().Channels[0]; s.Problem != "" || s.Waiting != 1 {
		t.Errorf("status = %+v", s)
	}
}

func TestNobodyDisconnectsUnnoticed(t *testing.T) {
	telegram, ntfy, other := newTelegram(t), newNtfy(t), newNtfy(t)
	b := newBench(t, telegram)
	b.connectNtfy(ntfy)
	b.connectTelegram(telegram)
	b.turn()
	if got := titles(ntfy.messages()); got != "Tujuan notifikasi ditambah" || !strings.Contains(ntfy.messages()[0].Message, "Telegram (@budi_vault_bot)") {
		t.Fatalf("messages = %+v", ntfy.messages())
	}
	// Another topic takes over, with what the first one could not deliver.
	ntfy.answer(500)
	b.Tell(t.Context(), b.event("login_success", "tersangkut"))
	b.turn()
	ntfy.answer(200)
	b.connectNtfy(other)
	b.eventually(func() bool {
		return titles(ntfy.messages()) == "Tujuan notifikasi ditambah|Notifikasi ke sini dimatikan"
	})
	b.turn()
	if got := titles(other.messages()); got != "Login baru" {
		t.Errorf("messages = %s", got)
	}
	texts := telegram.texts()
	if len(texts) != 2 || !strings.Contains(texts[1], "Tujuan notifikasi ditambah") {
		t.Errorf("Telegram = %q", texts)
	}

	// What has just happened goes out before the end.
	b.Tell(t.Context(), b.event("login_success", "penyusup"))
	if err := b.Disconnect(t.Context(), api.NotifyEmail, b.by()); !errors.Is(err, ErrUnknown) {
		t.Errorf("disconnect what is not there: %v", err)
	}
	b.must(b.Disconnect(t.Context(), api.NotifyTelegram, b.by()))
	texts = telegram.texts()[2:]
	if len(texts) != 2 || !strings.Contains(texts[0], "penyusup") || !strings.Contains(texts[1], "Notifikasi ke sini dimatikan") || !strings.Contains(texts[1], "100.64.1.2") {
		t.Errorf("Telegram = %q", texts)
	}
	b.turn()
	if got := titles(other.messages()); got != "Login baru|Login baru|Tujuan notifikasi dikurangi" {
		t.Errorf("messages = %s", got)
	}
	if s := b.status().Channels; len(s) != 1 || s[0].Kind != api.NotifyNtfy {
		t.Errorf("status = %+v", s)
	}
	events, _ := b.Store.ListAudit(t.Context(), "u", 10)
	if events[0].Type != "notify_disconnected" || events[0].Detail != "telegram" {
		t.Errorf("audit = %+v", events[0])
	}

	// Without any channel nothing is kept.
	other.answer(500)
	b.must(b.Disconnect(t.Context(), api.NotifyNtfy, b.by()))
	b.Tell(t.Context(), b.event("login_success", "x"))
	b.turn()
	if rec, _ := b.recall(t.Context()); len(rec.Queue) != 0 {
		t.Errorf("record = %+v", rec)
	}
}

// A full disk must not make the same message arrive every minute.
func TestNothingIsSentTwiceWhenTheDiskIsFull(t *testing.T) {
	f := newNtfy(t)
	b := newBench(t, nil)
	b.connectNtfy(f)
	b.Tell(t.Context(), b.event("login_success", "satu"))
	b.Tell(t.Context(), b.event("login_success", "dua"))
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(b.dir, "bitwizard.db"))
	b.must(err)
	defer db.Close()
	_, err = db.Exec(`CREATE TRIGGER full BEFORE INSERT ON meta BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	b.must(err)
	for range 5 {
		b.later(time.Minute)
	}
	if m := f.messages(); len(m) != 2 || !strings.HasPrefix(m[0].Message, "satu") || !strings.HasPrefix(m[1].Message, "dua") {
		t.Fatalf("messages = %+v", m)
	}
	_, err = db.Exec(`DROP TRIGGER full`)
	b.must(err)
	b.Tell(t.Context(), b.event("login_success", "tiga"))
	b.turn()
	if m := f.messages(); len(m) != 3 || !strings.HasPrefix(m[2].Message, "tiga") {
		t.Errorf("messages = %+v", m)
	}
	if s := b.status().Channels[0]; s.Waiting != 0 {
		t.Errorf("status = %+v", s)
	}
}

func TestOnlyTheRealServiceCountsAsDelivery(t *testing.T) {
	// A server that sends everybody to its login page, as some proxies do.
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		io.WriteString(w, `{"id":"x"}`)
	}))
	defer page.Close()
	polite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<h1>Selamat datang</h1>") }))
	defer polite.Close()
	b := newBench(t, nil)
	for _, server := range []string{page.URL, polite.URL} {
		b.wantCode(b.Connect(t.Context(), api.NotifyChannel{Kind: api.NotifyNtfy, Server: server, Topic: topic}, "", b.by()), api.CodeNotifyRefused)
	}
}

func TestAClockThatIsSetBackHoldsNothingUp(t *testing.T) {
	f := newNtfy(t)
	b := newBench(t, nil)
	b.connectNtfy(f)
	for range manyWrong {
		b.Tell(t.Context(), b.event("login_failed", ""))
	}
	f.answer(500)
	b.turn()
	f.answer(200)
	b.now = b.now.Add(-1000 * time.Hour)
	b.turn()
	for range manyWrong {
		b.Tell(t.Context(), b.event("login_failed", ""))
	}
	b.turn()
	if n := len(f.messages()); n != 2 {
		t.Errorf("%d messages after the clock was set back", n)
	}
}

func TestAChannelIsReplacedWhileAMessageIsOnItsWay(t *testing.T) {
	old, fresh := newNtfy(t), newNtfy(t)
	b := newBench(t, nil)
	b.connectNtfy(old)
	hold := make(chan struct{})
	old.mu.Lock()
	old.silent, old.status = hold, 500
	old.mu.Unlock()
	b.Tell(t.Context(), b.event("login_success", "x"))
	done := make(chan struct{})
	go func() { b.turn(); close(done) }()
	time.Sleep(20 * time.Millisecond) // the old one lets the message wait
	b.connectNtfy(fresh)
	close(hold)
	<-done
	if got := titles(fresh.messages()); got != "Login baru" {
		t.Errorf("messages = %s", got)
	}
	if s := b.status().Channels[0]; s.Problem != "" || s.Waiting != 0 {
		t.Errorf("the new channel answers for the old one: %+v", s)
	}
}

func TestATrialGetsWaitingMessagesMoving(t *testing.T) {
	f := newNtfy(t)
	b := newBench(t, nil)
	if err := b.Test(t.Context(), api.NotifyNtfy); !errors.Is(err, ErrUnknown) {
		t.Errorf("test what is not there: %v", err)
	}
	b.connectNtfy(f)
	f.answer(500)
	b.Tell(t.Context(), b.event("login_success", "x"))
	b.turn()
	b.must(b.Test(t.Context(), api.NotifyNtfy))
	if s := b.status().Channels[0]; s.Problem == "" {
		t.Error("the trial says nothing about the problem")
	}
	f.answer(200)
	b.must(b.Test(t.Context(), api.NotifyNtfy))
	if s := b.status().Channels[0]; s.Problem != "" {
		t.Errorf("status = %+v", s)
	}
	b.turn()
	if got := titles(f.messages()); got != "Pesan percobaan|Login baru" {
		t.Errorf("messages = %s", got)
	}
}

func TestSecretsStaySecret(t *testing.T) {
	telegram, ntfy, post := newTelegram(t), newNtfy(t), newMail(t, false)
	b := newBench(t, telegram)
	b.roots = post.roots
	b.connectTelegram(telegram)
	b.must(b.Connect(t.Context(), api.NotifyChannel{Kind: api.NotifyNtfy, Server: ntfy.URL, Topic: topic, Token: "tk_rahasia"}, "", b.by()))
	b.must(b.Confirm(t.Context(), digits.FindString(ntfy.messages()[0].Title)))
	b.must(b.Connect(t.Context(), api.NotifyChannel{Kind: api.NotifyEmail, Server: "localhost", Port: post.port, Username: "budi@gmail.example", Password: mailPassword, To: "budi&ayu@example.com"}, "", b.by()))
	subject := post.letters[0].Header.Get("Subject")
	b.must(b.Confirm(t.Context(), digits.FindString(subject)))
	b.turn()
	if got := telegram.texts(); !strings.Contains(got[len(got)-1], "email (budi&amp;ayu@example.com)") {
		t.Errorf("Telegram cannot read this: %q", got[len(got)-1])
	}
	// Everything fails, so that every kind of error gets logged.
	telegram.Close()
	ntfy.Close()
	post.password = "lain"
	b.Tell(t.Context(), b.event("login_success", "x"))
	b.turn()
	for _, s := range b.status().Channels {
		if s.Problem == "" {
			t.Errorf("status = %+v", s)
		}
	}
	b.Store.Close()
	var raw []byte
	for _, name := range []string{"bitwizard.db", "bitwizard.db-wal"} {
		part, _ := os.ReadFile(filepath.Join(b.dir, name))
		raw = append(raw, part...)
	}
	if !bytes.Contains(raw, []byte("Login baru")) {
		t.Error("control check failed: the database was not read")
	}
	for _, secret := range []string{botTokenForTests, "tk_rahasia", mailPassword, topic} {
		if bytes.Contains(raw, []byte(secret)) || bytes.Contains(b.log.Bytes(), []byte(secret)) {
			t.Errorf("%q is on the disk or in the log", secret)
		}
	}
}

func TestChannelsMoveToAnotherServer(t *testing.T) {
	f := newNtfy(t)
	b := newBench(t, nil)
	if cfg, err := Load(t.Context(), b.Store, b.Ring); cfg != nil || err != nil {
		t.Fatalf("load from an empty database: %+v, %v", cfg, err)
	}
	b.connectNtfy(f)
	cfg, err := Load(t.Context(), b.Store, b.Ring)
	b.must(err)
	cfg.Channels = append(cfg.Channels, api.NotifyChannel{Kind: "pigeon", Name: "Coo"}, api.NotifyChannel{Kind: api.NotifyTelegram, Name: "@x", Token: botTokenForTests})
	next := newBench(t, nil)
	b.must(Save(t.Context(), next.Store, next.Ring, *cfg))
	if s := next.status().Channels; len(s) != 1 || s[0].Kind != api.NotifyNtfy {
		t.Fatalf("status = %+v", s)
	}
	next.Tell(t.Context(), next.event("recovered_from_backup", ""))
	next.turn()
	if m := f.messages(); len(m) != 1 || m[0].Title != "BitWizard: Vault dipulihkan" || !strings.Contains(m[0].Message, "WIB") {
		t.Errorf("messages = %+v", m)
	}
}

func TestNamesCannotCarryLinks(t *testing.T) {
	for in, want := range map[string]string{
		"Firefox di Windows":                  "Firefox di Windows",
		"laptop-budi.local":                   "laptop-budi local",
		"buka https://evil.example/login?x=1": "buka https evil example login x 1",
		"@evil_bot atau mail@evil.example":    "evil_bot atau mail evil example",
		"/start \n\n Kode: 123":               "start Kode 123",
		"…":                                   "Perangkat tanpa nama",
		strings.Repeat("a", 61):               strings.Repeat("a", 60) + "…",
		"HP Ayu (lama)":                       "HP Ayu (lama)",
		"evil\u2024example\u3002com":          "evil example com",
		"\u202eelpmaxe":                       "elpmaxe",
	} {
		if got := harmless(in); got != want {
			t.Errorf("harmless(%q) = %q, want %q", in, got, want)
		}
	}
	// Both names are up to whoever is signed in: that of the device, and that of a passkey.
	for _, typ := range []string{"login_success", "passkey_added", "passkey_removed"} {
		e := Event{Device: "https://a.example", AuditEvent: store.AuditEvent{Type: typ, IP: "::1", Detail: "buka https://b.example"}}
		if text := compose(e, time.UTC).plain(); strings.Contains(text, "://") || strings.Contains(text, ".example") || !strings.Contains(text, "buka https b example") {
			t.Errorf("%s: %q", typ, text)
		}
	}
	if got := address("127.0.0.1"); !strings.Contains(got, "terowongan SSH") {
		t.Errorf("address = %q", got)
	}
}

func TestEveryMessageReadsWell(t *testing.T) {
	zone, _ := time.LoadLocation("Asia/Jakarta")
	b := newBench(t, nil)
	// All that the server writes to its audit log.
	silent := []string{"account_created", "logout", "session_revoked", "items_imported", "backup_downloaded", "drive_connecting",
		"login_failed", "two_factor_failed", "confirmation_failed", "notify_connected", "notify_disconnected", "sign_in_code_created", "sign_in_code_used"}
	for _, typ := range silent {
		if compose(b.event(typ, ""), zone) != nil {
			t.Errorf("%s causes a message of its own", typ)
		}
	}
	var all []message
	for _, typ := range []string{"login_success", "recovery_code_used", "password_changed", "two_factor_enabled", "two_factor_disabled",
		"passkey_added", "passkey_removed", "authenticator_added", "authenticator_removed", "recovery_codes_replaced", "all_sessions_revoked", "vault_exported", "drive_disconnected", "recovered_from_backup"} {
		m := compose(b.event(typ, "encrypted"), zone)
		if m == nil {
			t.Errorf("%s causes no message", typ)
			continue
		}
		all = append(all, *m)
	}
	guesses := []attempt{{b.now.UnixMilli(), "203.0.113.5"}}
	ch := api.NotifyChannel{Kind: api.NotifyEmail, Name: "budi@example.com"}
	all = append(all, welcome(), confirmation("123456"), trial(1, zone), added(ch, b.by(), zone), removed(ch, b.by(), zone), farewell(b.by(), zone),
		wrongGuesses(guesses, zone), passwordKnown(guesses, zone), backupFails("x", 1, 1, zone), backupFails(api.CodeBackupNoKey, 1, 0, zone), backupWorks(1, zone))
	for _, m := range all {
		text := m.plain()
		if m.Title == "" || strings.Contains(m.Title, ".") || !strings.HasSuffix(m.Text, ".") || (m.Advice != "" && !strings.HasSuffix(m.Advice, ".")) || strings.Contains(text, "  ") {
			t.Errorf("%q: %q", m.Title, text)
		}
		if strings.Contains(text, "://") || strings.Contains(text, "www.") {
			t.Errorf("%q has a link in it", m.Title)
		}
		if len(text) > 1000 {
			t.Errorf("%q is %d bytes long", m.Title, len(text))
		}
	}
}
