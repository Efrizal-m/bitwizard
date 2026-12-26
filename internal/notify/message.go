package notify

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/store"
)

// message is what the owner gets to read, in parts that each service shows its own way.
type message struct {
	Title  string `json:"title"`
	Text   string `json:"text"`
	Facts  []fact `json:"facts,omitempty"`
	Advice string `json:"advice,omitempty"`
	Urgent bool   `json:"urgent,omitempty"`
}

type fact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// plain returns the message for services that show text as it is.
func (m message) plain() string {
	var b strings.Builder
	b.WriteString(m.Text)
	for i, f := range m.Facts {
		if i == 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "\n%s: %s", f.Name, f.Value)
	}
	if m.Advice != "" {
		b.WriteString("\n\n" + m.Advice)
	}
	return b.String()
}

// Event is something that happened to the account, named as in the audit log.
type Event struct {
	store.AuditEvent
	// Device is the name of the signed-in device that did it, if there was one.
	Device string
}

const ifNotYou = "Kalau ini bukan kamu, segera ganti master password."

// compose words an event for the owner. Most events are not worth a message; for those it
// returns nil.
func compose(e Event, zone *time.Location) *message {
	from, by := "", ""
	if e.Device != "" {
		from, by = " dari "+harmless(e.Device), " lewat "+harmless(e.Device)
	}
	var m message
	switch e.Type {
	case "login_success":
		m = message{Title: "Login baru", Text: harmless(e.Detail) + " masuk ke BitWizard.", Urgent: true,
			Advice: "Kalau ini bukan kamu, keluarkan perangkat itu di Akun, Perangkat, lalu ganti master password."}
	case "recovery_code_used":
		m = message{Title: "Kode pemulihan dipakai", Text: "Satu kode pemulihan dipakai untuk verifikasi dua langkah" + from + ".", Urgent: true,
			Advice: "Kalau ini bukan kamu, segera ganti master password dan buat kode pemulihan baru."}
	case "password_changed":
		m = message{Title: "Master password diganti", Text: "Master password diganti" + from + ", dan perangkat lain sudah dikeluarkan.", Urgent: true,
			Advice: "Kalau ini bukan kamu, matikan servernya. Backup dari sebelum itu masih bisa dibuka dengan master password lama."}
	case "two_factor_enabled":
		m = message{Title: "Verifikasi dua langkah diaktifkan", Text: "Verifikasi dua langkah diaktifkan" + from + ".", Advice: ifNotYou}
	case "two_factor_disabled":
		m = message{Title: "Verifikasi dua langkah dimatikan", Text: "Verifikasi dua langkah dimatikan" + from + ". Untuk masuk sekarang cukup master password.",
			Urgent: true, Advice: ifNotYou}
	case "passkey_added":
		m = message{Title: "Passkey ditambah", Text: "Passkey " + harmless(e.Detail) + " ditambah" + by + ", dan sekarang bisa dipakai saat masuk.", Urgent: true,
			Advice: "Kalau ini bukan kamu, hapus passkey itu di Akun, Verifikasi dua langkah, lalu ganti master password."}
	case "passkey_removed":
		m = message{Title: "Passkey dihapus", Text: "Passkey " + harmless(e.Detail) + " dihapus" + by + ", dan tidak bisa dipakai lagi.", Advice: ifNotYou}
	case "authenticator_added":
		m = message{Title: "Aplikasi autentikator dipasang", Text: "Aplikasi autentikator dipasang" + by + ", dan kodenya sekarang bisa dipakai saat masuk.", Urgent: true,
			Advice: "Kalau ini bukan kamu, lepas aplikasi itu di Akun, Verifikasi dua langkah, lalu ganti master password."}
	case "authenticator_removed":
		m = message{Title: "Aplikasi autentikator dilepas", Text: "Aplikasi autentikator dilepas" + by + ", dan kodenya tidak berlaku lagi.", Advice: ifNotYou}
	case "recovery_codes_replaced":
		m = message{Title: "Kode pemulihan diganti", Text: "Kode pemulihan baru dibuat" + from + ". Yang lama tidak berlaku lagi.", Advice: ifNotYou}
	case "all_sessions_revoked":
		m = message{Title: "Semua perangkat dikeluarkan", Text: "Semua perangkat dikeluarkan" + from + ", dan harus masuk lagi.", Advice: ifNotYou}
	case "vault_exported":
		kind := "file terenkripsi"
		if e.Detail != "encrypted" {
			kind = "file yang bisa dibaca siapa pun"
		}
		m = message{Title: "Vault diekspor", Text: "Isi vault disimpan ke " + kind + from + ".", Urgent: true, Advice: ifNotYou}
	case "drive_disconnected":
		m = message{Title: "Google Drive diputuskan", Text: "Google Drive diputuskan" + from + ". Backup berikutnya hanya disimpan di server.", Advice: ifNotYou}
	case "recovered_from_backup":
		m = message{Title: "Vault dipulihkan", Text: "Sebuah server baru mengambil alih vault-mu dari backup.", Urgent: true,
			Advice: "Kalau ini bukan kamu, orang itu punya backup dan master password-mu. Segera ganti semua password penting."}
	default:
		return nil
	}
	m.Facts = whenAndWhere(e, zone)
	return &m
}

func whenAndWhere(e Event, zone *time.Location) []fact {
	return []fact{{"Waktu", clock(e.At, zone)}, {"Alamat IP", address(e.IP)}}
}

// ---- messages that no single event calls for ----

func welcome() message {
	return message{Title: "BitWizard terhubung",
		Text:   "Mulai sekarang kamu diberi tahu di sini kalau ada login baru, percobaan masuk yang gagal berulang kali, perubahan keamanan akun, atau backup yang gagal.",
		Advice: "Pesan dari BitWizard tidak pernah berisi link, dan tidak pernah meminta password."}
}

func confirmation(code string) message {
	return message{Title: "Kode " + code, Text: "Masukkan kode ini di halaman Notifikasi, supaya pesan berikutnya dikirim ke sini.",
		Advice: "Kalau kamu tidak memintanya, abaikan pesan ini."}
}

func trial(at int64, zone *time.Location) message {
	return message{Title: "Pesan percobaan", Text: "Notifikasi BitWizard sampai di sini.", Facts: []fact{{"Waktu", clock(at, zone)}}}
}

var channelNames = map[string]string{api.NotifyTelegram: "Telegram", api.NotifyNtfy: "ntfy", api.NotifyEmail: "email"}

func added(ch api.NotifyChannel, by Event, zone *time.Location) message {
	return message{Title: "Tujuan notifikasi ditambah", Text: "Pesan seperti ini sekarang juga dikirim ke " + channelNames[ch.Kind] + " (" + shownName(ch) + ").",
		Facts: whenAndWhere(by, zone), Advice: ifNotYou, Urgent: true}
}

func removed(ch api.NotifyChannel, by Event, zone *time.Location) message {
	return message{Title: "Tujuan notifikasi dikurangi", Text: "Pesan seperti ini tidak lagi dikirim ke " + channelNames[ch.Kind] + " (" + shownName(ch) + ").",
		Facts: whenAndWhere(by, zone), Advice: ifNotYou, Urgent: true}
}

// shownName is the name of a channel without the end of a topic's name. Whoever knows all of
// that can read the messages.
func shownName(ch api.NotifyChannel) string {
	const shown = 14
	if ch.Kind != api.NotifyNtfy || len(ch.Topic) <= shown+4 {
		return ch.Name
	}
	return ch.Topic[:shown] + "…" + strings.TrimPrefix(ch.Name, ch.Topic)
}

// farewell is the last message through a channel that is being removed or replaced, so that
// nobody can do that without the owner hearing of it.
func farewell(by Event, zone *time.Location) message {
	return message{Title: "Notifikasi ke sini dimatikan", Text: "BitWizard tidak akan mengirim pesan ke sini lagi.",
		Facts: whenAndWhere(by, zone), Advice: ifNotYou, Urgent: true}
}

func wrongGuesses(events []attempt, zone *time.Location) message {
	last := events[len(events)-1]
	return message{Title: "Percobaan masuk gagal berulang kali",
		Text:   fmt.Sprintf("Dalam 24 jam terakhir, master password atau kode verifikasi yang salah dimasukkan %d kali.", len(events)),
		Facts:  []fact{{"Terakhir", clock(last.At, zone)}, {"Alamat IP", addresses(events)}},
		Advice: "Kalau itu kamu sendiri, abaikan. Kalau bukan, vault tetap aman selama master password-mu sulit ditebak. Percobaan berikutnya dibatasi otomatis.",
		Urgent: true}
}

func passwordKnown(events []attempt, zone *time.Location) message {
	last := events[len(events)-1]
	return message{Title: "Master password-mu dipakai",
		Text:   "Ada yang memasukkan master password yang benar, tetapi tidak menyelesaikan verifikasi dua langkah.",
		Facts:  []fact{{"Waktu", clock(last.At, zone)}, {"Alamat IP", addresses(events)}},
		Advice: "Kalau ini bukan kamu, orang itu tahu master password-mu. Segera ganti.", Urgent: true}
}

func backupFails(problem string, since, last int64, zone *time.Location) message {
	m := message{Title: "Backup gagal", Text: "Server belum berhasil membuat backup, dan terus mencobanya setiap jam.",
		Facts:  []fact{{"Sejak", clock(since, zone)}, {"File terakhir", "belum ada"}},
		Advice: "Penyebabnya ada di Akun, Backup."}
	if last != 0 {
		m.Facts[1].Value = clock(last, zone)
	}
	if problem == api.CodeBackupNoKey {
		m.Text = "Server menunggu kunci backup dari perangkatmu, jadi backup belum bisa dibuat."
		m.Advice = "Kunci vault, lalu buka lagi dengan master password."
	}
	return m
}

func backupWorks(last int64, zone *time.Location) message {
	return message{Title: "Backup berjalan lagi", Text: "Server sudah berhasil membuat backup lagi.", Facts: []fact{{"File terakhir", clock(last, zone)}}}
}

// ---- parts of messages ----

var months = [...]string{"Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"}

func clock(ms int64, zone *time.Location) string {
	t := time.UnixMilli(ms).In(zone)
	return fmt.Sprintf("%d %s %d, %s", t.Day(), months[t.Month()-1], t.Year(), t.Format("15.04 MST"))
}

// address explains the one address that says nothing about where somebody is.
func address(ip string) string {
	if parsed := net.ParseIP(ip); parsed != nil && parsed.IsLoopback() {
		return ip + " (server itu sendiri, misalnya lewat terowongan SSH)"
	}
	return ip
}

func addresses(events []attempt) string {
	var out []string
	for _, e := range slices.Backward(events) { // the latest first
		if !slices.Contains(out, e.IP) {
			out = append(out, e.IP)
		}
	}
	switch n := len(out); {
	case n == 1:
		return address(out[0])
	case n > 3:
		return fmt.Sprintf("%s, dan %d lainnya", strings.Join(out[:3], ", "), n-3)
	}
	return strings.Join(out, ", ")
}

// harmless reduces the name of a device, which whoever signs in can choose, to letters,
// digits and spaces. Apps turn web and mail addresses in a message into links, and the
// owner trusts what comes from here.
func harmless(name string) string {
	const limit = 60
	kept := strings.Map(func(c rune) rune {
		if unicode.IsLetter(c) || unicode.IsDigit(c) || strings.ContainsRune("-_()'", c) {
			return c
		}
		return ' '
	}, name)
	kept = strings.Join(strings.Fields(kept), " ")
	if r := []rune(kept); len(r) > limit {
		kept = string(r[:limit]) + "…"
	}
	if kept == "" {
		return "Perangkat tanpa nama"
	}
	return kept
}
