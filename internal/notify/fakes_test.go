package notify

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"
)

const botTokenForTests = "123456789:a-token-for_tests-only" // too short to be taken for one that has leaked

// fakeTelegram answers like the Bot API, for one bot.
type fakeTelegram struct {
	*httptest.Server
	mu      sync.Mutex
	sent    []map[string]any
	updates []map[string]any
	// refuse maps a method to the error that it answers with.
	refuse map[string]map[string]any
	calls  []string
}

func newTelegram(t *testing.T) *fakeTelegram {
	f := &fakeTelegram{refuse: map[string]map[string]any{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.answer))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeTelegram) answer(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(status int, v map[string]any) {
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	token, method, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/bot"), "/")
	f.calls = append(f.calls, method)
	if token != botTokenForTests {
		reply(401, map[string]any{"ok": false, "error_code": 401, "description": "Unauthorized"})
		return
	}
	if e := f.refuse[method]; e != nil {
		reply(e["error_code"].(int), e)
		return
	}
	var in map[string]any
	json.NewDecoder(r.Body).Decode(&in)
	switch method {
	case "getMe":
		reply(200, map[string]any{"ok": true, "result": map[string]any{"id": 1, "is_bot": true, "first_name": "BitWizard", "username": "budi_vault_bot"}})
	case "getUpdates":
		left := []map[string]any{}
		for _, u := range f.updates {
			if float64(u["update_id"].(int)) >= in["offset"].(float64) {
				left = append(left, u)
			}
		}
		f.updates = left
		reply(200, map[string]any{"ok": true, "result": left})
	case "sendMessage":
		f.sent = append(f.sent, in)
		reply(200, map[string]any{"ok": true, "result": map[string]any{"message_id": len(f.sent)}})
	default:
		reply(404, map[string]any{"ok": false, "error_code": 404, "description": "Not Found"})
	}
}

// write adds a message that somebody sends to the bot.
func (f *fakeTelegram) write(id int, chat int64, kind, text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, map[string]any{"update_id": id, "message": map[string]any{
		"text": text, "chat": map[string]any{"id": chat, "type": kind}}})
}

func (f *fakeTelegram) refusing(method string, code int, description string, wait int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if code == 0 {
		delete(f.refuse, method)
		return
	}
	f.refuse[method] = map[string]any{"ok": false, "error_code": code, "description": description, "parameters": map[string]any{"retry_after": wait}}
}

// texts returns what has been sent to the owner's chat.
func (f *fakeTelegram) texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, m := range f.sent {
		out = append(out, m["text"].(string))
	}
	return out
}

// fakeNtfy keeps what is published. status other than 200 refuses everything.
type fakeNtfy struct {
	*httptest.Server
	mu     sync.Mutex
	sent   []ntfyMessage
	auth   []string
	status int
	// silent makes it take its time.
	silent chan struct{}
}

type ntfyMessage struct {
	Topic    string `json:"topic"`
	Title    string `json:"title"`
	Message  string `json:"message"`
	Priority int    `json:"priority"`
}

func newNtfy(t *testing.T) *fakeNtfy {
	f := &fakeNtfy{status: 200}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		silent := f.silent
		f.mu.Unlock()
		body, _ := io.ReadAll(r.Body) // before waiting, or the server never sees the client leave
		if silent != nil {
			select {
			case <-silent:
			case <-r.Context().Done():
				return
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		if f.status != 200 {
			w.Header().Set("Retry-After", "7200")
			w.WriteHeader(f.status)
			w.Write([]byte(`{"code":40301,"http":403,"error":"forbidden"}`))
			return
		}
		var m ntfyMessage
		if r.Method != "POST" || r.URL.Path != "/" || json.Unmarshal(body, &m) != nil {
			w.WriteHeader(400)
			return
		}
		f.sent = append(f.sent, m)
		w.Write([]byte(`{"id":"hwQ2YpKdmg","event":"message","topic":"x"}`))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeNtfy) answer(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
}

func (f *fakeNtfy) messages() []ntfyMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ntfyMessage(nil), f.sent...)
}

// fakeMail is a mail server for one user.
type fakeMail struct {
	port     int
	roots    *x509.CertPool
	mu       sync.Mutex
	letters  []*mail.Message
	bodies   []string
	froms    []string
	clear    []string // what clients said before there was encryption
	implicit bool     // encrypts from the start
	// What it offers and refuses.
	plaintext  bool // knows no STARTTLS
	mechanisms string
	password   string
	refuseTo   bool
}

const mailPassword = "abcdefghijklmnop"

func newMail(t *testing.T, implicit bool) *fakeMail {
	t.Helper()
	f := &fakeMail{implicit: implicit, mechanisms: "LOGIN PLAIN XOAUTH2", password: mailPassword, roots: x509.NewCertPool()}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	f.roots.AddCert(cert)
	config := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f.port = l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(conn, config)
		}
	}()
	return f
}

func (f *fakeMail) serve(conn net.Conn, config *tls.Config) {
	defer func() { conn.Close() }()
	encrypted := f.implicit
	if f.implicit {
		conn = tls.Server(conn, config)
	}
	in := bufio.NewReader(conn)
	say := func(line string) { io.WriteString(conn, line+"\r\n") }
	hear := func() (string, bool) {
		line, err := in.ReadString('\n')
		return strings.TrimRight(line, "\r\n"), err == nil
	}
	say("220 mail.example ESMTP")
	from, signedIn := "", false
	for {
		line, ok := hear()
		if !ok {
			return
		}
		f.mu.Lock()
		if !encrypted {
			f.clear = append(f.clear, line)
		}
		plaintext, mechanisms, password, refuseTo := f.plaintext, f.mechanisms, f.password, f.refuseTo
		f.mu.Unlock()
		verb, rest, _ := strings.Cut(line, " ")
		check := func(user, pass string) {
			if user == "budi@gmail.example" && pass == password {
				signedIn = true
				say("235 2.7.0 Accepted")
			} else {
				say("535 5.7.8 Username and Password not accepted")
			}
		}
		switch strings.ToUpper(verb) {
		case "EHLO":
			say("250-mail.example")
			if !encrypted && !plaintext {
				say("250-STARTTLS")
			}
			if encrypted || plaintext {
				say("250-AUTH " + mechanisms)
			}
			say("250 8BITMIME")
		case "STARTTLS":
			say("220 go ahead")
			conn = tls.Server(conn, config)
			in, encrypted = bufio.NewReader(conn), true
		case "AUTH":
			mechanism, initial, _ := strings.Cut(rest, " ")
			if mechanism == "PLAIN" {
				raw, _ := base64.StdEncoding.DecodeString(initial)
				parts := strings.Split(string(raw), "\x00")
				check(parts[1], parts[2])
				continue
			}
			ask := func(what string) string {
				say("334 " + base64.StdEncoding.EncodeToString([]byte(what)))
				line, _ := hear()
				raw, _ := base64.StdEncoding.DecodeString(line)
				return string(raw)
			}
			user := ask("Username:")
			check(user, ask("Password:"))
		case "MAIL":
			if !signedIn {
				say("530 5.7.0 Authentication Required")
				continue
			}
			from = strings.TrimSuffix(strings.TrimPrefix(strings.Fields(rest)[0], "FROM:<"), ">")
			say("250 OK")
		case "RCPT":
			if refuseTo {
				say("550 5.1.1 no such user")
				continue
			}
			say("250 OK")
		case "DATA":
			say("354 go")
			var b strings.Builder
			for {
				line, ok := hear()
				if !ok {
					return
				}
				if line == "." {
					break
				}
				b.WriteString(strings.TrimPrefix(line, ".") + "\r\n")
			}
			m, err := mail.ReadMessage(strings.NewReader(b.String()))
			if err != nil {
				say("550 unreadable")
				continue
			}
			body, _ := io.ReadAll(m.Body)
			f.mu.Lock()
			f.letters, f.bodies, f.froms = append(f.letters, m), append(f.bodies, string(body)), append(f.froms, from)
			f.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 OK")
		}
	}
}

func (f *fakeMail) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.letters)
}
