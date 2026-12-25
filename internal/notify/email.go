package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
)

// sendEmail hands a message to the owner's mail server. The password never crosses the
// network in the clear: a server without encryption is refused.
func (s *services) sendEmail(ctx context.Context, ch api.NotifyChannel, m message) error {
	address := net.JoinHostPort(ch.Server, strconv.Itoa(ch.Port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return problem(api.CodeNotifyUnreachable, "%w", err)
	}
	defer conn.Close()
	// net/smtp knows no contexts, but it stops when the connection does.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := s.converse(conn, ch, m); err != nil {
		if ctx.Err() != nil {
			return problem(api.CodeNotifyUnreachable, "%s: %w", address, ctx.Err())
		}
		var p *Problem
		if errors.As(err, &p) {
			return p
		}
		return problem(codeOf(err), "%s: %w", address, err)
	}
	return nil
}

// codeOf tells a refusal by the server from a connection that breaks.
func codeOf(err error) string {
	var refusal *textproto.Error
	if errors.As(err, &refusal) {
		return api.CodeNotifyRefused
	}
	return api.CodeNotifyUnreachable
}

// greet starts an encrypted conversation with a mail server.
func (s *services) greet(conn net.Conn, ch api.NotifyChannel) (*smtp.Client, error) {
	config := &tls.Config{ServerName: ch.Server, MinVersion: tls.VersionTLS12, RootCAs: s.roots}
	if ch.Port == s.implicitTLS {
		return smtp.NewClient(tls.Client(conn, config), ch.Server)
	}
	c, err := smtp.NewClient(conn, ch.Server)
	if err != nil {
		return nil, err
	}
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return nil, problem(api.CodeNotifyRefused, "the mail server offers no encryption on port %d", ch.Port)
	}
	return c, c.StartTLS(config)
}

func (s *services) converse(conn net.Conn, ch api.NotifyChannel, m message) error {
	c, err := s.greet(conn, ch)
	if err != nil {
		return err
	}
	_, offered := c.Extension("AUTH")
	var auth smtp.Auth
	switch mechanisms := strings.Fields(strings.ToUpper(offered)); {
	case slices.Contains(mechanisms, "PLAIN"):
		auth = smtp.PlainAuth("", ch.Username, ch.Password, ch.Server)
	case slices.Contains(mechanisms, "LOGIN"):
		auth = &loginAuth{ch.Username, ch.Password}
	default:
		return problem(api.CodeMailLogin, "the mail server takes no password, only %q", offered)
	}
	if err := c.Auth(auth); err != nil {
		if codeOf(err) == api.CodeNotifyRefused {
			return &Problem{Code: api.CodeMailLogin, Err: err}
		}
		return err
	}
	from := sender(ch)
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(ch.To); err != nil {
		if codeOf(err) == api.CodeNotifyRefused {
			return &Problem{Code: api.CodeMailAddress, Err: err}
		}
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(letter(from, ch.To, m, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	c.Quit() // the message has been accepted; how the goodbye goes does not matter
	return nil
}

// sender is the address that a message comes from. Most mail servers only let their users
// write under their own.
func sender(ch api.NotifyChannel) string {
	probe := ch
	probe.To = ch.Username
	if strings.Contains(ch.Username, "@") && check(&probe) == nil {
		return ch.Username
	}
	return ch.To
}

// letter writes a message as an e-mail.
func letter(from, to string, m message, now time.Time) []byte {
	_, domain, _ := strings.Cut(from, "@")
	var b bytes.Buffer
	for _, line := range [][2]string{
		{"From", "BitWizard <" + from + ">"},
		{"To", "<" + to + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", "BitWizard: "+m.Title)},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", "<" + secretCode() + "@" + domain + ">"},
		{"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		fmt.Fprintf(&b, "%s: %s\r\n", line[0], line[1])
	}
	b.WriteString("\r\n")
	body := quotedprintable.NewWriter(&b)
	body.Write([]byte(m.plain() + "\n"))
	body.Close()
	return b.Bytes()
}

// loginAuth is the older way to send a password, which some servers have instead of PLAIN.
type loginAuth struct{ username, password string }

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("unencrypted connection")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(prompt []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(prompt))) {
	case "username:":
		return []byte(a.username), nil
	case "password:":
		return []byte(a.password), nil
	}
	return nil, fmt.Errorf("unexpected question %q", prompt)
}
