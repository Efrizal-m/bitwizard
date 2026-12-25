package notify

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
)

const (
	telegramURL = "https://api.telegram.org"
	ntfyURL     = "https://ntfy.sh"
)

// services is what it takes to talk to the outside world.
type services struct {
	telegramURL string
	http        *http.Client
	pause       func(context.Context, time.Duration) error
	implicitTLS int            // the port on which mail servers encrypt from the start
	roots       *x509.CertPool // whose certificates to believe; nil for those of the system
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// post sends JSON and returns the answer, whatever its status.
func (s *services) post(ctx context.Context, address, token string, in any) (int, http.Header, []byte, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errors.New("unusable address") // which may hold a secret
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "bitwizardd")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		// The error names the address, and that of a Telegram bot holds its token.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, nil, problem(api.CodeNotifyUnreachable, "%s: %w", req.URL.Host, err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, nil, problem(api.CodeNotifyUnreachable, "%s: %w", req.URL.Host, err)
	}
	return resp.StatusCode, resp.Header, answer, nil
}

// ---- Telegram ----

// telegramAnswer is what every method of the Bot API answers.
type telegramAnswer struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	Code        int             `json:"error_code"`
	Description string          `json:"description"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

// callTelegram calls a method of the Bot API. The token has passed check.
func (s *services) callTelegram(ctx context.Context, token, method string, in, out any) error {
	status, _, body, err := s.post(ctx, s.telegramURL+"/bot"+token+"/"+method, "", in)
	if err != nil {
		return err
	}
	var a telegramAnswer
	if err := json.Unmarshal(body, &a); err != nil {
		return problem(api.CodeNotifyRefused, "Telegram answered %d, unreadable", status)
	}
	if a.OK {
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(a.Result, out); err != nil {
			return problem(api.CodeNotifyRefused, "unreadable answer from Telegram: %w", err)
		}
		return nil
	}
	p := problem(api.CodeNotifyRefused, "Telegram answered %d %s", a.Code, a.Description)
	switch {
	case a.Code == http.StatusUnauthorized || a.Code == http.StatusNotFound:
		p.Code = api.CodeTelegramToken
	case a.Code == http.StatusConflict:
		p.Code = api.CodeTelegramBusy
	case a.Code == http.StatusForbidden || strings.Contains(a.Description, "chat not found"):
		p.Code = api.CodeTelegramBlocked
	case a.Code == http.StatusTooManyRequests:
		p.Code, p.Wait = api.CodeNotifyLimited, time.Duration(a.Parameters.RetryAfter)*time.Second
	}
	return p
}

// botName returns the username of the bot that a token belongs to.
func (s *services) botName(ctx context.Context, token string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, sendLimit)
	defer cancel()
	var me struct {
		Username string `json:"username"`
	}
	if err := s.callTelegram(ctx, token, "getMe", struct{}{}, &me); err != nil {
		return "", err
	}
	if !topicName.MatchString(me.Username) { // it goes into a link
		return "", problem(api.CodeNotifyRefused, "Telegram gave the bot no usable name")
	}
	return me.Username, nil
}

type telegramUpdate struct {
	ID      int64 `json:"update_id"`
	Message *struct {
		Text string `json:"text"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
	} `json:"message"`
}

type telegramPoll struct {
	Offset  int64    `json:"offset"`
	Timeout int      `json:"timeout"`
	Allowed []string `json:"allowed_updates"`
}

// awaitStart waits until somebody opens the bot with the link that has the code in it, and
// returns their conversation with it. Anyone can write to a bot, so nothing else counts.
func (s *services) awaitStart(ctx context.Context, token, code string) (int64, error) {
	const hold = 25 * time.Second // Telegram answers as soon as there is something, or then
	poll := telegramPoll{Timeout: int(hold / time.Second), Allowed: []string{"message"}}
	refusals := 0
	for {
		began := time.Now()
		var updates []telegramUpdate
		once, cancel := context.WithTimeout(ctx, hold+sendLimit)
		err := s.callTelegram(once, token, "getUpdates", poll, &updates)
		cancel()
		if ctx.Err() != nil {
			return 0, problem(api.CodeNotifyExpired, "nobody opened the bot in time")
		}
		if err != nil {
			// A hiccup must not end the wait, and neither must a former attempt that
			// Telegram still believes to be listening.
			if refusals++; asProblem(err).Code != api.CodeNotifyUnreachable && refusals > 3 {
				return 0, err
			}
			s.pause(ctx, 3*time.Second)
			continue
		}
		refusals = 0
		for _, u := range updates {
			poll.Offset = u.ID + 1
			if m := u.Message; m != nil && m.Chat.Type == "private" && m.Text == "/start "+code {
				// Asking for what comes after it ticks this one off.
				poll.Timeout = 0
				s.callTelegram(ctx, token, "getUpdates", poll, nil)
				return m.Chat.ID, nil
			}
		}
		if len(updates) == 0 && time.Since(began) < time.Second {
			s.pause(ctx, time.Second) // it does not hold the line, so do not ring all the time
		}
	}
}

func (s *services) sendTelegram(ctx context.Context, ch api.NotifyChannel, m message) error {
	var b strings.Builder
	fmt.Fprintf(&b, "<b>%s</b>\n%s", html.EscapeString(m.Title), html.EscapeString(m.Text))
	for i, f := range m.Facts {
		if i == 0 {
			b.WriteByte('\n')
		}
		// As code, an address does not become a link.
		fmt.Fprintf(&b, "\n%s: <code>%s</code>", html.EscapeString(f.Name), html.EscapeString(f.Value))
	}
	if m.Advice != "" {
		b.WriteString("\n\n" + html.EscapeString(m.Advice))
	}
	return s.callTelegram(ctx, ch.Token, "sendMessage", map[string]any{
		"chat_id": ch.ChatID, "text": b.String(), "parse_mode": "HTML", "link_preview_options": map[string]bool{"is_disabled": true},
	}, nil)
}

// ---- ntfy ----

func (s *services) sendNtfy(ctx context.Context, ch api.NotifyChannel, m message) error {
	priority := 3
	if m.Urgent {
		priority = 4
	}
	status, header, body, err := s.post(ctx, ch.Server+"/", ch.Token, map[string]any{
		"topic": ch.Topic, "title": "BitWizard: " + m.Title, "message": m.plain(), "priority": priority,
	})
	if err != nil {
		return err
	}
	var a struct {
		ID    string `json:"id"`
		Error string `json:"error"`
	}
	json.Unmarshal(body, &a)
	if status == http.StatusOK && a.ID != "" {
		return nil
	}
	p := problem(api.CodeNotifyRefused, "the ntfy server answered %d %s", status, a.Error)
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		p.Code = api.CodeNtfyDenied
	case http.StatusTooManyRequests:
		p.Code = api.CodeNotifyLimited
		if wait, err := time.ParseDuration(header.Get("Retry-After") + "s"); err == nil && wait > 0 {
			p.Wait = wait
		}
	}
	return p
}
