package notify

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
)

// TestLive talks to the real services, as far as that goes without an account there. The
// workflow "VPS test" runs it on the server, because that is where the way to them matters:
// some providers block the ports for mail.
func TestLive(t *testing.T) {
	if os.Getenv("BITWIZARD_LIVE_TESTS") == "" {
		t.Skip("BITWIZARD_LIVE_TESTS=1 makes this test talk to Telegram, ntfy.sh and Gmail")
	}
	t.Run("Telegram", func(t *testing.T) {
		b := newBench(t, nil)
		ch := api.NotifyChannel{Kind: api.NotifyTelegram, Token: botTokenForTests} // of no bot
		b.wantCode(b.Connect(t.Context(), ch, "", b.by()), api.CodeTelegramToken)
	})

	t.Run("ntfy.sh", func(t *testing.T) {
		b := newBench(t, nil)
		topic := "bitwizard-test-" + strings.NewReplacer("_", "a", "-", "b").Replace(secretCode())
		// received returns what somebody who subscribes to the topic gets to see. It takes a
		// moment until a message can be found there.
		received := func(expected int) []ntfyMessage {
			var out []ntfyMessage
			for range 20 {
				resp, err := http.Get(ntfyURL + "/" + topic + "/json?poll=1")
				b.must(err)
				out = nil
				for lines := bufio.NewScanner(resp.Body); lines.Scan(); {
					var m struct {
						ntfyMessage
						Event string `json:"event"`
					}
					b.must(json.Unmarshal(lines.Bytes(), &m))
					if m.Event == "message" {
						out = append(out, m.ntfyMessage)
					}
				}
				resp.Body.Close()
				if len(out) >= expected {
					break
				}
				time.Sleep(time.Second)
			}
			return out
		}
		b.must(b.Connect(t.Context(), api.NotifyChannel{Kind: api.NotifyNtfy, Server: ntfyURL, Topic: topic}, "Asia/Jakarta", b.by()))
		got := received(1)
		if len(got) != 1 {
			t.Fatalf("messages = %+v", got)
		}
		b.must(b.Confirm(t.Context(), digits.FindString(got[0].Title)))
		b.Tell(t.Context(), b.event("login_success", "Ponsel Ayu"))
		b.turn()
		if s := b.status().Channels[0]; s.Problem != "" || s.Name != shownName(api.NotifyChannel{Kind: api.NotifyNtfy, Topic: topic, Name: topic}) {
			t.Errorf("status = %+v", s)
		}
		got = received(2)
		if len(got) != 2 || got[1].Topic != topic || got[1].Title != "BitWizard: Login baru" || got[1].Priority != 4 ||
			!strings.HasPrefix(got[1].Message, "Ponsel Ayu masuk ke BitWizard.\n\nWaktu: 31 Jan 2027, 22.38 WIB\n") {
			t.Errorf("messages = %+v", got)
		}
	})

	for _, port := range []int{465, 587} {
		t.Run("Gmail on port "+strconv.Itoa(port), func(t *testing.T) {
			b := newBench(t, nil)
			ch := api.NotifyChannel{Server: "smtp.gmail.com", Port: port}
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ch.Server, strconv.Itoa(port)), sendLimit)
			b.must(err)
			defer conn.Close()
			c, err := b.greet(conn, ch)
			b.must(err)
			if ok, offered := c.Extension("AUTH"); !ok || !strings.Contains(offered, "PLAIN") {
				t.Errorf("ways to sign in: %q", offered)
			}
			c.Quit()
		})
	}
}
