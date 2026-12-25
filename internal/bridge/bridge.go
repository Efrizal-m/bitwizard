//go:build js && wasm

// Package bridge lets a page call Go code that was compiled to WebAssembly.
//
// The page calls one function, bitwizardCall(method, paramsJSON, done), and gets the
// answer as done(replyJSON). Failures carry a code; the page turns codes into messages in
// the user's language, and the English text is only a fallback.
package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"syscall/js"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/totp"
)

// Codes for failures that do not come from the server.
const (
	codeLocked        = "locked"
	codeWrongPassword = "wrong_password"
	codeUnreachable   = "unreachable"
	codeTOTPSecret    = "totp_secret"
	codeLeakService   = "leak_service"
	codeCardExpiry    = "card_expiry"
	codeInvalid       = "invalid"
)

// Error is a failure with a code of its own.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

type failure struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retry_after,omitempty"`
}

type reply struct {
	Result any      `json:"result,omitempty"`
	Error  *failure `json:"error,omitempty"`
}

func classify(err error) *failure {
	f := &failure{Code: codeInvalid, Message: err.Error()}
	var own *Error
	var fe *client.FileError
	var ae *client.APIError
	switch {
	case errors.As(err, &own):
		f.Code = own.Code
	case errors.As(err, &fe):
		f.Code = fe.Code
	case errors.As(err, &ae):
		f.Code, f.Message, f.RetryAfter = ae.Code, ae.Message, ae.RetryAfter
	case errors.Is(err, client.ErrLocked):
		f.Code = codeLocked
	case errors.Is(err, client.ErrWrongPassword):
		f.Code = codeWrongPassword
	case errors.Is(err, client.ErrConflict):
		f.Code = api.CodeConflict
	case errors.Is(err, client.ErrNotFound):
		f.Code = api.CodeNotFound
	case errors.Is(err, totp.ErrKey):
		f.Code = codeTOTPSecret
	case errors.Is(err, client.ErrLeakService):
		f.Code = codeLeakService
	case errors.Is(err, client.ErrExpiry):
		f.Code = codeCardExpiry
	case client.IsUnreachable(err):
		f.Code = codeUnreachable
	}
	return f
}

// Serve answers calls from the page until the page goes away. Calls are handled one at a
// time: handle holds mu while it runs, and may give it up while it waits for something.
// A is the union of every method's parameters.
func Serve[A any](mu *sync.Mutex, handle func(ctx context.Context, method string, args A) (any, error)) {
	answer := func(method, params string) string {
		mu.Lock()
		defer mu.Unlock()
		var args A
		var out reply
		if err := json.Unmarshal([]byte(params), &args); err != nil {
			out.Error = &failure{Code: codeInvalid, Message: "malformed parameters"}
		} else if res, err := handle(context.Background(), method, args); err != nil {
			out.Error = classify(err)
		} else {
			out.Result = res
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return `{"error":{"code":"invalid","message":"unencodable result"}}`
		}
		return string(raw)
	}
	// The work happens on its own goroutine because network calls must not block the
	// event loop.
	js.Global().Set("bitwizardCall", js.FuncOf(func(_ js.Value, in []js.Value) any {
		method, params, done := in[0].String(), in[1].String(), in[2]
		go func() { done.Invoke(answer(method, params)) }()
		return nil
	}))
	js.Global().Call("bitwizardReady")
	select {}
}
