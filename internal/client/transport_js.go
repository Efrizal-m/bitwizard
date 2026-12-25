package client

import (
	"context"
	"encoding/json"
	"errors"
	"syscall/js"
	"time"
)

// webSession asks the server to keep the session token in an HttpOnly cookie, out of
// reach of page scripts and of this module.
const webSession = true

// API sends requests to the origin the page was loaded from. The browser attaches the
// session cookie by itself, so Token stays empty.
type API struct {
	BaseURL string
	Token   string
}

// NewBrowserAPI returns a client for the page's own origin.
func NewBrowserAPI() *API {
	return &API{BaseURL: js.Global().Get("location").Get("origin").String()}
}

func (a *API) send(ctx context.Context, limit time.Duration, method, path string, in, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	opts := map[string]any{
		"method": method, "credentials": "same-origin", "cache": "no-store", "redirect": "error",
		"signal": js.Global().Get("AbortSignal").Call("timeout", limit.Milliseconds()),
	}
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		opts["body"] = string(raw)
		opts["headers"] = map[string]any{"Content-Type": "application/json"}
	}
	resp, err := await(js.Global().Call("fetch", path, opts))
	if err != nil {
		return &UnreachableError{Err: err}
	}
	text, err := await(resp.Call("text"))
	if err != nil {
		return &UnreachableError{Err: err}
	}
	body := []byte(text.String())
	if status := resp.Get("status").Int(); status >= 400 {
		return decodeError(status, resp.Get("statusText").String(), body)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

// await blocks the calling goroutine until a promise settles. It must not be called
// from a JavaScript callback, where it would deadlock the event loop.
func await(promise js.Value) (js.Value, error) {
	type result struct {
		v   js.Value
		err error
	}
	done := make(chan result, 1)
	resolve := js.FuncOf(func(_ js.Value, args []js.Value) any {
		done <- result{v: args[0]}
		return nil
	})
	defer resolve.Release()
	reject := js.FuncOf(func(_ js.Value, args []js.Value) any {
		done <- result{err: errors.New(js.Global().Get("String").Invoke(args[0]).String())}
		return nil
	})
	defer reject.Release()
	promise.Call("then", resolve, reject)
	r := <-done
	return r.v, r.err
}
