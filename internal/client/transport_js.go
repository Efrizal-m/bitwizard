package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"syscall/js"
	"time"
)

// API sends requests through the browser's fetch.
type API struct {
	BaseURL string
	Token   string
	// cookies means that the session token is in an HttpOnly cookie, out of reach of page
	// scripts and of this module. Token stays empty then.
	cookies bool
}

// NewBrowserAPI returns a client for the page's own origin.
func NewBrowserAPI() *API {
	return &API{BaseURL: js.Global().Get("location").Get("origin").String(), cookies: true}
}

// NewExtensionAPI returns a client for a browser extension, which is no part of the
// server's origin. It keeps the session token itself, like the command-line client.
func NewExtensionAPI(server string) (*API, error) {
	base, err := serverURL(server, false)
	if err != nil {
		return nil, err
	}
	return &API{BaseURL: base}, nil
}

func (a *API) cookieSession() bool { return a.cookies }

func (a *API) send(ctx context.Context, limit time.Duration, method, path string, in, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	headers := map[string]any{}
	opts := map[string]any{
		"method": method, "credentials": "omit", "cache": "no-store", "redirect": "error", "headers": headers,
		"signal": js.Global().Get("AbortSignal").Call("timeout", limit.Milliseconds()),
	}
	if a.cookies {
		opts["credentials"] = "same-origin"
	}
	if a.Token != "" {
		headers["Authorization"] = "Bearer " + a.Token
	}
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		opts["body"] = string(raw)
		headers["Content-Type"] = "application/json"
	}
	resp, err := await(js.Global().Call("fetch", a.BaseURL+path, opts))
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

// getText fetches a text from another server, without telling it more than it must know.
func getText(ctx context.Context, limit time.Duration, url string, headers map[string]string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	plain := map[string]any{}
	for name, value := range headers {
		plain[name] = value
	}
	resp, err := await(js.Global().Call("fetch", url, map[string]any{
		"credentials": "omit", "referrerPolicy": "no-referrer", "cache": "no-store", "redirect": "error", "headers": plain,
		"signal": js.Global().Get("AbortSignal").Call("timeout", limit.Milliseconds()),
	}))
	if err != nil {
		return "", err
	}
	if !resp.Get("ok").Bool() {
		return "", fmt.Errorf("status %d", resp.Get("status").Int())
	}
	text, err := await(resp.Call("text"))
	if err != nil {
		return "", err
	}
	return text.String(), nil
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
