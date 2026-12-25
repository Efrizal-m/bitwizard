//go:build !js

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// API is a thin, typed HTTP client for the server's endpoints.
type API struct {
	BaseURL   string
	Token     string
	HTTP      *http.Client
	UserAgent string
}

// NewAPI returns a client for a server. See serverURL for the addresses it accepts.
func NewAPI(rawURL string, allowInsecure bool) (*API, error) {
	base, err := serverURL(rawURL, allowInsecure)
	if err != nil {
		return nil, err
	}
	return &API{BaseURL: base, HTTP: &http.Client{}, UserAgent: "bwz"}, nil
}

// cookieSession is about browsers; here the session token is always in Token.
func (a *API) cookieSession() bool { return false }

func (a *API) send(ctx context.Context, limit time.Duration, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", a.UserAgent)
	if a.Token != "" {
		req.Header.Set("Authorization", "Bearer "+a.Token)
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return &UnreachableError{Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return decodeError(resp.StatusCode, resp.Status, raw)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<30)).Decode(out)
}
