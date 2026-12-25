//go:build !js

package client

import (
	"bytes"
	"context"
	"errors"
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

// exchange sends a request with these parts as its body, one after another, and returns the
// body of the answer.
func (a *API) exchange(ctx context.Context, limit time.Duration, method, path, contentType string, body ...[]byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.GetBody = func() (io.ReadCloser, error) { // more than once if a connection turns out to be stale
			parts := make([]io.Reader, len(body))
			for i, part := range body {
				parts[i] = bytes.NewReader(part)
			}
			return io.NopCloser(io.MultiReader(parts...)), nil
		}
		req.Body, _ = req.GetBody()
		for _, part := range body {
			req.ContentLength += int64(len(part))
		}
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", a.UserAgent)
	if a.Token != "" {
		req.Header.Set("Authorization", "Bearer "+a.Token)
	}
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return nil, &UnreachableError{Err: err}
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<30))
	if resp.StatusCode >= 400 {
		return nil, decodeError(resp.StatusCode, answer)
	}
	if err != nil {
		return nil, &UnreachableError{Err: err}
	}
	return answer, nil
}

// getText fetches a text from another server.
func getText(ctx context.Context, limit time.Duration, url string, headers map[string]string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "bwz")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("status " + resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(raw), err
}
