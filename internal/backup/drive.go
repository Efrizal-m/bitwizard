package backup

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
)

const (
	googleAuthURL = "https://oauth2.googleapis.com"
	googleAPIURL  = "https://www.googleapis.com"

	// The narrowest permission Google has for files: this program can see and change
	// only what it created itself, not the rest of the user's Drive.
	driveScope = "https://www.googleapis.com/auth/drive.file"

	driveFolder     = "BitWizard Backup"
	driveFolderType = "application/vnd.google-apps.folder"

	maxAttempts = 3
)

// Problem is a failure that has a code from package api, so that the user can be told
// what to do about it.
type Problem struct {
	Code string
	Err  error
}

func (p *Problem) Error() string { return p.Err.Error() }
func (p *Problem) Unwrap() error { return p.Err }

func problem(code, format string, args ...any) *Problem {
	return &Problem{Code: code, Err: fmt.Errorf(format, args...)}
}

// drive speaks to Google Drive over its HTTP API. The user brings an OAuth client of
// their own, and gives access by entering a short code at Google ("OAuth 2.0 for TV and
// limited-input devices"), which suits a server that has no browser.
type drive struct {
	authURL string
	apiURL  string
	http    *http.Client
	// sleep waits between attempts and polls. Tests replace it.
	sleep func(context.Context, time.Duration) error
}

func newDrive(baseURL string) *drive {
	d := &drive{authURL: googleAuthURL, apiURL: googleAPIURL, http: &http.Client{}, sleep: sleep}
	if baseURL != "" {
		d.authURL, d.apiURL = baseURL, baseURL
	}
	return d
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ---- access ----

// deviceCode is Google's answer to a request for access.
type deviceCode struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
	URL        string `json:"verification_url"`
	ExpiresIn  int64  `json:"expires_in"`
	Interval   int64  `json:"interval"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// oauthError is how the authorisation endpoints report failures.
type oauthError struct {
	status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
	QuotaCode   string `json:"error_code"`
}

func (e *oauthError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("Google answered %d %s%s %s", e.status, e.Code, e.QuotaCode, e.Description))
}

// authorize posts a form to an authorisation endpoint.
func (d *drive) authorize(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.authURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	status, _, body, err := d.send(req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		e := &oauthError{status: status}
		json.Unmarshal(body, e)
		switch e.Code {
		case "invalid_client", "unauthorized_client":
			return &Problem{Code: api.CodeDriveClient, Err: e}
		}
		return &Problem{Code: api.CodeDriveFailed, Err: e}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return problem(api.CodeDriveFailed, "unreadable answer from Google: %w", err)
	}
	return nil
}

// requestAccess asks Google for a code that the user can confirm.
func (d *drive) requestAccess(ctx context.Context, clientID string) (*deviceCode, error) {
	var code deviceCode
	err := d.authorize(ctx, "/device/code", url.Values{"client_id": {clientID}, "scope": {driveScope}}, &code)
	if err != nil {
		return nil, err
	}
	if code.DeviceCode == "" || code.UserCode == "" || code.ExpiresIn <= 0 {
		return nil, problem(api.CodeDriveFailed, "incomplete answer from Google")
	}
	return &code, nil
}

// awaitAccess polls until the user has confirmed or refused access, or the code expires.
// It puts the refresh token into conn and returns an access token.
func (d *drive) awaitAccess(ctx context.Context, conn *api.DriveConnection, code *deviceCode) (string, error) {
	interval := time.Duration(max(code.Interval, 5)) * time.Second
	for waited := time.Duration(0); waited < time.Duration(code.ExpiresIn)*time.Second; waited += interval {
		if err := d.sleep(ctx, interval); err != nil {
			return "", err
		}
		var tok tokenResponse
		err := d.authorize(ctx, "/token", url.Values{
			"client_id": {conn.ClientID}, "client_secret": {conn.ClientSecret}, "device_code": {code.DeviceCode},
			"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
		}, &tok)
		if err == nil {
			if tok.RefreshToken == "" {
				return "", problem(api.CodeDriveFailed, "Google gave access without a refresh token")
			}
			conn.RefreshToken = tok.RefreshToken
			return tok.AccessToken, nil
		}
		var p *Problem
		if errors.As(err, &p) && p.Code == api.CodeDriveUnreachable {
			continue // a hiccup in the network must not end the wait
		}
		var oe *oauthError
		if !errors.As(err, &oe) {
			return "", err
		}
		switch oe.Code {
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		case "access_denied":
			return "", &Problem{Code: api.CodeDriveDenied, Err: oe}
		case "expired_token", "invalid_grant":
			return "", &Problem{Code: api.CodeDriveExpired, Err: oe}
		default:
			return "", err
		}
	}
	return "", problem(api.CodeDriveExpired, "nobody confirmed the code in time")
}

// accessToken trades the refresh token for a short-lived access token.
func (d *drive) accessToken(ctx context.Context, conn *api.DriveConnection) (string, error) {
	var tok tokenResponse
	err := d.authorize(ctx, "/token", url.Values{
		"client_id": {conn.ClientID}, "client_secret": {conn.ClientSecret},
		"refresh_token": {conn.RefreshToken}, "grant_type": {"refresh_token"},
	}, &tok)
	var oe *oauthError
	if errors.As(err, &oe) && oe.Code == "invalid_grant" {
		return "", &Problem{Code: api.CodeDriveRevoked, Err: oe}
	}
	return tok.AccessToken, err
}

// revoke withdraws the access that was given to this connection.
func (d *drive) revoke(ctx context.Context, conn *api.DriveConnection) error {
	return d.authorize(ctx, "/revoke", url.Values{"token": {conn.RefreshToken}}, nil)
}

// ---- files ----

type driveFile struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Trashed bool   `json:"trashed"`
	Size    string `json:"size"`
	SHA256  string `json:"sha256Checksum"`
}

// apiError is how the Drive API reports failures.
type apiError struct {
	status int
	Body   struct {
		Message string `json:"message"`
		Errors  []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
		Details []struct {
			Reason string `json:"reason"`
		} `json:"details"`
	} `json:"error"`
}

func (e *apiError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("Google Drive answered %d %s", e.status, e.Body.Message))
}

func (e *apiError) is(reasons ...string) bool {
	for _, x := range e.Body.Errors {
		if slices.Contains(reasons, x.Reason) {
			return true
		}
	}
	for _, x := range e.Body.Details {
		if slices.Contains(reasons, x.Reason) {
			return true
		}
	}
	return false
}

func (e *apiError) code() string {
	switch {
	case e.is("accessNotConfigured", "SERVICE_DISABLED"):
		return api.CodeDriveDisabled
	case e.is("storageQuotaExceeded"):
		return api.CodeDriveFull
	case e.is("insufficientPermissions", "ACCESS_TOKEN_SCOPE_INSUFFICIENT"):
		return api.CodeDriveDenied
	case e.status == http.StatusUnauthorized:
		return api.CodeDriveRevoked
	}
	return api.CodeDriveFailed
}

// request is one call to the Drive API.
type request struct {
	method, url, token string
	header             map[string]string
	body               content
}

// content is the body of a request. It can be read more than once, for another attempt.
type content struct {
	io.ReaderAt
	size int64
}

func text(raw []byte) content { return content{bytes.NewReader(raw), int64(len(raw))} }

// call sends a request, a few times if Google asks for patience, and decodes the answer.
func (d *drive) call(ctx context.Context, r request, out any) (http.Header, error) {
	var last error
	for attempt := range maxAttempts {
		if attempt > 0 {
			if err := d.sleep(ctx, time.Duration(attempt*attempt)*2*time.Second); err != nil {
				return nil, err
			}
		}
		var in io.Reader
		if r.body.size > 0 {
			in = io.NewSectionReader(r.body, 0, r.body.size)
		}
		req, err := http.NewRequestWithContext(ctx, r.method, r.url, in)
		if err != nil {
			return nil, err
		}
		req.ContentLength = r.body.size
		req.Header.Set("Authorization", "Bearer "+r.token)
		for k, v := range r.header {
			req.Header.Set(k, v)
		}
		status, header, body, err := d.send(req)
		if err != nil {
			last = err
			continue
		}
		if status/100 == 2 {
			if out == nil {
				return header, nil
			}
			if err := json.Unmarshal(body, out); err != nil {
				return nil, problem(api.CodeDriveFailed, "unreadable answer from Google Drive: %w", err)
			}
			return header, nil
		}
		e := &apiError{status: status}
		json.Unmarshal(body, e)
		last = &Problem{Code: e.code(), Err: e}
		if status < 500 && status != http.StatusTooManyRequests && !e.is("rateLimitExceeded", "userRateLimitExceeded") {
			break
		}
	}
	return nil, last
}

// send performs a request and reads the answer.
func (d *drive) send(req *http.Request) (int, http.Header, []byte, error) {
	req.Header.Set("User-Agent", "bitwizardd")
	// A backup with many attachments gets the time that it needs even over a slow line.
	ctx, cancel := context.WithTimeout(req.Context(), 90*time.Second+time.Duration(req.ContentLength/250_000)*time.Second)
	defer cancel()
	resp, err := d.http.Do(req.WithContext(ctx))
	if err != nil {
		// Leave the address out: that of an upload session is as good as a password.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, nil, problem(api.CodeDriveUnreachable, "%s: %w", req.URL.Host, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, nil, nil, &Problem{Code: api.CodeDriveUnreachable, Err: err}
	}
	return resp.StatusCode, resp.Header, body, nil
}

func (d *drive) filesURL(id string, query url.Values) string {
	u := d.apiURL + "/drive/v3/files"
	if id != "" {
		u += "/" + url.PathEscape(id)
	}
	return u + "?" + query.Encode()
}

var jsonBody = map[string]string{"Content-Type": "application/json; charset=UTF-8"}

// account returns the address of the Google account behind a token.
func (d *drive) account(ctx context.Context, token string) (string, error) {
	var about struct {
		User struct {
			Email string `json:"emailAddress"`
		} `json:"user"`
	}
	_, err := d.call(ctx, request{method: http.MethodGet, url: d.apiURL + "/drive/v3/about?fields=user(emailAddress)", token: token}, &about)
	return about.User.Email, err
}

// folder returns the ID of the folder for backups. It creates one if there is none, or if
// the user has deleted the one used before.
func (d *drive) folder(ctx context.Context, token, known string) (string, error) {
	if known != "" {
		var f driveFile
		_, err := d.call(ctx, request{method: http.MethodGet, url: d.filesURL(known, url.Values{"fields": {"id,trashed"}}), token: token}, &f)
		var e *apiError
		switch {
		case err == nil && !f.Trashed:
			return known, nil
		case err != nil && !(errors.As(err, &e) && e.status == http.StatusNotFound):
			return "", err
		}
	}
	found, err := d.list(ctx, token, "name = '"+driveFolder+"' and mimeType = '"+driveFolderType+"'")
	if err != nil {
		return "", err
	}
	if len(found) > 0 {
		return found[0].ID, nil
	}
	meta, _ := json.Marshal(map[string]string{"name": driveFolder, "mimeType": driveFolderType})
	var made driveFile
	_, err = d.call(ctx, request{method: http.MethodPost, url: d.filesURL("", url.Values{"fields": {"id"}}), token: token, header: jsonBody, body: text(meta)}, &made)
	return made.ID, err
}

// list returns the files that match a query and are not in Google Drive's trash.
func (d *drive) list(ctx context.Context, token, query string) ([]driveFile, error) {
	var out []driveFile
	q := url.Values{"q": {query + " and trashed = false"}, "fields": {"nextPageToken,files(id,name,size)"}, "pageSize": {"1000"}, "spaces": {"drive"}}
	for {
		var page struct {
			Next  string      `json:"nextPageToken"`
			Files []driveFile `json:"files"`
		}
		if _, err := d.call(ctx, request{method: http.MethodGet, url: d.filesURL("", q), token: token}, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Files...)
		if page.Next == "" {
			return out, nil
		}
		q.Set("pageToken", page.Next)
	}
}

func (d *drive) listFolder(ctx context.Context, token, folder string) ([]driveFile, error) {
	return d.list(ctx, token, "'"+strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(folder)+"' in parents")
}

// upload stores a file in the folder, replacing the one of the same name if it is among
// existing, and checks that Google received exactly what was sent.
func (d *drive) upload(ctx context.Context, token, folder string, existing []driveFile, file *localFile) error {
	name, size := filepath.Base(file.path), strconv.FormatInt(file.size, 10)
	data, err := os.Open(file.path)
	if err != nil {
		return err
	}
	defer data.Close()
	meta := map[string]any{"name": name}
	method, target := http.MethodPost, d.apiURL+"/upload/drive/v3/files"
	if i := slices.IndexFunc(existing, func(f driveFile) bool { return f.Name == name }); i >= 0 {
		method, target = http.MethodPatch, target+"/"+url.PathEscape(existing[i].ID)
	} else {
		meta["parents"] = []string{folder}
	}
	body, _ := json.Marshal(meta)
	header, err := d.call(ctx, request{
		method: method, url: target + "?uploadType=resumable&fields=id,size,sha256Checksum", token: token, body: text(body),
		header: map[string]string{
			"Content-Type":            jsonBody["Content-Type"],
			"X-Upload-Content-Type":   "application/octet-stream",
			"X-Upload-Content-Length": size,
		},
	}, nil)
	if err != nil {
		return err
	}
	session, err := url.Parse(header.Get("Location"))
	if home, _ := url.Parse(d.apiURL); err != nil || session.Scheme != home.Scheme || session.Host != home.Host {
		return problem(api.CodeDriveFailed, "Google Drive named an unexpected upload address")
	}
	var got driveFile
	if _, err := d.call(ctx, request{method: http.MethodPut, url: session.String(), token: token, body: content{data, file.size}}, &got); err != nil {
		return err
	}
	if got.Size != size || (got.SHA256 != "" && got.SHA256 != hex.EncodeToString(file.hash)) {
		return problem(api.CodeDriveFailed, "Google Drive stored something else than was sent (%s bytes, expected %s)", got.Size, size)
	}
	return nil
}

// trash moves a file to Google Drive's trash, where it can be restored for 30 days.
func (d *drive) trash(ctx context.Context, token, id string) error {
	_, err := d.call(ctx, request{
		method: http.MethodPatch, url: d.filesURL(id, url.Values{"fields": {"id"}}), token: token, header: jsonBody, body: text([]byte(`{"trashed":true}`)),
	}, nil)
	return err
}
