//go:build !js

package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/totp"
)

func wantFileError(t *testing.T, err error, code string) {
	t.Helper()
	var fe *FileError
	if !errors.As(err, &fe) || fe.Code != code {
		t.Errorf("error = %v, want %s", err, code)
	}
}

func TestTwoFactorEndToEnd(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	secret, url := v.NewTwoFactorSecret()
	if !strings.HasPrefix(url, "otpauth://totp/BitWizard:budi@example.com?") || !strings.Contains(url, totp.Encode(secret)) {
		t.Errorf("url = %s", url)
	}
	code := func() string { return totp.Code(secret, totp.Step(e.clock.Now())) }
	if _, err := v.EnableTwoFactor(ctx, "bukan ini passwordnya", secret, code()); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	codes, err := v.EnableTwoFactor(ctx, testPassword, secret, code())
	if err != nil || len(codes) == 0 {
		t.Fatalf("enable: %v, %v", codes, err)
	}

	if _, err := Login(ctx, e.api(), testEmail, testPassword, "", "phone"); !IsCode(err, api.CodeTOTPRequired) {
		t.Fatalf("login without a code: %v", err)
	}
	e.clock.Advance(time.Minute)
	phone, err := Login(ctx, e.api(), testEmail, testPassword, code()+"\n", "phone")
	if err != nil {
		t.Fatal(err)
	}
	mustSync(t, phone)
	mustSync(t, v) // sessions from before stay signed in
	if _, err := Login(ctx, e.api(), testEmail, testPassword, codes[0], "tablet"); err != nil {
		t.Fatalf("login with a recovery code: %v", err)
	}
	if s, err := v.API.TwoFactor(ctx); err != nil || !s.Enabled || s.RecoveryCodesLeft != len(codes)-1 {
		t.Errorf("status = %+v, %v", s, err)
	}
	e.clock.Advance(time.Minute)
	fresh, err := v.NewRecoveryCodes(ctx, testPassword, code())
	if err != nil || fresh[0] == codes[0] {
		t.Fatalf("new recovery codes: %v, %v", fresh, err)
	}
	if err := v.DisableTwoFactor(ctx, testPassword, fresh[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := Login(ctx, e.api(), testEmail, testPassword, "", "phone"); err != nil {
		t.Errorf("login after switching two-factor off: %v", err)
	}
}

func TestARehearsalLeavesGoogleDriveAlone(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	mustSync(t, v)
	if s, err := v.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup: %+v, %v", s, err)
	}
	file, err := v.API.LatestBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenBackup([]byte(file.Content), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	b.Snapshot.Drive = &api.DriveConnection{ClientID: "id", ClientSecret: "secret", RefreshToken: "token", Account: testEmail}
	for _, withDrive := range []bool{false, true} { // leaving it out once must not spoil the backup
		next := newEnv(t)
		if err := Recover(ctx, next.api(), b, next.token, withDrive); err != nil {
			t.Fatal(err)
		}
		status, err := next.backups.Status(ctx)
		if err != nil || status.Drive.Connected != withDrive {
			t.Errorf("recover with Drive = %t: status = %+v, %v", withDrive, status, err)
		}
	}
}

func TestNotificationsMoveToTheNewServer(t *testing.T) {
	var mu sync.Mutex
	var titles []string
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var m struct{ Title string }
		json.NewDecoder(r.Body).Decode(&m)
		titles = append(titles, m.Title)
		io.WriteString(w, `{"id":"x"}`)
	}))
	defer ntfy.Close()

	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	mustSync(t, v)
	ch := api.NotifyChannel{Kind: api.NotifyNtfy, Server: ntfy.URL, Topic: "rahasia-sekali", Token: "tk_rahasia"}
	if _, err := v.ConnectNotify(ctx, "bukan ini passwordnya", ch, "Asia/Jakarta"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if s, err := v.ConnectNotify(ctx, testPassword, ch, "Asia/Jakarta"); err != nil || s.Pending == nil {
		t.Fatalf("connect: %+v, %v", s, err)
	}
	if s, err := v.API.ConfirmNotify(ctx, strings.TrimPrefix(titles[0], "BitWizard: Kode ")); err != nil || len(s.Channels) != 1 {
		t.Fatalf("confirm: %+v, %v", s, err)
	}
	if s, err := v.API.TestNotify(ctx, api.NotifyNtfy); err != nil || s.Channels[0].LastAt == 0 {
		t.Fatalf("test: %+v, %v", s, err)
	}
	if s, err := v.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup: %+v, %v", s, err)
	}
	file, err := v.API.LatestBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenBackup([]byte(file.Content), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	for _, rehearsal := range []bool{true, false} {
		titles = nil
		next := newEnv(t)
		if err := Recover(ctx, next.api(), b, next.token, !rehearsal); err != nil {
			t.Fatal(err)
		}
		next.notices.Run(ctx)
		s, err := next.notices.Status(ctx)
		if want := map[bool]string{true: "", false: "BitWizard: Vault dipulihkan"}[rehearsal]; err != nil || strings.Join(titles, "|") != want || (len(s.Channels) == 0) != rehearsal {
			t.Errorf("rehearsal %t: status = %+v, %v, messages = %q", rehearsal, s, err, titles)
		}
	}

	titles = nil
	if s, err := v.DisconnectNotify(ctx, testPassword, api.NotifyNtfy); err != nil || len(s.Channels) != 0 {
		t.Fatalf("disconnect: %+v, %v", s, err)
	}
	if strings.Join(titles, "|") != "BitWizard: Notifikasi ke sini dimatikan" {
		t.Errorf("messages = %q", titles)
	}
	if s, err := v.API.CancelNotify(ctx); err != nil || s.Pending != nil {
		t.Errorf("cancel: %+v, %v", s, err)
	}
	if bytes.Contains(e.logs.Bytes(), []byte("rahasia")) {
		t.Error("the server's log holds a secret of the channel")
	}
}

func TestRecoverAVaultOnANewServer(t *testing.T) {
	old := newEnv(t)
	old.setup()
	v := old.login("laptop")
	mustSync(t, v)
	if _, err := v.Add(ctx, ItemData{Name: "Bank", Password: "pin-1", Tags: []string{"uang"}}); err != nil {
		t.Fatal(err)
	}
	lama, _ := v.Add(ctx, ItemData{Name: "Lama"})
	hapus, _ := v.Add(ctx, ItemData{Name: "Hapus"})
	v.Trash(ctx, lama.ID)
	v.Purge(ctx, hapus.ID)
	secret, _ := v.NewTwoFactorSecret()
	if _, err := v.EnableTwoFactor(ctx, testPassword, secret, totp.Code(secret, totp.Step(old.clock.Now()))); err != nil {
		t.Fatal(err)
	}
	if s, err := v.API.BackupNow(ctx); err != nil || s.Problem != "" || s.LastAt == 0 {
		t.Fatalf("backup: %+v, %v", s, err)
	}
	file, err := v.API.LatestBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	old.ts.Close() // the old server is gone

	if _, err := OpenBackup([]byte(file.Content), "salah salah salah"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("open with a wrong password: %v", err)
	}
	b, err := OpenBackup([]byte(file.Content), testPassword)
	if err != nil || b.Items != 1 || b.Trashed != 1 || b.Broken != 0 {
		t.Fatalf("backup = %+v, %v", b, err)
	}

	next := newEnv(t)
	next.clock.Advance(time.Hour)
	if err := Recover(ctx, next.api(), b, "wrong", true); !IsCode(err, api.CodeUnauthorized) {
		t.Fatalf("recover with a wrong setup token: %v", err)
	}
	if err := Recover(ctx, next.api(), b, next.token+"\n", true); err != nil {
		t.Fatal(err)
	}
	if err := Recover(ctx, next.api(), b, next.token, true); !IsCode(err, api.CodeInitialized) {
		t.Fatalf("recover twice: %v", err)
	}
	if _, err := Login(ctx, next.api(), testEmail, testPassword, "", "laptop"); !IsCode(err, api.CodeTOTPRequired) {
		t.Fatalf("two-factor sign-in did not survive: %v", err)
	}
	w, err := Login(ctx, next.api(), testEmail, testPassword, totp.Code(secret, totp.Step(next.clock.Now())), "laptop")
	if err != nil {
		t.Fatal(err)
	}
	mustSync(t, w)
	if got := names(t, w, true); got != "Bank,Lama" {
		t.Errorf("items after the recovery: %s", got)
	}
	bank, err := w.Find("Bank", false)
	if err != nil || bank.Password != "pin-1" || bank.Tags[0] != "uang" {
		t.Fatalf("item after the recovery: %+v, %v", bank, err)
	}
	// Life goes on: changes get new revisions, and the new server makes backups.
	if _, err := w.Update(ctx, bank.ID, ItemData{Name: "Bank", Password: "pin-2"}); err != nil {
		t.Fatal(err)
	}
	if s, err := w.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup on the new server: %+v, %v", s, err)
	}
	if _, err := v.Sync(ctx); err == nil {
		t.Error("control check failed: the old server still answers")
	}
}

func TestBackupFollowsTheMasterPassword(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	mustSync(t, v)
	const next = "kata sandi baru yang panjang"
	if err := v.ChangePassword(ctx, testPassword, next); err != nil {
		t.Fatal(err)
	}
	if s, err := v.API.BackupNow(ctx); err != nil || s.Problem != "" {
		t.Fatalf("backup after a password change: %+v, %v", s, err)
	}
	file, _ := v.API.LatestBackup(ctx)
	if _, err := OpenBackup([]byte(file.Content), testPassword); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("the old password: %v", err)
	}
	if b, err := OpenBackup([]byte(file.Content), next); err != nil || b.Broken != 0 {
		t.Errorf("the new password: %+v, %v", b, err)
	}
}

func TestDamagedAndForeignBackupFiles(t *testing.T) {
	e := newEnv(t)
	e.setup()
	v := e.login("laptop")
	mustSync(t, v)
	item, _ := v.Add(ctx, ItemData{Name: "Satu"})
	v.Add(ctx, ItemData{Name: "Dua"})
	// Swap in a ciphertext that does not belong to the item, as a bad disk might.
	blob := v.State.Items[item.ID].Blob
	blob[len(blob)-1] ^= 1
	if _, err := e.st.UpdateItem(ctx, v.State.UserID, item.ID, blob, 1, 0); err != nil {
		t.Fatal(err)
	}
	v.API.BackupNow(ctx)
	file, _ := v.API.LatestBackup(ctx)
	if b, err := OpenBackup([]byte(file.Content), testPassword); err != nil || b.Items != 2 || b.Broken != 1 {
		t.Errorf("backup with a broken item: %+v, %v", b, err)
	}

	for _, data := range []string{"", "\x89PNG\r\n", `{"items":[]}`} {
		_, err := OpenBackup([]byte(data), testPassword)
		wantFileError(t, err, FileUnknown)
	}
	_, err := OpenBackup([]byte(file.Content[:len(file.Content)-7]), testPassword)
	wantFileError(t, err, FileDamaged)
	export, err := v.Export("sepeda ungu melompati")
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenBackup(export.Data, testPassword)
	wantFileError(t, err, FileIsExport)
	_, err = v.ReadImport([]byte(file.Content), testPassword)
	wantFileError(t, err, FileIsBackup)
}
