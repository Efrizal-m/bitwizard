package server

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/keyring"
	"github.com/Efrizal-m/bitwizard/internal/vaultcrypto"
)

func TestBackupKeyAndBackups(t *testing.T) {
	s, st, _ := newServer(t, false)
	d := signIn(t, s, st)
	var sync api.SyncResponse
	d.expect(200, "", d.send("GET", "/sync", nil, &sync))
	if !sync.BackupKeyNeeded {
		t.Error("the server does not ask for the backup key")
	}
	var status api.BackupStatus
	d.expect(200, "", d.send("POST", "/backup", nil, &status))
	if status.Problem != api.CodeBackupNoKey || status.LastAt != 0 {
		t.Errorf("status without a key: %+v", status)
	}
	d.expect(404, api.CodeNotFound, d.send("GET", "/backup/latest", nil, nil))

	key := bytes.Repeat([]byte{9}, vaultcrypto.KeySize)
	d.expect(400, api.CodeBadRequest, d.send("PUT", "/backup/key", api.BackupKeyRequest{AuthKey: d.key, BackupKey: key[:5]}, nil))
	d.expect(204, "", d.send("PUT", "/backup/key", api.BackupKeyRequest{AuthKey: d.key, BackupKey: key}, nil))
	sync = api.SyncResponse{}
	d.send("GET", "/sync", nil, &sync)
	if sync.BackupKeyNeeded {
		t.Error("the server still asks for the backup key")
	}
	u, _ := st.FirstUser(context.Background())
	if bytes.Contains(u.BackupKey, key) {
		t.Error("the backup key is stored in the clear")
	}

	status = api.BackupStatus{}
	d.expect(200, "", d.send("POST", "/backup", nil, &status))
	if status.Problem != "" || status.LastAt == 0 || status.Drive.Connected {
		t.Errorf("status after a backup: %+v", status)
	}
	var file api.BackupFile
	d.expect(200, "", d.send("GET", "/backup/latest", nil, &file))
	if int64(len(file.Content)) != status.Size || !strings.HasSuffix(file.Name, ".bitwizard") {
		t.Errorf("file %s of %d bytes, status says %d", file.Name, len(file.Content), status.Size)
	}

	// A password change by a client that knows nothing of backups takes the key away, so
	// that no backup is made that the new password cannot open.
	next := api.ChangePasswordRequest{CurrentAuthKey: d.key, KDF: vaultcrypto.NewKDFParams(),
		AuthKey: bytes.Repeat([]byte{8}, vaultcrypto.KeySize), WrappedVaultKey: make([]byte, vaultcrypto.WrappedKeySize)}
	d.expect(204, "", d.send("POST", "/account/password", next, nil))
	d.send("GET", "/backup", nil, &status)
	if status.Problem != api.CodeBackupNoKey {
		t.Errorf("status after a password change without a backup key: %+v", status)
	}
	d.key = next.AuthKey
	next.CurrentAuthKey, next.BackupKey = d.key, key
	d.expect(204, "", d.send("POST", "/account/password", next, nil))
	status = api.BackupStatus{}
	d.send("GET", "/backup", nil, &status)
	if status.Problem != "" {
		t.Errorf("status after a password change with a backup key: %+v", status)
	}
}

func TestBatches(t *testing.T) {
	s, st, _ := newServer(t, false)
	d := signIn(t, s, st)
	item := func() api.CreateItemRequest {
		return api.CreateItemRequest{ID: vaultcrypto.NewID(), Blob: make([]byte, vaultcrypto.Overhead+256)}
	}
	batch := func(n int) (req api.CreateItemsRequest) {
		for range n {
			req.Items = append(req.Items, item())
		}
		return req
	}
	d.expect(400, api.CodeBadRequest, d.send("POST", "/items/batch", batch(0), nil))
	d.expect(400, api.CodeBadRequest, d.send("POST", "/items/batch", batch(api.MaxBatchItems+1), nil))
	broken := batch(3)
	broken.Items[2].ID = "x"
	d.expect(400, api.CodeBadRequest, d.send("POST", "/items/batch", broken, nil))
	twice := batch(2)
	twice.Items[1].ID = twice.Items[0].ID
	d.expect(409, api.CodeExists, d.send("POST", "/items/batch", twice, nil))

	req := batch(2000) // more than fits into an ordinary request
	var made api.CreateItemsResponse
	d.expect(201, "", d.send("POST", "/items/batch", req, &made))
	if len(made.Items) != 2000 || made.Items[0].ID != req.Items[0].ID || made.Items[1999].Rev != 2000 || made.Items[0].Blob != nil {
		t.Errorf("batch answer: %d items, first %+v", len(made.Items), made.Items[0])
	}
	var sync api.SyncResponse
	d.send("GET", "/sync", nil, &sync)
	if sync.LatestRev != 2000 || len(sync.Items) != 2000 {
		t.Errorf("after the batch: %d items at revision %d", len(sync.Items), sync.LatestRev)
	}
}

func snapshot() api.Snapshot {
	snap := api.Snapshot{
		Account: api.SnapshotAccount{
			UserID: vaultcrypto.NewID(), Email: "budi@example.com", KDF: vaultcrypto.NewKDFParams(), Rev: 2,
			AuthHash: vaultcrypto.AuthHash([]byte("key")), WrappedVaultKey: make([]byte, vaultcrypto.WrappedKeySize),
			TwoFactor: &api.SnapshotTwoFactor{Secret: make([]byte, 20), RecoveryCodes: []api.SnapshotRecoveryCode{{Hash: recoveryHash("x")}}},
		},
		Items: []api.Item{{ID: vaultcrypto.NewID(), Rev: 2, Blob: make([]byte, 300)}},
		Drive: &api.DriveConnection{ClientID: "id", RefreshToken: "token"},
	}
	snap.Finish()
	return snap
}

func TestRecover(t *testing.T) {
	s, st, _ := newServer(t, false)
	d := &device{t: t, h: s.Handler()}
	token, err := s.NewSetupToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	try := func(token string, change func(*api.Snapshot)) *http.Response {
		snap := snapshot()
		change(&snap)
		return d.send("POST", "/recover", api.RecoverRequest{SetupToken: token, Snapshot: snap}, nil).Result()
	}
	if res := try("wrong", func(*api.Snapshot) {}); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong setup token: status %d", res.StatusCode)
	}
	for name, change := range map[string]func(*api.Snapshot){
		"newer version":  func(x *api.Snapshot) { x.Version = 3 },
		"no version":     func(x *api.Snapshot) { x.Version = 0 },
		"email":          func(x *api.Snapshot) { x.Account.Email = "Budi@example.com" },
		"user ID":        func(x *api.Snapshot) { x.Account.UserID = "budi" },
		"weak KDF":       func(x *api.Snapshot) { x.Account.KDF.Time = 1 },
		"auth hash":      func(x *api.Snapshot) { x.Account.AuthHash = nil },
		"vault key":      func(x *api.Snapshot) { x.Account.WrappedVaultKey = nil },
		"2FA secret":     func(x *api.Snapshot) { x.Account.TwoFactor.Secret = nil },
		"recovery code":  func(x *api.Snapshot) { x.Account.TwoFactor.RecoveryCodes[0].Hash = []byte("x") },
		"item ID":        func(x *api.Snapshot) { x.Items[0].ID = "x" },
		"item revision":  func(x *api.Snapshot) { x.Items[0].Rev = 3 },
		"item content":   func(x *api.Snapshot) { x.Items[0].Blob = nil },
		"item twice":     func(x *api.Snapshot) { x.Items = append(x.Items, x.Items[0]) },
		"Drive":          func(x *api.Snapshot) { x.Drive.RefreshToken = "" },
		"tombstone item": func(x *api.Snapshot) { x.Items[0].Purged = true },
	} {
		if res := try(token, change); res.StatusCode != http.StatusBadRequest {
			t.Errorf("bad %s: status %d", name, res.StatusCode)
		}
	}
	if n, _ := st.CountUsers(context.Background()); n != 0 {
		t.Fatal("a refused backup created an account")
	}

	if res := try(token, func(*api.Snapshot) {}); res.StatusCode != http.StatusCreated {
		t.Fatalf("recover: status %d", res.StatusCode)
	}
	u, err := st.FirstUser(context.Background())
	if err != nil || u.Rev != 2 {
		t.Fatalf("recovered account: %+v, %v", u, err)
	}
	if _, err := s.ring.Open(keyring.TOTP(u.ID), u.TOTPSecret); err != nil {
		t.Errorf("two-factor secret: %v", err)
	}
	// It works once. After that the server does not even look at the request.
	d.expect(409, api.CodeInitialized, d.send("POST", "/recover", "not a recover request", nil))
	if left, _ := s.NewSetupToken(context.Background()); left != "" {
		t.Error("there is still a setup token")
	}
}

// What a snapshot says about its attachments has to be right before any of them is read.
func TestSnapshotsWithBadAttachments(t *testing.T) {
	with := func(change func(*[]api.SnapshotAttachment)) error {
		snap := snapshot()
		for range 4 {
			snap.Attachments = append(snap.Attachments, api.SnapshotAttachment{ID: vaultcrypto.NewID(), ItemID: snap.Items[0].ID, Size: api.MaxAttachmentSize, CreatedAt: 1})
		}
		change(&snap.Attachments)
		return checkSnapshot(&snap)
	}
	if err := with(func(*[]api.SnapshotAttachment) {}); err != nil {
		t.Fatalf("four large attachments: %v", err)
	}
	for name, change := range map[string]func(*[]api.SnapshotAttachment){
		"ID":        func(a *[]api.SnapshotAttachment) { (*a)[0].ID = "x" },
		"ID twice":  func(a *[]api.SnapshotAttachment) { (*a)[0].ID = (*a)[1].ID },
		"no item":   func(a *[]api.SnapshotAttachment) { (*a)[0].ItemID = vaultcrypto.NewID() },
		"too small": func(a *[]api.SnapshotAttachment) { (*a)[0].Size = vaultcrypto.Overhead - 1 },
		"too large": func(a *[]api.SnapshotAttachment) { (*a)[0].Size++ },
		"too many": func(a *[]api.SnapshotAttachment) {
			for _, x := range slices.Clone(*a)[:2] {
				x.ID = vaultcrypto.NewID()
				*a = append(*a, x)
			}
		},
	} {
		if with(change) == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}
