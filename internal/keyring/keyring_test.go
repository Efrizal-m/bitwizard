package keyring

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeySurvivesARestartAndIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.key")
	first, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v, %v", info, err)
	}
	sealed, err := first.Seal("totp", []byte("rahasia"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := second.Open("totp", sealed); err != nil || string(got) != "rahasia" {
		t.Fatalf("after a restart: %q, %v", got, err)
	}
	if _, err := second.Open("drive", sealed); err == nil {
		t.Error("a secret opened under another name")
	}
	other, _ := Load(filepath.Join(t.TempDir(), "server.key"))
	if _, err := other.Open("totp", sealed); err == nil {
		t.Error("a secret opened with another server's key")
	}
	os.WriteFile(path, []byte("short"), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("a damaged key file was accepted")
	}
}
