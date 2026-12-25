package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Efrizal-m/bitwizard/internal/client"
)

const envFilePassword = "BWZ_FILE_PASSWORD"

// filePassword returns the password of an encrypted export.
func filePassword(isNew bool) (string, error) {
	if pw := os.Getenv(envFilePassword); pw != "" {
		return pw, nil
	}
	first, err := readSecret("Password for the export file: ")
	if err != nil {
		return "", fmt.Errorf("%w; set %s to run without a terminal", err, envFilePassword)
	}
	if !isNew {
		return first, nil
	}
	second, err := readSecret("Repeat it: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the two entries differ")
	}
	return first, client.CheckMasterPassword(first)
}

// parseFile is parse for commands that take a file name instead of an item.
func parseFile(fs *flag.FlagSet, args []string) (string, error) {
	name, err := parse(fs, args, true)
	if errors.Is(err, errNoRef) {
		err = errors.New("which file? give its name")
	}
	return name, err
}

func hasFileCode(err error, code string) bool {
	var fe *client.FileError
	return errors.As(err, &fe) && fe.Code == code
}

func cmdImport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "only show what would be imported")
	name, err := parseFile(fs, args)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	im, err := s.v.ReadImport(data, "")
	if hasFileCode(err, client.FileNeedsPassword) {
		pw, pwErr := filePassword(false)
		if pwErr != nil {
			return pwErr
		}
		if im, err = s.v.ReadImport(data, pw); errors.Is(err, client.ErrWrongPassword) {
			return errors.New("wrong password for this export")
		}
	}
	if err != nil {
		return err
	}
	fmt.Printf("To import: %d logins, %d cards, %d identities and %d notes.\n", im.Logins, im.Cards, im.Identities, im.Notes)
	if im.Files > 0 {
		fmt.Printf("They have %d files.\n", im.Files)
	}
	if im.FilesBroken > 0 {
		fmt.Printf("%d files are damaged and are left out.\n", im.FilesBroken)
	}
	if im.Converted > 0 {
		fmt.Printf("%d of the notes were keys, bank accounts or similar; their contents became fields.\n", im.Converted)
	}
	if im.Duplicates > 0 {
		fmt.Printf("%d left out because the vault has them already.\n", im.Duplicates)
	}
	if len(im.TooLarge) > 0 {
		fmt.Printf("Left out because they are too large: %s\n", strings.Join(im.TooLarge, ", "))
	}
	if len(im.Passkeys) > 0 {
		fmt.Printf("Passkeys cannot be imported. They stay behind for: %s\n", strings.Join(im.Passkeys, ", "))
	}
	if *dryRun || len(im.Items) == 0 {
		return nil
	}
	n, err := s.v.Import(ctx, im, func(up *client.Upload) error { return up.Send(ctx, s.v.API) })
	if saveErr := s.save(); err == nil {
		err = saveErr
	}
	if err != nil {
		return fmt.Errorf("%d items were imported, then: %w", n, err)
	}
	fmt.Printf("Imported %d items.\n", n)
	if im.Source != client.SourceBitwizard {
		fmt.Printf("%s holds your passwords in readable form. Delete it once you have checked the result.\n", name)
	}
	return nil
}

func cmdExport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	out := fs.String("out", "", "file to write, or - for standard output (default: a name with today's date)")
	plain := fs.Bool("plain", false, "write a readable file in Bitwarden's JSON format instead of an encrypted one")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	s, err := open(ctx, false)
	if err != nil {
		return err
	}
	if _, err := s.masterPassword(); err != nil {
		return err
	}
	var ex *client.Export
	suffix := ".bitwizard"
	if *plain {
		suffix = ".json"
		ex, err = s.v.ExportPlain()
	} else {
		pw, pwErr := filePassword(true)
		if pwErr != nil {
			return pwErr
		}
		ex, err = s.v.Export(pw, func(id string) ([]byte, error) { return s.v.API.Attachment(ctx, id) })
	}
	if err != nil {
		return err
	}
	name := *out
	if name == "" {
		name = "bitwizard-export-" + time.Now().Format("2006-01-02") + suffix
	}
	if name == "-" {
		if _, err := os.Stdout.Write(ex.Data); err != nil {
			return err
		}
	} else if err := writeNew(name, ex.Data); err != nil {
		return err
	}
	if err := s.v.ReportExport(ctx, !*plain); err != nil {
		fmt.Fprintln(os.Stderr, "bwz: the export is not in the server's log:", err)
	}
	fmt.Fprintf(os.Stderr, "Exported %d items to %s.\n", ex.Items, map[bool]string{true: "standard output", false: name}[name == "-"])
	if ex.Broken > 0 {
		fmt.Fprintf(os.Stderr, "%d items could not be decrypted and are missing.\n", ex.Broken)
	}
	if ex.Files > 0 {
		fmt.Fprintf(os.Stderr, "Their %d files are in it as well.\n", ex.Files)
	}
	if ex.FilesMissing > 0 {
		reason := "the server cannot be reached, or they are damaged"
		if *plain {
			reason = "the format has no place for them; save them with `bwz files`"
		}
		fmt.Fprintf(os.Stderr, "%d files of the items are missing: %s.\n", ex.FilesMissing, reason)
	}
	if *plain {
		fmt.Fprintln(os.Stderr, "Anyone who gets this file can read every password in it. Delete it when you are done.")
	}
	return nil
}

// writeNew writes a file that only this user can read, and never over an existing one.
func writeNew(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdBackup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	now := fs.Bool("now", false, "make the server write a backup now")
	download := fs.String("download", "", "save the newest backup, still encrypted, to this file")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	status, err := s.v.API.Backup(ctx)
	if err == nil && *now {
		status, err = s.v.API.BackupNow(ctx)
	}
	if err != nil {
		return err
	}
	if status.LastAt == 0 {
		fmt.Println("Newest backup: none yet")
	} else {
		fmt.Printf("Newest backup: %s (%s)\n", when(status.LastAt), kilobytes(status.Size))
	}
	switch {
	case !status.Drive.Connected:
		fmt.Println("Google Drive:  not connected; do that in the web vault, under Akun")
	case status.Drive.LastAt == 0:
		fmt.Printf("Google Drive:  connected (%s), nothing uploaded yet\n", status.Drive.Account)
	default:
		fmt.Printf("Google Drive:  %s (%s)\n", when(status.Drive.LastAt), status.Drive.Account)
	}
	if *download != "" {
		name, data, err := s.v.API.LatestBackup(ctx)
		if err != nil {
			return err
		}
		if err := writeNew(*download, data); err != nil {
			return err
		}
		fmt.Printf("Saved %s as %s.\n", name, *download)
	}
	if status.Problem != "" {
		return fmt.Errorf("backups are failing since %s: %s (%s)", when(status.ProblemSince), status.ProblemMessage, status.Problem)
	}
	return nil
}

func cmdRecover(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	server := fs.String("server", "", "URL of the new server, which must not have an account yet")
	tokenFile := fs.String("setup-token-file", "", "file holding the new server's setup token")
	insecure := fs.Bool("insecure", false, "allow plain http to a non-loopback server")
	check := fs.Bool("check", false, "only check that the backup can be used")
	withoutDrive := fs.Bool("without-drive", false, "do not take over the connection to Google Drive and the notifications; for a rehearsal while the old server still runs")
	name, err := parseFile(fs, args)
	if err != nil {
		return err
	}
	if *server == "" && !*check {
		return errors.New("recover needs --server, or --check to only test the file")
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "A backup opens with the master password that was valid when it was made.")
	pw, err := masterPassword()
	if err != nil {
		return err
	}
	b, err := client.OpenBackup(data, pw)
	if err != nil {
		return err
	}
	fmt.Printf("Backup of %s from %s: %d items, and %d in the trash.\n", b.Snapshot.Account.Email, when(b.Snapshot.CreatedAt), b.Items, b.Trashed)
	if b.Broken > 0 {
		fmt.Printf("%d of them cannot be decrypted.\n", b.Broken)
	}
	if b.Files+b.FilesBroken > 0 {
		fmt.Printf("They have %d files, of which %d are missing or damaged.\n", b.Files+b.FilesBroken, b.FilesBroken)
	}
	if *check {
		return nil
	}
	a, err := client.NewAPI(*server, *insecure)
	if err != nil {
		return err
	}
	token, err := setupToken("", *tokenFile)
	if err != nil {
		return err
	}
	if err := client.Recover(ctx, a, b, token, !*withoutDrive); err != nil {
		return err
	}
	fmt.Println("The server has taken over the backup. Sign in as before:")
	fmt.Printf("  bwz login --server %s --email %s\n", a.BaseURL, b.Snapshot.Account.Email)
	return nil
}

// setupToken takes the token from a flag or a file, or asks for it.
func setupToken(token, file string) (string, error) {
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return "", err
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 1024))
		if err != nil {
			return "", err
		}
		token = string(raw)
	}
	if strings.TrimSpace(token) != "" {
		return token, nil
	}
	token, err := readSecret("Setup token (from the server's data directory): ")
	if err != nil {
		return "", fmt.Errorf("%w; pass --setup-token-file", err)
	}
	return token, nil
}
