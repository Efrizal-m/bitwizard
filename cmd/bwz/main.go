// Command bwz is the BitWizard command-line client.
//
// All encryption and decryption happens in this process. The master password is read
// from the terminal without echo, or from BWZ_PASSWORD when there is no terminal.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/totp"
)

var version = "dev"

const usageText = `bwz - BitWizard command-line client

Account
  setup      create the server's account   --server URL --email ADDR [--setup-token-file FILE]
  login      sign this device in           --server URL --email ADDR [--device NAME] [--code CODE]
  logout     sign this device out
  unlock     stop asking for the password  [--minutes N] [--raw]; run: eval "$(bwz unlock)"
  lock       ask for the password again
  passwd     change the master password
  2fa        two-factor sign-in            [status | enable | disable | codes] [--code CODE]
  sessions   list signed-in devices        [--revoke ID | --revoke-all]
  audit      show recent security events   [--limit N]
  notify     show where the server reports [--test]
             sign-ins and failures
  status     show where this device is signed in

Vault
  list       list items                    [--search TEXT] [--tag TAG] [--trash] [--json]
  get        show one item                 REF [--field NAME] [--show] [--json]
  add        add an item                   --name NAME [--username U] [--uri URL]... [--tag T]...
                                           [--generate | --password-stdin] [--notes TEXT]
                                           [--type login|note|card|identity] [--field NAME=VALUE]...
  edit       change an item                REF [same flags as add] [--favorite=true|false]
  history    show an item's former         REF [--show] [--json]
             passwords, use one again,     REF --use N
             or forget them                REF --forget
  files      show an item's files,         REF [--json]
             add some,                     REF --add FILE...
             save one here, or delete it   REF --save N [--out FILE] | --delete N
  rm         move an item to the trash     REF [--purge]
  restore    take an item out of the trash REF
  health     find weak, reused or leaked   [--leaks] [--json]
             passwords
  sync       fetch changes from the server
  generate   print a random password       [--length N] [--no-symbols] [--no-digits]
                                           [--words N] for a passphrase instead

Files
  import     add items from a file         FILE [--dry-run]
             (Bitwarden JSON, Chrome, Edge, Firefox or Safari CSV, or an encrypted export)
  export     write the vault to a file     [--out FILE] [--plain]
  backup     show the server's backups     [--now] [--download FILE]
  recover    set up a new server from a    FILE --server URL [--setup-token-file FILE]
             backup, or test the backup         [--without-drive]
                                           FILE --check

REF is an item's name, its ID, or the first characters of its ID.

Environment
  BWZ_HOME           directory for this device's state (default: your config directory)/bwz
  BWZ_SESSION        set by unlock
  BWZ_PASSWORD       master password, for use without a terminal
  BWZ_NEW_PASSWORD   new master password for passwd, for use without a terminal
  BWZ_FILE_PASSWORD  password of an encrypted export, for use without a terminal
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "bwz:", err)
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usageText)
		return errors.New("no command given")
	}
	ctx := context.Background() // every request to the server has a time limit of its own
	commands := map[string]func(context.Context, []string) error{
		"setup": cmdSetup, "login": cmdLogin, "logout": cmdLogout, "passwd": cmdPasswd,
		"sessions": cmdSessions, "audit": cmdAudit, "notify": cmdNotify, "status": cmdStatus, "list": cmdList,
		"get": cmdGet, "add": cmdAdd, "edit": cmdEdit, "history": cmdHistory, "health": cmdHealth, "rm": cmdRemove, "restore": cmdRestore,
		"sync": cmdSync, "generate": cmdGenerate, "unlock": cmdUnlock, "lock": cmdLock, "2fa": cmdTwoFactor,
		"import": cmdImport, "export": cmdExport, "backup": cmdBackup, "recover": cmdRecover, "files": cmdFiles,
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Print(usageText)
		return nil
	case "version", "--version":
		fmt.Println(version)
		return nil
	}
	cmd, ok := commands[args[0]]
	if !ok {
		return fmt.Errorf("unknown command %q; run `bwz help`", args[0])
	}
	return cmd(ctx, args[1:])
}

// ---- shared helpers ----

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

var errNoRef = errors.New("which item? give its name or ID")

// parse lets the item reference come before or after the flags.
func parse(fs *flag.FlagSet, args []string, wantRef bool) (string, error) {
	ref := ""
	if wantRef && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		ref, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if wantRef && ref == "" && fs.NArg() == 1 {
		ref = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return "", fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if wantRef && ref == "" {
		return "", errNoRef
	}
	return ref, nil
}

func isSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

func statePath() (string, error) {
	if home := os.Getenv("BWZ_HOME"); home != "" {
		return filepath.Join(home, "state.json"), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "bwz", "state.json"), nil
}

func loadState() (*client.State, string, error) {
	path, err := statePath()
	if err != nil {
		return nil, "", err
	}
	st, err := client.LoadState(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", errors.New("this device is not signed in; run `bwz login --server URL --email ADDRESS`")
	}
	return st, path, err
}

func readSecret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("no terminal to ask on")
	}
	fmt.Fprint(os.Stderr, prompt)
	raw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(raw), err
}

func masterPassword() (string, error) {
	if pw := os.Getenv("BWZ_PASSWORD"); pw != "" {
		return pw, nil
	}
	pw, err := readSecret("Master password: ")
	if err != nil {
		return "", fmt.Errorf("%w; set BWZ_PASSWORD to run without a terminal", err)
	}
	if pw == "" {
		return "", errors.New("empty master password")
	}
	return pw, nil
}

func newMasterPassword(envVar, email string) (string, error) {
	pw := os.Getenv(envVar)
	if pw == "" {
		first, err := readSecret("New master password: ")
		if err != nil {
			return "", fmt.Errorf("%w; set %s to run without a terminal", err, envVar)
		}
		second, err := readSecret("Repeat it: ")
		if err != nil {
			return "", err
		}
		if first != second {
			return "", errors.New("the two entries differ")
		}
		pw = first
	}
	return pw, client.CheckMasterPassword(pw, email)
}

// session is an unlocked vault plus where its state lives on disk.
type session struct {
	v        *client.Vault
	path     string
	password string // empty if `bwz unlock` made asking unnecessary
}

func (s *session) save() error { return s.v.State.Save(s.path) }

// masterPassword returns the master password for the operations that always need it.
func (s *session) masterPassword() (string, error) {
	if s.password != "" {
		return s.password, nil
	}
	pw, err := masterPassword()
	if err != nil {
		return "", err
	}
	s.password = pw
	return pw, s.v.CheckPassword(pw)
}

// open unlocks the saved vault and syncs it. Commands that only read may fall back
// to the local copy when the server cannot be reached.
func open(ctx context.Context, needServer bool) (*session, error) {
	st, path, err := loadState()
	if err != nil {
		return nil, err
	}
	a, err := client.NewAPI(st.Server, st.Insecure)
	if err != nil {
		return nil, err
	}
	v := client.Open(a, st)
	s := &session{v: v, path: path}
	if !takeover(v, path) {
		pw, err := masterPassword()
		if err != nil {
			return nil, err
		}
		if err := v.Unlock(pw); err != nil {
			return nil, err
		}
		s.password = pw
	}
	switch _, err := v.Sync(ctx); {
	case err == nil:
		return s, s.save()
	case client.IsUnreachable(err) && !needServer:
		fmt.Fprintln(os.Stderr, "bwz: server unreachable; showing the copy from the last sync")
		return s, nil
	case client.IsCode(err, api.CodeUnauthorized):
		return nil, errors.New("this device's session has expired or was revoked; run `bwz login` again")
	default:
		return nil, err
	}
}

// masked stands in for a secret.
const masked = "********"

func when(ms int64) string { return time.UnixMilli(ms).Local().Format("2006-01-02 15:04") }

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// ---- account commands ----

func cmdSetup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	server := fs.String("server", "", "server URL")
	email := fs.String("email", "", "account email")
	token := fs.String("setup-token", "", "setup token (prefer --setup-token-file)")
	tokenFile := fs.String("setup-token-file", "", "file holding the setup token")
	insecure := fs.Bool("insecure", false, "allow plain http to a non-loopback server")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	if *server == "" || *email == "" {
		return errors.New("setup needs --server and --email")
	}
	a, err := client.NewAPI(*server, *insecure)
	if err != nil {
		return err
	}
	tok, err := setupToken(*token, *tokenFile)
	if err != nil {
		return err
	}
	pw, err := newMasterPassword("BWZ_PASSWORD", *email)
	if err != nil {
		return err
	}
	if err := client.Setup(ctx, a, *email, pw, tok); err != nil {
		return err
	}
	fmt.Println("Account created.")
	fmt.Println("A forgotten master password cannot be recovered. Write it down and keep it somewhere offline.")
	fmt.Printf("Next: bwz login --server %s --email %s\n", a.BaseURL, *email)
	return nil
}

func cmdLogin(ctx context.Context, args []string) error {
	host, _ := os.Hostname()
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	server := fs.String("server", "", "server URL")
	email := fs.String("email", "", "account email")
	device := fs.String("device", host, "name shown for this device in the session list")
	code := fs.String("code", "", "two-factor code, recovery code, or sign-in code from the web vault, if the account needs one")
	insecure := fs.Bool("insecure", false, "allow plain http to a non-loopback server")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	if *server == "" || *email == "" {
		return errors.New("login needs --server and --email")
	}
	path, err := statePath()
	if err != nil {
		return err
	}
	a, err := client.NewAPI(*server, *insecure)
	if err != nil {
		return err
	}
	pw, err := masterPassword()
	if err != nil {
		return err
	}
	v, err := client.Login(ctx, a, *email, pw, api.SecondFactor{Code: *code}, *device)
	if ae := (*client.APIError)(nil); errors.As(err, &ae) && ae.Code == api.CodeTOTPRequired {
		typed, codeErr := readCode("", codePrompt(ae.Factors == nil || ae.Factors.App))
		if codeErr != nil {
			return codeErr
		}
		v, err = client.Login(ctx, a, *email, pw, api.SecondFactor{Code: typed}, *device)
	}
	if err != nil {
		return err
	}
	// Signing in again replaces this device's session, so retire the old one.
	if old, err := client.LoadState(path); err == nil {
		if oldAPI, err := client.NewAPI(old.Server, old.Insecure); err == nil {
			client.Open(oldAPI, old).Logout(ctx)
		}
	}
	os.Remove(unlockedPath(path))
	v.State.Insecure = *insecure
	if _, err := v.Sync(ctx); err != nil {
		return err
	}
	if err := v.State.Save(path); err != nil {
		return err
	}
	fmt.Printf("Signed in to %s as %s. %d items.\n", a.BaseURL, v.State.Email, len(v.State.Items))
	return nil
}

func cmdLogout(ctx context.Context, args []string) error {
	st, path, err := loadState()
	if err != nil {
		return err
	}
	if a, err := client.NewAPI(st.Server, st.Insecure); err == nil {
		if err := client.Open(a, st).Logout(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "bwz: could not revoke the session on the server:", err)
		}
	}
	os.Remove(unlockedPath(path))
	if err := os.Remove(path); err != nil {
		return err
	}
	fmt.Println("Signed out. The local copy of the vault was removed.")
	return nil
}

func cmdPasswd(ctx context.Context, args []string) error {
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	current, err := s.masterPassword()
	if err != nil {
		return err
	}
	next, err := newMasterPassword("BWZ_NEW_PASSWORD", s.v.State.Email)
	if err != nil {
		return err
	}
	if err := s.v.ChangePassword(ctx, current, next); err != nil {
		return err
	}
	if err := s.save(); err != nil {
		return err
	}
	fmt.Println("Master password changed. Every other device has been signed out.")
	return nil
}

func cmdSessions(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sessions", flag.ContinueOnError)
	revoke := fs.String("revoke", "", "sign out the session with this ID (or ID prefix)")
	revokeAll := fs.Bool("revoke-all", false, "sign out every device, including this one")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	st, path, err := loadState()
	if err != nil {
		return err
	}
	a, err := client.NewAPI(st.Server, st.Insecure)
	if err != nil {
		return err
	}
	a.Token = st.SessionToken
	if *revokeAll {
		if err := a.RevokeAllSessions(ctx); err != nil {
			return err
		}
		os.Remove(path)
		os.Remove(unlockedPath(path))
		fmt.Println("Every device has been signed out, including this one.")
		return nil
	}
	list, err := a.Sessions(ctx)
	if err != nil {
		return err
	}
	if *revoke != "" {
		var hit []api.Session
		for _, x := range list {
			if strings.HasPrefix(x.ID, *revoke) {
				hit = append(hit, x)
			}
		}
		if len(hit) != 1 {
			return fmt.Errorf("%q matches %d sessions", *revoke, len(hit))
		}
		if err := a.RevokeSession(ctx, hit[0].ID); err != nil {
			return err
		}
		fmt.Printf("Signed out %s.\n", hit[0].DeviceName)
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tDEVICE\tLAST SEEN\tADDRESS\t")
	for _, x := range list {
		mark := ""
		if x.Current {
			mark = "(this device)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", x.ID[:8], x.DeviceName, when(x.LastSeenAt), x.IP, mark)
	}
	return w.Flush()
}

func cmdAudit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	limit := fs.Int("limit", 30, "number of events")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	st, _, err := loadState()
	if err != nil {
		return err
	}
	a, err := client.NewAPI(st.Server, st.Insecure)
	if err != nil {
		return err
	}
	a.Token = st.SessionToken
	events, err := a.Audit(ctx, *limit)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tEVENT\tADDRESS\tDETAIL")
	for _, e := range events {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", when(e.At), e.Type, e.IP, e.Detail)
	}
	return w.Flush()
}

func cmdStatus(ctx context.Context, args []string) error {
	st, path, err := loadState()
	if err != nil {
		return err
	}
	fmt.Printf("Server:  %s\nAccount: %s\nItems:   %d (local copy, revision %d)\nState:   %s\n", st.Server, st.Email, len(st.Items), st.LastRev, path)
	a, err := client.NewAPI(st.Server, st.Insecure)
	if err != nil {
		return err
	}
	if remote, err := a.Status(ctx); err != nil {
		fmt.Println("Reachable: no -", err)
	} else {
		fmt.Printf("Reachable: yes (server version %s)\n", remote.Version)
	}
	return nil
}

// ---- vault commands ----

func cmdSync(ctx context.Context, args []string) error {
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	fmt.Printf("Up to date. %d items at revision %d.\n", len(s.v.State.Items), s.v.State.LastRev)
	return nil
}

func cmdList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	search := fs.String("search", "", "only items whose name, username or URL contains this text")
	tag := fs.String("tag", "", "only items with this tag")
	trash := fs.Bool("trash", false, "show the trash instead")
	asJSON := fs.Bool("json", false, "print decrypted items as JSON, secrets included")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	s, err := open(ctx, false)
	if err != nil {
		return err
	}
	all, err := s.v.Entries(*trash)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bwz: some items could not be decrypted:", err)
	}
	needle := strings.ToLower(*search)
	shown := []client.Entry{}
	for _, e := range all {
		if *trash != (e.DeletedAt != nil) {
			continue
		}
		hay := strings.ToLower(e.Name + "\n" + e.Hint() + "\n" + strings.Join(e.URIs, "\n"))
		tagged := *tag == ""
		for _, t := range e.Tags {
			tagged = tagged || strings.EqualFold(t, *tag)
		}
		if tagged && strings.Contains(hay, needle) {
			shown = append(shown, e)
		}
	}
	if *asJSON {
		return printJSON(shown)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tDETAIL\tTAGS\tCHANGED")
	for _, e := range shown {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.ID[:8], e.Name, e.Hint(), strings.Join(e.Tags, ","), when(e.UpdatedAt))
	}
	return w.Flush()
}

func cmdGet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	field := fs.String("field", "", "print only this field: password, username, code (the current two-factor code), uri, notes, totp (its secret), name, id, a custom field, or a part of a card or an identity ("+partNames()+")")
	show := fs.Bool("show", false, "show secrets instead of masking them")
	asJSON := fs.Bool("json", false, "print the decrypted item as JSON, secrets included")
	ref, err := parse(fs, args, true)
	if err != nil {
		return err
	}
	s, err := open(ctx, false)
	if err != nil {
		return err
	}
	e, err := s.v.Find(ref, true)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(e)
	}
	if strings.EqualFold(*field, "code") && e.TOTP != "" {
		now, err := totp.Now(e.TOTP, time.Now())
		if err != nil {
			return err
		}
		fmt.Println(now.Code)
		return nil
	}
	if *field != "" {
		values := map[string]string{
			"password": e.Password, "username": e.Username, "notes": e.Notes, "totp": e.TOTP,
			"name": e.Name, "id": e.ID, "uri": strings.Join(e.URIs, "\n"), "tags": strings.Join(e.Tags, ","),
		}
		for _, p := range client.Parts[e.Type] {
			values[p.Key] = e.Shown(p.Key)
		}
		v, ok := values[strings.ToLower(*field)]
		for _, f := range e.Fields {
			if !ok && strings.EqualFold(f.Name, *field) {
				v, ok = f.Value, true
			}
		}
		if !ok {
			return fmt.Errorf("item has no field %q", *field)
		}
		fmt.Println(v)
		return nil
	}
	mask := func(secret string) string {
		if secret == "" || *show {
			return secret
		}
		return masked + " (use --show or --field)"
	}
	code := ""
	if now, err := totp.Now(e.TOTP, time.Now()); err == nil {
		code = fmt.Sprintf("%s (%d seconds left)", now.Code, time.Until(time.UnixMilli(now.Until))/time.Second+1)
	} else if e.TOTP != "" {
		code = err.Error()
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "Name:\t%s\nType:\t%s\nID:\t%s\n", e.Name, e.Type, e.ID)
	for _, p := range client.Parts[e.Type] {
		value := e.Shown(p.Key)
		if p.Hidden {
			value = mask(value)
		}
		if value != "" {
			fmt.Fprintf(w, "%s:\t%s\n", p.Label, strings.ReplaceAll(value, "\n", ", "))
		}
	}
	for _, row := range [][2]string{
		{"Username", e.Username}, {"Password", mask(e.Password)}, {"URL", strings.Join(e.URIs, ", ")},
		{"Code", code}, {"TOTP", mask(e.TOTP)}, {"Tags", strings.Join(e.Tags, ", ")}, {"Notes", e.Notes},
	} {
		if row[1] != "" {
			fmt.Fprintf(w, "%s:\t%s\n", row[0], row[1])
		}
	}
	for _, f := range e.Fields {
		v := f.Value
		if f.Hidden {
			v = mask(v)
		}
		fmt.Fprintf(w, "%s:\t%s\n", f.Name, v)
	}
	fmt.Fprintf(w, "Changed:\t%s\n", when(e.UpdatedAt))
	if n := len(e.History); n > 0 {
		fmt.Fprintf(w, "Former passwords:\t%d (see bwz history)\n", n)
	}
	if n := len(e.Attachments); n > 0 {
		fmt.Fprintf(w, "Files:\t%d (see bwz files)\n", n)
	}
	if e.DeletedAt != nil {
		fmt.Fprintf(w, "In trash since:\t%s\n", when(*e.DeletedAt))
	}
	return w.Flush()
}

// partNames lists what cards and identities have, for the help texts.
func partNames() string {
	var out []string
	for _, kind := range []string{client.TypeCard, client.TypeIdentity} {
		for _, p := range client.Parts[kind] {
			out = append(out, p.Key)
		}
	}
	return strings.Join(out, ", ")
}

// itemFlags are the flags shared by add and edit.
type itemFlags struct {
	fs                          *flag.FlagSet
	name, username, notes, totp *string
	kind                        *string
	uris, tags, fields          listFlag
	note, generate, stdin, show *bool
	length                      *int
	favorite                    *bool
}

func newItemFlags(cmd string) *itemFlags {
	f := &itemFlags{fs: flag.NewFlagSet(cmd, flag.ContinueOnError)}
	f.name = f.fs.String("name", "", "item name")
	f.username = f.fs.String("username", "", "username")
	f.notes = f.fs.String("notes", "", "free-form notes")
	f.totp = f.fs.String("totp", "", "TOTP secret, as base32 text or an otpauth:// address")
	f.fs.Var(&f.uris, "uri", "URL the login belongs to (repeatable)")
	f.fs.Var(&f.tags, "tag", "tag (repeatable)")
	f.fs.Var(&f.fields, "field", "custom hidden field as name=value, or a part of a card or an identity: "+partNames()+" (repeatable)")
	f.kind = f.fs.String("type", client.TypeLogin, "what kind of item this is: login, note, card or identity")
	f.note = f.fs.Bool("note", false, "the same as --type note")
	f.generate = f.fs.Bool("generate", false, "generate a random password")
	f.length = f.fs.Int("length", 20, "length of the generated password")
	f.stdin = f.fs.Bool("password-stdin", false, "read the item's password from standard input")
	f.show = f.fs.Bool("show", false, "print the generated password")
	f.favorite = f.fs.Bool("favorite", false, "mark as favourite")
	return f
}

// apply copies the flags that were given onto d. For a new item, the password is
// asked for interactively when no other source was named.
func (f *itemFlags) apply(d *client.ItemData, isNew bool) error {
	set := func(name string) bool { return isSet(f.fs, name) }
	if set("name") {
		d.Name = *f.name
	}
	if set("username") {
		d.Username = *f.username
	}
	if set("notes") {
		d.Notes = *f.notes
	}
	if set("totp") {
		if d.TOTP = strings.TrimSpace(*f.totp); !strings.Contains(d.TOTP, "://") {
			d.TOTP = strings.ToUpper(strings.ReplaceAll(d.TOTP, " ", ""))
		}
		if _, err := totp.ParseKey(d.TOTP); err != nil && d.TOTP != "" {
			return err
		}
	}
	if set("uri") {
		d.URIs = f.uris
	}
	if set("tag") {
		d.Tags = f.tags
	}
	if set("favorite") {
		d.Favorite = *f.favorite
	}
	if set("type") {
		d.Type = *f.kind
	}
	if set("note") && *f.note {
		d.Type = client.TypeNote
	}
	var custom []client.Field
	for _, kv := range f.fields {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return fmt.Errorf("--field %q is not name=value", kv)
		}
		if !d.SetPart(k, v) {
			custom = append(custom, client.Field{Name: k, Value: v, Hidden: true})
		}
	}
	if custom != nil {
		d.Fields = custom
	}
	switch {
	case *f.generate && *f.stdin:
		return errors.New("--generate and --password-stdin exclude each other")
	case *f.generate:
		pw, err := client.GeneratePassword(client.GenOptions{Length: *f.length})
		if err != nil {
			return err
		}
		d.Password = pw
	case *f.stdin:
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return fmt.Errorf("reading the password from standard input: %w", err)
		}
		d.Password = strings.TrimRight(line, "\r\n")
	case isNew && d.Type == client.TypeLogin && term.IsTerminal(int(os.Stdin.Fd())):
		pw, err := readSecret("Password for this item (leave empty for none): ")
		if err != nil {
			return err
		}
		d.Password = pw
	}
	return nil
}

func cmdAdd(ctx context.Context, args []string) error {
	f := newItemFlags("add")
	if _, err := parse(f.fs, args, false); err != nil {
		return err
	}
	if *f.name == "" {
		return errors.New("add needs --name")
	}
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	d := client.ItemData{Type: client.TypeLogin}
	if err := f.apply(&d, true); err != nil {
		return err
	}
	e, err := s.v.Add(ctx, d)
	if err != nil {
		return err
	}
	if err := s.save(); err != nil {
		return err
	}
	fmt.Printf("Added %s (%s).\n", e.Name, e.ID[:8])
	if *f.generate && *f.show {
		fmt.Println(e.Password)
	}
	return nil
}

func cmdEdit(ctx context.Context, args []string) error {
	f := newItemFlags("edit")
	ref, err := parse(f.fs, args, true)
	if err != nil {
		return err
	}
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	e, err := s.v.Find(ref, false)
	if err != nil {
		return err
	}
	d := e.ItemData
	if err := f.apply(&d, false); err != nil {
		return err
	}
	updated, err := s.v.Update(ctx, e.ID, d)
	if saveErr := s.save(); err == nil { // on a conflict the refreshed copy is still worth keeping
		err = saveErr
	}
	if err != nil {
		return err
	}
	fmt.Printf("Updated %s (%s).\n", updated.Name, updated.ID[:8])
	if *f.generate && *f.show {
		fmt.Println(updated.Password)
	}
	return nil
}

func cmdHistory(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	show := fs.Bool("show", false, "show the passwords instead of masking them")
	asJSON := fs.Bool("json", false, "print the former passwords as JSON, readable")
	use := fs.Int("use", 0, "make former password number `N` the current one again")
	forget := fs.Bool("forget", false, "remove all former passwords of this item")
	ref, err := parse(fs, args, true)
	if err != nil {
		return err
	}
	if isSet(fs, "use") && *forget {
		return errors.New("--use and --forget exclude each other")
	}
	changes := isSet(fs, "use") || *forget
	s, err := open(ctx, changes)
	if err != nil {
		return err
	}
	e, err := s.v.Find(ref, !changes)
	if err != nil {
		return err
	}
	if changes {
		done := "Removed the former passwords of %s.\n"
		if *forget {
			_, err = s.v.ForgetHistory(ctx, e.ID)
		} else {
			if *use < 1 || *use > len(e.History) {
				return fmt.Errorf("%s has %d former passwords; there is no number %d", e.Name, len(e.History), *use)
			}
			done = "%s has its former password again. The one it replaces is number 1 in the history now.\n"
			old := e.History[*use-1].Password
			_, err = s.v.Change(ctx, e.ID, func(d *client.ItemData) { d.Password = old })
		}
		if saveErr := s.save(); err == nil {
			err = saveErr
		}
		if err == nil {
			fmt.Printf(done, e.Name)
		}
		return err
	}
	if *asJSON {
		return printJSON(append([]client.OldPassword{}, e.History...)) // an empty list rather than null
	}
	if len(e.History) == 0 {
		fmt.Printf("%s has no former passwords.\n", e.Name)
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NUMBER\tREPLACED\tPASSWORD")
	for i, old := range e.History {
		password, replaced := masked, "unknown"
		if *show {
			password = old.Password
		}
		if old.ReplacedAt != 0 {
			replaced = when(old.ReplacedAt)
		}
		fmt.Fprintf(w, "%d\t%s\t%s\n", i+1, replaced, password)
	}
	return w.Flush()
}

func cmdRemove(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "erase the item for good instead of moving it to the trash")
	ref, err := parse(fs, args, true)
	if err != nil {
		return err
	}
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	e, err := s.v.Find(ref, *purge)
	if err != nil {
		return err
	}
	op, done := s.v.Trash, "Moved %s to the trash. It can be restored for 30 days.\n"
	if *purge {
		op, done = s.v.Purge, "Erased %s for good.\n"
	}
	err = op(ctx, e.ID)
	if saveErr := s.save(); err == nil {
		err = saveErr
	}
	if err != nil {
		return err
	}
	fmt.Printf(done, e.Name)
	return nil
}

func cmdRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	ref, err := parse(fs, args, true)
	if err != nil {
		return err
	}
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	e, err := s.v.Find(ref, true)
	if err != nil {
		return err
	}
	err = s.v.Restore(ctx, e.ID)
	if saveErr := s.save(); err == nil {
		err = saveErr
	}
	if err != nil {
		return err
	}
	fmt.Printf("Restored %s.\n", e.Name)
	return nil
}

func cmdGenerate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	o := client.GenOptions{}
	fs.IntVar(&o.Length, "length", 20, "password length")
	fs.BoolVar(&o.NoSymbols, "no-symbols", false, "leave out symbols")
	fs.BoolVar(&o.NoDigits, "no-digits", false, "leave out digits")
	fs.BoolVar(&o.NoUpper, "no-upper", false, "leave out upper-case letters")
	fs.BoolVar(&o.NoLower, "no-lower", false, "leave out lower-case letters")
	words := fs.Int("words", 0, "generate a passphrase of this many words instead (4 to 12)")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	var pw string
	var err error
	if isSet(fs, "words") {
		pw, err = client.GeneratePassphrase(*words)
	} else {
		pw, err = client.GeneratePassword(o)
	}
	if err != nil {
		return err
	}
	fmt.Println(pw)
	return nil
}
