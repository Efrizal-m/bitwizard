package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"

	"github.com/Efrizal-m/bitwizard/internal/api"
	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/totp"
)

// readCode asks for a two-factor code unless one was given on the command line.
func readCode(given, prompt string) (string, error) {
	if given != "" {
		return given, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("a two-factor code is needed; pass --code")
	}
	fmt.Fprint(os.Stderr, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return "", err
	}
	if line = strings.TrimSpace(line); line == "" {
		return "", errors.New("no code given")
	}
	return line, nil
}

// codePrompt asks for a second factor. app tells whether the account has an authenticator app.
func codePrompt(app bool) string {
	if app {
		return "Two-factor code, or a recovery code: "
	}
	return `This account has passkeys, which work in the web vault only. There, under Akun,
Verifikasi dua langkah, press "Buat kode" for a code that works here.
That code, or a recovery code: `
}

func cmdTwoFactor(ctx context.Context, args []string) error {
	action := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("2fa "+action, flag.ContinueOnError)
	code := fs.String("code", "", "two-factor code, recovery code, or sign-in code from the web vault")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	status, err := s.v.API.TwoFactor(ctx)
	if err != nil {
		return err
	}
	switch action {
	case "status":
		printTwoFactor(status)
		return nil
	case "enable":
		if status.App {
			return errors.New("there is an authenticator app already")
		}
	case "disable", "codes":
		if !status.Enabled {
			return errors.New("two-factor sign-in is not on")
		}
	default:
		return fmt.Errorf("unknown action %q; use status, enable, disable or codes", action)
	}

	pw, err := s.masterPassword()
	if err != nil {
		return err
	}
	if action == "enable" {
		return enableTwoFactor(ctx, s, pw, *code, status.Enabled)
	}
	c, err := readCode(*code, codePrompt(status.App))
	if err != nil {
		return err
	}
	second := api.SecondFactor{Code: c}
	if action == "disable" {
		if err := s.v.DisableTwoFactor(ctx, pw, second); err != nil {
			return err
		}
		fmt.Println("Two-factor sign-in is off.")
		return nil
	}
	codes, err := s.v.NewRecoveryCodes(ctx, pw, second)
	if err != nil {
		return err
	}
	printRecoveryCodes(codes)
	return nil
}

func printTwoFactor(status api.TwoFactorStatus) {
	if !status.Enabled {
		fmt.Println("Two-factor sign-in is off. Turn it on with `bwz 2fa enable`, or with a passkey in the web vault.")
		return
	}
	fmt.Printf("Two-factor sign-in is on. %d recovery codes left.\n\n", status.RecoveryCodesLeft)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if status.App {
		fmt.Fprintln(w, "Authenticator app")
	}
	for _, p := range status.Passkeys {
		used := "never used"
		if p.UsedAt != 0 {
			used = "last used " + when(p.UsedAt)
		}
		fmt.Fprintf(w, "Passkey\t%s\t%s\t%s\n", p.Name, p.Origin, used)
	}
	w.Flush()
}

// enableTwoFactor adds an authenticator app. If there are passkeys, that takes a code too.
func enableTwoFactor(ctx context.Context, s *session, pw, code string, passkeys bool) error {
	var second api.SecondFactor
	if passkeys {
		var err error
		if second.Code, err = readCode(code, codePrompt(false)); err != nil {
			return err
		}
	}
	secret, url := s.v.NewTwoFactorSecret()
	fmt.Println("Scan this with an authenticator app, or enter the key by hand:")
	fmt.Println()
	if err := printQR(url); err != nil {
		return err
	}
	fmt.Printf("\n  %s\n\n", grouped(totp.Encode(secret)))
	c, err := readCode("", "Code that the app shows now: ")
	if err != nil {
		return err
	}
	codes, err := s.v.EnableTwoFactor(ctx, pw, secret, c, second)
	if err != nil {
		return err
	}
	if len(codes) == 0 {
		fmt.Println("The app can be used now. Your recovery codes stay the same.")
		return nil
	}
	fmt.Println("Two-factor sign-in is on.")
	printRecoveryCodes(codes)
	return nil
}

func printRecoveryCodes(codes []string) {
	fmt.Println("\nRecovery codes. Each works once, in place of the app or a passkey. Write them down and")
	fmt.Println("keep them with your master password, offline. They are not shown again.")
	fmt.Println()
	for _, c := range codes {
		fmt.Println("  " + c)
	}
}

func grouped(s string) string {
	var b strings.Builder
	for i, c := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// printQR draws a QR code with two modules per character, dark on light whatever the
// colours of the terminal are.
func printQR(text string) error {
	rows, err := client.QRCode(text)
	if err != nil {
		return err
	}
	const margin = 4
	size := len(rows)
	dark := func(x, y int) bool {
		x, y = x-margin, y-margin
		return x >= 0 && y >= 0 && x < size && y < size && rows[y][x]
	}
	for y := 0; y < size+2*margin; y += 2 {
		fmt.Print("  \x1b[30;107m")
		for x := range size + 2*margin {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				fmt.Print("█")
			case top:
				fmt.Print("▀")
			case bottom:
				fmt.Print("▄")
			default:
				fmt.Print(" ")
			}
		}
		fmt.Println("\x1b[0m")
	}
	return nil
}
