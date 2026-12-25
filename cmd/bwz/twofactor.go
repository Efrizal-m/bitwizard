package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"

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

func cmdTwoFactor(ctx context.Context, args []string) error {
	action := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("2fa "+action, flag.ContinueOnError)
	code := fs.String("code", "", "two-factor code, or a recovery code")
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
		if status.Enabled {
			fmt.Printf("Two-factor sign-in is on. %d recovery codes left.\n", status.RecoveryCodesLeft)
		} else {
			fmt.Println("Two-factor sign-in is off. Turn it on with `bwz 2fa enable`.")
		}
		return nil
	case "enable", "disable", "codes":
		if status.Enabled == (action == "enable") {
			return errors.New("two-factor sign-in is " + map[bool]string{true: "already on", false: "not on"}[status.Enabled])
		}
	default:
		return fmt.Errorf("unknown action %q; use status, enable, disable or codes", action)
	}

	pw, err := s.masterPassword()
	if err != nil {
		return err
	}
	if action == "enable" {
		return enableTwoFactor(ctx, s, pw)
	}
	c, err := readCode(*code, "Two-factor code, or a recovery code: ")
	if err != nil {
		return err
	}
	if action == "disable" {
		if err := s.v.DisableTwoFactor(ctx, pw, c); err != nil {
			return err
		}
		fmt.Println("Two-factor sign-in is off.")
		return nil
	}
	codes, err := s.v.NewRecoveryCodes(ctx, pw, c)
	if err != nil {
		return err
	}
	printRecoveryCodes(codes)
	return nil
}

func enableTwoFactor(ctx context.Context, s *session, pw string) error {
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
	codes, err := s.v.EnableTwoFactor(ctx, pw, secret, c)
	if err != nil {
		return err
	}
	fmt.Println("Two-factor sign-in is on.")
	printRecoveryCodes(codes)
	return nil
}

func printRecoveryCodes(codes []string) {
	fmt.Println("\nRecovery codes. Each works once, in place of a code from the app. Write them down and")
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
