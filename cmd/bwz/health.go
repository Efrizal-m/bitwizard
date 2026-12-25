package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"

	"github.com/Efrizal-m/bitwizard/internal/client"
	"github.com/Efrizal-m/bitwizard/internal/strength"
)

var reasons = map[strength.Reason]string{
	strength.Common:   "one of the passwords that people use most",
	strength.Personal: "made from the site's name or a username",
	strength.Word:     "made from common words or patterns",
	strength.Pattern:  "a pattern, like 12345 or qwerty",
	strength.Date:     "a date or a year",
	strength.Phone:    "a phone number",
	strength.Short:    "too short",
}

// checkLeaks compares all passwords with the leaked ones, a few at a time.
func checkLeaks(ctx context.Context, v *client.Vault) error {
	report, err := v.Health()
	if err != nil {
		return err
	}
	total, watched := report.Unasked, term.IsTerminal(int(os.Stderr.Fd()))
	for report.Unasked > 0 {
		check, err := v.StartLeakCheck(8)
		if err != nil {
			return err
		}
		if err := check.Fetch(ctx); err != nil {
			return err
		}
		v.Learn(check)
		if report, err = v.Health(); err != nil {
			return err
		}
		if watched {
			fmt.Fprintf(os.Stderr, "\rCompared %d of %d passwords", total-report.Unasked, total)
		}
	}
	if watched && total > 0 {
		fmt.Fprintln(os.Stderr)
	}
	return nil
}

func cmdHealth(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	leaks := fs.Bool("leaks", false, "also compare the passwords with those that Have I Been Pwned has seen in leaks; it gets the first five digits of each password's SHA-1, and your IP address")
	asJSON := fs.Bool("json", false, "print the report as JSON; it names items by their ID and contains no passwords")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	s, err := open(ctx, false)
	if err != nil {
		return err
	}
	if *leaks {
		if err := checkLeaks(ctx, s.v); err != nil {
			return err
		}
	}
	report, err := s.v.Health()
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(report)
	}
	// Only the master password knows how good it is, so this takes having typed it.
	if reason := strength.Weakness(s.password, strength.Personals(s.v.State.Email)); reason != "" {
		fmt.Printf("Your master password is easy to guess: %s. Change it with bwz passwd.\n\n", reasons[reason])
	}

	entries, err := s.v.Entries(false)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bwz: some items could not be decrypted:", err)
	}
	names := map[string]string{}
	for _, e := range entries {
		names[e.ID] = e.Name
		if e.Username != "" {
			names[e.ID] += " (" + e.Username + ")"
		}
	}
	affected := map[string]bool{}
	var out strings.Builder
	w := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	if len(report.Weak) > 0 {
		fmt.Fprintln(w, "\nEasy to guess")
	}
	for _, x := range report.Weak {
		affected[x.ID] = true
		fmt.Fprintf(w, "  %s\t%s\n", names[x.ID], reasons[x.Reason])
	}
	if len(report.Reused) > 0 {
		fmt.Fprintln(w, "\nUsed for more than one site")
	}
	for _, ids := range report.Reused {
		var group []string
		for _, id := range ids {
			affected[id] = true
			group = append(group, names[id])
		}
		fmt.Fprintf(w, "  %s\n", strings.Join(group, ", "))
	}
	if len(report.Leaked) > 0 {
		fmt.Fprintln(w, "\nLeaked before, by whomever")
	}
	for _, x := range report.Leaked {
		affected[x.ID] = true
		fmt.Fprintf(w, "  %s\tseen %d times\n", names[x.ID], x.Count)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	switch {
	case report.Checked == 0:
		fmt.Println("There are no passwords in the vault.")
		return nil
	case len(affected) == 0:
		fmt.Printf("Passwords checked: %d. Nothing is wrong with them.\n", report.Checked)
	default:
		fmt.Printf("Passwords checked: %d. Better changed: %d.\n%s", report.Checked, len(affected), out.String())
	}
	if !*leaks {
		fmt.Println("\nAdd --leaks to compare them with passwords that have been leaked. See bwz health --help.")
	}
	return nil
}
