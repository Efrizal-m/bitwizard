package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
)

// cmdNotify shows the channels for notifications. They are set up in the web vault, where a
// QR code and links lead to the bot. It fails if one of them does, for use in scripts.
func cmdNotify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("notify", flag.ContinueOnError)
	test := fs.Bool("test", false, "send a message through every channel now")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	s, err := open(ctx, true)
	if err != nil {
		return err
	}
	status, err := s.v.API.Notify(ctx)
	if err != nil {
		return err
	}
	if len(status.Channels) == 0 {
		fmt.Println("Notifications are off. Turn them on in the web vault, under Akun, Notifikasi.")
		return nil
	}
	if *test {
		for _, c := range status.Channels {
			if status, err = s.v.API.TestNotify(ctx, c.Kind); err != nil {
				return err
			}
		}
	}
	failing := false
	for _, c := range status.Channels {
		last := "nothing sent yet"
		if c.LastAt != 0 {
			last = "last message " + when(c.LastAt)
		}
		fmt.Printf("%-9s %s, %s\n", c.Kind+":", c.Name, last)
		if c.Problem != "" {
			failing = true
			fmt.Printf("          failing since %s, %d waiting: %s (%s)\n", when(c.ProblemSince), c.Waiting, c.ProblemMessage, c.Problem)
		}
	}
	if failing {
		return errors.New("some messages do not go out")
	}
	return nil
}
