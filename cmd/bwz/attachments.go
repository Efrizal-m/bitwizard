package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/Efrizal-m/bitwizard/internal/client"
)

func cmdFiles(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("files", flag.ContinueOnError)
	var add listFlag
	fs.Var(&add, "add", "attach this `FILE` (repeatable)")
	save := fs.String("save", "", "save `N`, a file's number or name, on this computer")
	out := fs.String("out", "", "where --save writes to, or - for standard output (default: the file's own name)")
	remove := fs.String("delete", "", "delete `N`, a file's number or name; it does not go to the trash")
	asJSON := fs.Bool("json", false, "print the list as JSON")
	ref, err := parse(fs, args, true)
	if err != nil {
		return err
	}
	changes := len(add) > 0 || *remove != ""
	switch {
	case len(add) > 0 && *remove != "", changes && *save != "":
		return errors.New("--add, --save and --delete exclude each other")
	case *out != "" && *save == "":
		return errors.New("--out goes with --save")
	}
	s, err := open(ctx, changes || *save != "")
	if err != nil {
		return err
	}
	e, err := s.v.Find(ref, !changes)
	if err != nil {
		return err
	}
	switch {
	case len(add) > 0:
		for _, name := range add {
			if err := attach(ctx, s, e.ID, name); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			fmt.Printf("Attached %s to %s.\n", filepath.Base(name), e.Name)
		}
		return nil
	case *remove != "":
		a, err := pick(e, *remove)
		if err != nil {
			return err
		}
		_, err = s.v.Detach(ctx, e.ID, a.ID)
		if saveErr := s.save(); err == nil {
			err = saveErr
		}
		if err == nil {
			fmt.Printf("Deleted %s from %s.\n", a.Name, e.Name)
		}
		return err
	case *save != "":
		a, err := pick(e, *save)
		if err != nil {
			return err
		}
		return download(ctx, s, a, *out)
	case *asJSON:
		return printJSON(append([]client.Attachment{}, e.Attachments...)) // an empty list rather than null
	case len(e.Attachments) == 0:
		fmt.Printf("%s has no files.\n", e.Name)
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NUMBER\tNAME\tSIZE\tADDED")
	for i, a := range e.Attachments {
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", i+1, a.Name, kilobytes(a.Size), when(a.AddedAt))
	}
	return w.Flush()
}

func attach(ctx context.Context, s *session, itemID, name string) error {
	info, err := os.Stat(name)
	if err != nil {
		return err
	}
	if info.Size() > client.MaxFileSize { // not even worth reading
		return fmt.Errorf("the file is too large (the limit is %d MB)", client.MaxFileSize/1_000_000)
	}
	content, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	up, err := s.v.NewUpload(filepath.Base(name), content)
	if err != nil {
		return err
	}
	if err := up.Send(ctx, s.v.API); err != nil {
		return err
	}
	_, err = s.v.Attach(ctx, itemID, up)
	if saveErr := s.save(); err == nil {
		err = saveErr
	}
	return err
}

func download(ctx context.Context, s *session, a client.Attachment, out string) error {
	sealed, err := s.v.API.Attachment(ctx, a.ID)
	if err != nil {
		return err
	}
	content, err := s.v.OpenAttachment(a, sealed)
	if err != nil {
		return err
	}
	if out == "-" {
		_, err := os.Stdout.Write(content)
		return err
	}
	if out == "" {
		out = localName(a.Name)
	}
	if err := writeNew(out, content); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists already; name another file with --out", out)
	} else if err != nil {
		return err
	}
	fmt.Printf("Saved %s. This copy is not encrypted, so delete it when you are done.\n", out)
	return nil
}

// pick finds a file of an item by its name or by its number in the list.
func pick(e *client.Entry, which string) (client.Attachment, error) {
	for _, a := range e.Attachments {
		if strings.EqualFold(a.Name, which) {
			return a, nil
		}
	}
	if n, err := strconv.Atoi(which); err == nil && n >= 1 && n <= len(e.Attachments) {
		return e.Attachments[n-1], nil
	}
	return client.Attachment{}, fmt.Errorf("%s has no file %q; run `bwz files` to see what there is", e.Name, which)
}

// localName makes sure that a file lands in the current directory, whatever it is called.
func localName(name string) string {
	if runtime.GOOS == "windows" {
		name = strings.Map(func(r rune) rune {
			if strings.ContainsRune(`<>:"/\|?*`, r) { // they mean something else there
				return '_'
			}
			return r
		}, name)
	}
	return filepath.Base(name)
}

func kilobytes(n int64) string { return fmt.Sprintf("%d KB", (n+1023)/1024) }
