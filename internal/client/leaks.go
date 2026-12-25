package client

import (
	"context"
	"crypto/sha1"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"
)

// leakService is where Have I Been Pwned answers which leaked passwords there are. It
// knows passwords by their SHA-1. A client sends the first five of its forty digits and
// gets the rest of all that start like that, with how often each was leaked. There are
// many hundreds, so the service does not learn which password was meant, or whether it
// was any of them. Tests replace it.
var leakService = "https://api.pwnedpasswords.com/range/"

const (
	leakPrefix = 5 // hexadecimal digits
	leakLimit  = 15 * time.Second
)

// ErrLeakService means that the service gave no answer, or none that makes sense.
var ErrLeakService = errors.New("haveibeenpwned.com cannot be reached")

type digest = [sha1.Size]byte

// LeakedPassword is an item whose password was found among the leaked ones.
type LeakedPassword struct {
	ID string `json:"id"`
	// Count is how often it was leaked, by whomever.
	Count int `json:"count"`
}

// LeakCheck is a number of questions to the service. Like a Pull it can wait for the
// answers while the vault is in use.
type LeakCheck struct {
	asked map[string][]digest // the passwords by what is sent for them
	found map[digest]int
}

// StartLeakCheck picks passwords that have not been asked about since the vault was
// opened, for at most n questions. They come in no order that would say something.
func (v *Vault) StartLeakCheck(n int) (*LeakCheck, error) {
	h, err := v.health()
	if err != nil {
		return nil, err
	}
	var open []digest
	for _, d := range h.order {
		if _, known := v.leaks[d]; !known {
			open = append(open, d)
		}
	}
	rand.Shuffle(len(open), func(i, j int) { open[i], open[j] = open[j], open[i] })
	c := &LeakCheck{asked: map[string][]digest{}, found: map[digest]int{}}
	for _, d := range open {
		prefix := fmt.Sprintf("%X", d)[:leakPrefix]
		if c.asked[prefix] != nil || len(c.asked) < n {
			c.asked[prefix] = append(c.asked[prefix], d)
		}
	}
	return c, nil
}

// Fetch asks the questions, all at once. What was answered counts even if one was not.
func (c *LeakCheck) Fetch(ctx context.Context) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failure error
	for prefix, digests := range c.asked {
		wg.Go(func() {
			body, err := getText(ctx, leakLimit, leakService+prefix, map[string]string{"Add-Padding": "true"})
			var counts map[string]int
			if err == nil {
				counts, err = parseRange(body)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failure = fmt.Errorf("%w: %w", ErrLeakService, err)
				return
			}
			for _, d := range digests {
				c.found[d] = counts[fmt.Sprintf("%X", d)[leakPrefix:]]
			}
		})
	}
	wg.Wait()
	return failure
}

// parseRange reads an answer: a line for each password, with the rest of its hash, a
// colon and how often it was leaked. The service mixes in made-up ones that were leaked
// zero times, so that the length of an answer does not give away the question.
func parseRange(body string) (map[string]int, error) {
	counts := map[string]int{}
	for line := range strings.Lines(body) {
		rest, count, _ := strings.Cut(strings.TrimSpace(line), ":")
		n, err := strconv.Atoi(count)
		if err != nil || len(rest) != 2*sha1.Size-leakPrefix {
			// Something else has answered, such as the sign-in page of a public network.
			return nil, errors.New("unexpected answer")
		}
		counts[strings.ToUpper(rest)] = n
	}
	if len(counts) == 0 {
		return nil, errors.New("empty answer")
	}
	return counts, nil
}

// Learn takes the answers over, for Health. They are forgotten when the vault is locked.
func (v *Vault) Learn(c *LeakCheck) {
	if v.leaks == nil {
		v.leaks = map[digest]int{}
	}
	for d, count := range c.found {
		v.leaks[d] = count
	}
}
