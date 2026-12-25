package client

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// OldPassword is a password that an item had before.
type OldPassword struct {
	Password string `json:"password"`
	// ReplacedAt is when another password took its place, or 0 if that is not known.
	ReplacedAt int64 `json:"replaced_at,omitempty"`
}

// maxHistory is how many former passwords an item keeps.
const maxHistory = 5

// trimHistory keeps the latest of the passwords that an item has had, each once and
// without the one that it has now. past starts with the latest.
func trimHistory(past []OldPassword, current string) []OldPassword {
	var out []OldPassword
	for _, old := range past {
		same := func(o OldPassword) bool { return o.Password == old.Password }
		if len(out) < maxHistory && old.Password != "" && old.Password != current && !slices.ContainsFunc(out, same) {
			out = append(out, old)
		}
	}
	return out
}

// knownParts are the names of everything in an item that this version has a field for.
var knownParts = sync.OnceValue(func() map[string]bool {
	names := map[string]bool{}
	for f := range reflect.TypeFor[ItemData]().Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		names[name] = true
	}
	return names
})

// unknownParts returns what a newer client has stored in an item and this one does not
// know. Clients are updated one by one, and an older one must not lose it.
func unknownParts(doc []byte) map[string]json.RawMessage {
	var parts map[string]json.RawMessage
	json.Unmarshal(doc, &parts)
	for name := range knownParts() {
		delete(parts, name)
	}
	return parts
}
