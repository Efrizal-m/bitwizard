package client

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The types of items.
const (
	TypeLogin    = "login"
	TypeNote     = "note"
	TypeCard     = "card"
	TypeIdentity = "identity"
)

// A Part is something that only cards or only identities have. ItemData.Details holds it
// under its key.
type Part struct {
	Key, Label string
	Hidden     bool // not to be shown until asked for
}

// The keys that this package itself has to know.
const (
	partHolder   = "holder"
	partNumber   = "number"
	partExpires  = "expires"
	partCode     = "code"
	partPIN      = "pin"
	partFullName = "full_name"
	partID       = "national_id"
	partBirth    = "birth_date"
	partPhone    = "phone"
	partEmail    = "email"
	partAddress  = "address"
	partTaxID    = "tax_id"
	partPassport = "passport"
	partLicense  = "license"
)

// Parts lists what the items of a type have besides what all items have, in the order to
// show it in. The web vault has the same lists with its own labels, in kinds.js.
var Parts = map[string][]Part{
	TypeCard: {
		{Key: partNumber, Label: "Number", Hidden: true},
		{Key: partHolder, Label: "Name on card"},
		{Key: partExpires, Label: "Expires"},
		{Key: partCode, Label: "Security code", Hidden: true},
		{Key: partPIN, Label: "PIN", Hidden: true},
	},
	TypeIdentity: {
		{Key: partFullName, Label: "Full name"},
		{Key: partID, Label: "National ID", Hidden: true},
		{Key: partBirth, Label: "Date of birth"},
		{Key: partPhone, Label: "Phone"},
		{Key: partEmail, Label: "Email"},
		{Key: partAddress, Label: "Address"},
		{Key: partTaxID, Label: "Tax ID", Hidden: true},
		{Key: partPassport, Label: "Passport", Hidden: true},
		{Key: partLicense, Label: "Driving licence", Hidden: true},
	},
}

func validType(t string) bool {
	return t == TypeLogin || t == TypeNote || Parts[t] != nil
}

// SetPart changes a part of a card or an identity. It reports whether items of this type
// have such a part.
func (d *ItemData) SetPart(key, value string) bool {
	if !slices.ContainsFunc(Parts[d.Type], func(p Part) bool { return p.Key == key }) {
		return false
	}
	if d.Details = maps.Clone(d.Details); d.Details == nil {
		d.Details = map[string]string{}
	}
	d.Details[key] = value
	return true
}

var (
	// ErrExpiry is returned for a card whose expiry date cannot be read.
	ErrExpiry = errors.New("write the month and the year as they are on the card, for example 07/28")
	// ErrBirthDate is returned for a date of birth that is none.
	ErrBirthDate = errors.New("write the date of birth as YYYY-MM-DD")
)

// cleanDetails brings the parts of an item into the shape that they are stored in. The map
// it is given stays as it was. Parts that this version does not know are kept: a newer
// client has put them there.
func cleanDetails(itemType string, details map[string]string) (map[string]string, error) {
	if Parts[itemType] == nil {
		return nil, nil
	}
	out := map[string]string{}
	for key, value := range details {
		switch value = strings.TrimSpace(value); key {
		case partNumber:
			value = strings.NewReplacer(" ", "", "\u00a0", "", "-", "").Replace(value)
		case partFullName:
			value = strings.Join(strings.Fields(value), " ")
		case partAddress:
			value = joinLines(strings.Split(value, "\n")...)
		case partExpires:
			if value != "" {
				var ok bool
				if value, ok = parseExpiry(value); !ok {
					return nil, ErrExpiry
				}
			}
		case partBirth:
			if _, err := time.Parse(time.DateOnly, value); err != nil && value != "" {
				return nil, ErrBirthDate
			}
		}
		if value != "" {
			out[key] = value
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// joinLines puts what is not empty on lines of its own.
func joinLines(parts ...string) string {
	var out []string
	for _, s := range parts {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, "\n")
}

// parseExpiry reads a month and a year, in particular the way they are printed on a card,
// such as 07/28. It returns them as 2028-07.
func parseExpiry(text string) (string, bool) {
	numbers := strings.FieldsFunc(text, func(c rune) bool { return c < '0' || c > '9' })
	if len(numbers) == 1 && (len(numbers[0]) == 4 || len(numbers[0]) == 6) { // 0728 or 072028
		numbers = []string{numbers[0][:2], numbers[0][2:]}
	}
	if len(numbers) != 2 {
		return "", false
	}
	month, year := numbers[0], numbers[1]
	if len(month) == 4 {
		month, year = year, month
	}
	if len(year) == 2 {
		year = "20" + year
	}
	m, err := strconv.Atoi(month)
	if err != nil || m < 1 || m > 12 || len(year) != 4 || year[0] != '2' {
		return "", false
	}
	return fmt.Sprintf("%s-%02d", year, m), true
}

// Shown is a part the way people write it: an expiry date as it is on the card.
func (d *ItemData) Shown(key string) string {
	value := d.Details[key]
	if year, month, ok := strings.Cut(value, "-"); ok && key == partExpires && len(year) == 4 {
		return month + "/" + year[2:]
	}
	return value
}

// Hint tells items with similar names apart in a list, and gives no secret away: it is the
// username of a login, the kind and the last digits of a card, or the person that an
// identity belongs to.
func (d *ItemData) Hint() string {
	switch d.Type {
	case TypeCard:
		number := d.Details[partNumber]
		if !isNumber(number) || len(number) < 12 {
			return d.Details[partHolder]
		}
		return strings.TrimSpace(CardBrand(number) + " •••• " + number[len(number)-4:])
	case TypeIdentity:
		return d.Details[partFullName]
	}
	return d.Username
}

// Quick is the secret that an item is most often opened for, if it has one.
func (d *ItemData) Quick() string {
	if d.Type == TypeCard {
		return d.Details[partNumber]
	}
	return d.Password
}

func isNumber(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool { return c < '0' || c > '9' })
}

// CardBrand tells from its number which network a card belongs to, by the names that
// Bitwarden uses. It returns "" for the others, such as cards that only work in one country.
func CardBrand(number string) string {
	if !isNumber(number) || len(number) < 12 {
		return ""
	}
	first := func(n int) int { v, _ := strconv.Atoi(number[:n]); return v }
	within := func(n, low, high int) bool { return first(n) >= low && first(n) <= high }
	switch {
	case first(1) == 4:
		return "Visa"
	case within(2, 51, 55), within(4, 2221, 2720):
		return "Mastercard"
	case first(2) == 34, first(2) == 37:
		return "Amex"
	case within(4, 3528, 3589):
		return "JCB"
	case within(3, 300, 305), first(2) == 36, first(2) == 38:
		return "Diners Club"
	case first(4) == 6011, within(3, 644, 649), first(2) == 65:
		return "Discover"
	case first(2) == 62:
		return "UnionPay"
	}
	return ""
}
