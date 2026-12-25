//go:build !js

package client

import (
	"errors"
	"reflect"
	"testing"
)

func TestSettingAPartLeavesCopiesAlone(t *testing.T) {
	original := ItemData{Type: TypeCard, Details: map[string]string{"pin": "1"}}
	changed := original
	if !changed.SetPart("pin", "2") || changed.SetPart("phone", "0812") {
		t.Error("a card has a PIN and no telephone")
	}
	if original.Details["pin"] != "1" || len(changed.Details) != 1 || changed.Details["pin"] != "2" {
		t.Errorf("original %v, changed %v", original.Details, changed.Details)
	}
}

func TestExpiryDates(t *testing.T) {
	for text, want := range map[string]string{
		"07/28": "2028-07", "7/28": "2028-07", " 07 / 2028 ": "2028-07", "07-28": "2028-07", "0728": "2028-07", "072028": "2028-07",
		"12.31": "2031-12", "2028-07": "2028-07", "2028/7": "2028-07",
		"": "", "13/28": "", "00/28": "", "07": "", "2028": "", "07/1928": "", "07/228": "", "1/7/28": "", "Juli 2028": "", "/28": "", "7/": "",
	} {
		if got, ok := parseExpiry(text); got != want || ok != (want != "") {
			t.Errorf("parseExpiry(%q) = %q, %v, want %q", text, got, ok, want)
		}
	}
	for stored, want := range map[string]string{"2028-07": "07/28", "": "", "kapan-kapan": "kapan-kapan"} {
		d := ItemData{Type: TypeCard, Details: map[string]string{"expires": stored, "holder": "2028-07"}}
		if got := d.Shown("expires"); got != want || d.Shown("holder") != "2028-07" {
			t.Errorf("%q is shown as %q, want %q", stored, got, want)
		}
	}
}

func TestCardsAndIdentities(t *testing.T) {
	_, v := signedIn(t)
	given := map[string]string{"holder": " BUDI ", "number": "4111 1111-1111\u00a01111", "expires": "07/28", "code": "", "pin": " 123456 ", "nfc": "kelak"}
	card, err := v.Add(ctx, ItemData{Type: TypeCard, Name: "BCA", Details: given, Password: "tidak hilang"})
	if err != nil {
		t.Fatal(err)
	}
	// What a newer client adds stays, and the caller's map is its own.
	want := map[string]string{"holder": "BUDI", "number": "4111111111111111", "expires": "2028-07", "pin": "123456", "nfc": "kelak"}
	if !reflect.DeepEqual(card.Details, want) || card.Password != "tidak hilang" || given["holder"] != " BUDI " {
		t.Errorf("card = %+v, given %v", card.ItemData, given)
	}
	if card.Hint() != "Visa •••• 1111" || card.Quick() != "4111111111111111" {
		t.Errorf("hint %q, quick %q", card.Hint(), card.Quick())
	}
	for number, brand := range map[string]string{
		"5264220000000009": "Mastercard", "2221000000000009": "Mastercard", "2720990000000007": "Mastercard", "2721000000000004": "",
		"378282246310005": "Amex", "3530111333300000": "JCB", "30569309025904": "Diners Club", "36227206271667": "Diners Club",
		"6011111111111117": "Discover", "6440000000000005": "Discover", "6200000000000005": "UnionPay", "1946000000000000": "", "4111": "", "bukan nomor": "",
	} {
		if got := CardBrand(number); got != brand {
			t.Errorf("CardBrand(%s) = %q, want %q", number, got, brand)
		}
	}
	// Not enough digits to hide the others behind.
	for number, want := range map[string]string{"41111111111": "Budi", "": "Budi", "1946000000001234": "•••• 1234"} {
		if got := (&ItemData{Type: TypeCard, Details: map[string]string{"holder": "Budi", "number": number}}).Hint(); got != want {
			t.Errorf("hint for %q = %q, want %q", number, got, want)
		}
	}

	id, err := v.Add(ctx, ItemData{Type: TypeIdentity, Name: "Saya", Details: map[string]string{"full_name": "Budi  Santoso", "birth_date": "1990-07-21", "address": " Jl. A \n\n B "}})
	if err != nil || id.Hint() != "Budi Santoso" || id.Quick() != "" || id.Details["address"] != "Jl. A\nB" {
		t.Errorf("identity = %+v, %v", id, err)
	}
	if login, err := v.Add(ctx, ItemData{Name: "Login", Username: "budi", Password: "p", Details: map[string]string{"number": "1"}}); err != nil ||
		login.Details != nil || login.Hint() != "budi" || login.Quick() != "p" {
		t.Errorf("login = %+v, %v", login, err)
	}

	for _, bad := range []struct {
		d    ItemData
		want error
	}{
		{ItemData{Type: TypeCard, Name: "x", Details: map[string]string{"expires": "besok"}}, ErrExpiry},
		{ItemData{Type: TypeIdentity, Name: "x", Details: map[string]string{"birth_date": "21/7/1990"}}, ErrBirthDate},
	} {
		if _, err := v.Add(ctx, bad.d); !errors.Is(err, bad.want) {
			t.Errorf("%v: %v, want %v", bad.d.Details, err, bad.want)
		}
	}
	if _, err := v.Add(ctx, ItemData{Type: "merpati", Name: "x"}); err == nil {
		t.Error("an unknown type was accepted")
	}
}

func TestOddCardsFromElsewhere(t *testing.T) {
	_, v := signedIn(t)
	// Written by another program: a number that is no text, an expiry date that is none, a
	// brand that the number does not tell, a field that would fit another type, and something new.
	im := readImport(t, v, `{"encrypted":false,"items":[
		{"type":3,"name":"","card":{"number":"1946 0000 0000 1234","brand":"GPN","expMonth":7,"expYear":"2028","chip":"ya"},"fields":[{"name":"pin","value":"111222","type":1}]},
		{"type":3,"name":"Lama","card":{"brand":"Visa","expMonth":"13","expYear":"28"},"fields":[{"name":"NPWP","value":"5","type":0}]},
		{"type":4,"name":"","identity":{"firstName":"Siti","city":"Bandung","state":"Jawa Barat","postalCode":"40115","country":"ID","company":"PT Maju"},
			"fields":[{"name":"Tanggal lahir","value":"21 Juli","type":0},{"name":"npwp","value":"09.254","type":1}]},
		{"type":4,"name":"Kosong","identity":null}]}`, "")
	want := []ItemData{
		{Type: TypeCard, Name: "•••• 1234", Details: map[string]string{"number": "1946000000001234", "expires": "2028-07", "pin": "111222"},
			Fields: []Field{{"chip", "ya", true}, {"Jenis kartu", "GPN", false}}},
		{Type: TypeCard, Name: "Lama", Fields: []Field{{"Jenis kartu", "Visa", false}, {"Berlaku sampai bulan", "13", false}, {"Berlaku sampai tahun", "28", false}, {"NPWP", "5", false}}},
		{Type: TypeIdentity, Name: "Siti", Details: map[string]string{"full_name": "Siti", "address": "Bandung\nJawa Barat 40115\nID", "tax_id": "09.254"},
			Fields: []Field{{"Perusahaan", "PT Maju", false}, {"Tanggal lahir", "21 Juli", false}}},
		{Type: TypeIdentity, Name: "Kosong"},
	}
	if !reflect.DeepEqual(im.Items, want) || im.Cards != 2 || im.Identities != 2 {
		t.Errorf("import:\n got %+v\nwant %+v", im.Items, want)
	}
	if n, err := v.Import(ctx, im, sender(v)); err != nil || n != 4 {
		t.Errorf("imported %d, %v", n, err)
	}
	if _, err := v.ReadImport([]byte(`{"encrypted":false,"items":[{"type":3,"name":"x","card":"bukan objek"}]}`), ""); err == nil {
		t.Error("a card that is no object was accepted")
	}
}
