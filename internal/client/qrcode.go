package client

import (
	"errors"

	"rsc.io/qr/coding"
)

// QRCode encodes a text as a QR code and returns its rows; true is a dark module. The
// caller has to leave a light margin of four modules around it.
func QRCode(text string) ([][]bool, error) {
	content := coding.String(text)
	version := coding.Version(coding.MinVersion)
	for content.Bits(version) > version.DataBytes(coding.M)*8 {
		if version++; version > coding.MaxVersion {
			return nil, errors.New("text too long for a QR code")
		}
	}
	plan, err := coding.NewPlan(version, coding.M, 0)
	if err != nil {
		return nil, err
	}
	code, err := plan.Encode(content)
	if err != nil {
		return nil, err
	}
	rows := make([][]bool, code.Size)
	for y := range rows {
		rows[y] = make([]bool, code.Size)
		for x := range rows[y] {
			rows[y][x] = code.Black(x, y)
		}
	}
	return rows, nil
}
