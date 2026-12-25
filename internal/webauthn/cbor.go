package webauthn

import (
	"errors"
	"math"
)

var errCBOR = errors.New("webauthn: malformed CBOR")

const maxDepth = 8

// decode reads one value in CBOR (RFC 8949) and returns the bytes after it. It knows what
// authenticators use, and nothing else: whole numbers become int64, strings []byte or string,
// lists []any, and maps map[any]any with numbers and texts as keys.
func decode(in []byte, depth int) (value any, rest []byte, err error) {
	if len(in) == 0 || depth > maxDepth {
		return nil, nil, errCBOR
	}
	kind, info := in[0]>>5, in[0]&31
	in = in[1:]
	n := uint64(info)
	if info >= 24 {
		size := 1 << (info - 24) // the number is in the next 1, 2, 4 or 8 bytes
		if info > 27 || len(in) < size {
			return nil, nil, errCBOR
		}
		n = 0
		for _, b := range in[:size] {
			n = n<<8 | uint64(b)
		}
		in = in[size:]
	}
	switch kind {
	case 0, 1:
		if n > math.MaxInt64 {
			return nil, nil, errCBOR
		}
		if kind == 1 {
			return -1 - int64(n), in, nil
		}
		return int64(n), in, nil
	case 2, 3:
		if n > uint64(len(in)) {
			return nil, nil, errCBOR
		}
		if kind == 3 {
			return string(in[:n]), in[n:], nil
		}
		return in[:n:n], in[n:], nil
	case 4:
		var list []any
		for range n {
			var item any
			if item, in, err = decode(in, depth+1); err != nil {
				return nil, nil, err
			}
			list = append(list, item)
		}
		return list, in, nil
	case 5:
		fields := map[any]any{}
		for range n {
			var key, item any
			if key, in, err = decode(in, depth+1); err != nil {
				return nil, nil, err
			}
			switch key.(type) {
			case int64, string:
			default:
				return nil, nil, errCBOR
			}
			if _, twice := fields[key]; twice {
				return nil, nil, errCBOR
			}
			if item, in, err = decode(in, depth+1); err != nil {
				return nil, nil, err
			}
			fields[key] = item
		}
		return fields, in, nil
	case 7:
		switch info {
		case 20, 21:
			return info == 21, in, nil
		case 22:
			return nil, in, nil
		}
	}
	return nil, nil, errCBOR
}
