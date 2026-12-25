//go:build js && wasm

package site

import "syscall/js"

// asciiHost gives a host name the form that browsers compare, xn--… for names with other
// than ASCII letters. The browser does this itself, so both always agree.
func asciiHost(host string) (ascii string) {
	if isASCII(host) {
		return host
	}
	defer func() {
		if recover() != nil {
			ascii = "" // not a host name
		}
	}()
	return js.Global().Get("URL").New("https://" + host).Get("hostname").String()
}
