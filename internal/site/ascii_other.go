//go:build !js

package site

// asciiHost only knows ASCII names here. Matching pages is the browser's business; see
// ascii_js.go.
func asciiHost(host string) string {
	if isASCII(host) {
		return host
	}
	return ""
}
