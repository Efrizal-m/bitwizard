# Third-party material in this repository

| File | Source | Licence |
|---|---|---|
| `internal/webui/static/fonts/atkinson-next.woff2` | [Atkinson Hyperlegible Next](https://github.com/googlefonts/atkinson-hyperlegible-next), Latin subset as packaged by Fontsource | SIL Open Font License 1.1, full text in `internal/webui/static/fonts/OFL.txt` |
| `internal/webui/static/fonts/atkinson-mono.woff2` | [Atkinson Hyperlegible Mono](https://github.com/googlefonts/atkinson-hyperlegible-next-mono), Latin subset as packaged by Fontsource | SIL Open Font License 1.1, same file |
| `internal/client/eff_large_wordlist.txt` | [EFF's long word list for passphrases](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases) by Joseph Bonneau, Electronic Frontier Foundation. Changes: dice numbers removed, sorted alphabetically | [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/) |
| `internal/site/suffixes.txt` | [Public Suffix List](https://publicsuffix.org) by its contributors. Changes: comments removed, international names written in ASCII, one rule per line. `internal/site/gen_suffixes.py` makes it from the original | [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/) |
| `internal/site/testdata/test_psl.txt` | [Test cases of the Public Suffix List](https://github.com/publicsuffix/list/tree/main/tests) | Public domain (CC0) |

`make web` and `make extension` also copy `wasm_exec.js` from the Go distribution (BSD-style
licence, The Go Authors) into the build. It is not kept in this repository. The browser
extension contains the fonts, the word list and the Public Suffix List.

Go modules are listed in `go.mod` with their own licences.
