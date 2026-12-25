# Third-party material in this repository

| File | Source | Licence |
|---|---|---|
| `internal/webui/static/fonts/atkinson-next.woff2` | [Atkinson Hyperlegible Next](https://github.com/googlefonts/atkinson-hyperlegible-next), Latin subset as packaged by Fontsource | SIL Open Font License 1.1, full text in `internal/webui/static/fonts/OFL.txt` |
| `internal/webui/static/fonts/atkinson-mono.woff2` | [Atkinson Hyperlegible Mono](https://github.com/googlefonts/atkinson-hyperlegible-next-mono), Latin subset as packaged by Fontsource | SIL Open Font License 1.1, same file |
| `internal/words/eff_large_wordlist.txt` | [EFF's long word list for passphrases](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases) by Joseph Bonneau, Electronic Frontier Foundation. Changes: dice numbers removed, sorted alphabetically | [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/) |
| `internal/strength/common.txt` | The 20,000 most common entries of `PwnedPasswordTop100k.txt`, published by the UK's [National Cyber Security Centre](https://www.ncsc.gov.uk/news/most-hacked-passwords-revealed-as-uk-cyber-survey-exposes-gaps-in-online-security) with data from Have I Been Pwned. Changes: written in lower case, entries left out that are found faster by trying everything. `internal/strength/gen_lists.py` makes it from the original | Contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/) |
| `internal/strength/vocabulary.txt` | The most frequent Indonesian and English words in [OpenSubtitles 2024](https://opus.nlpl.eu/datasets/OpenSubtitles) (Helsinki-NLP, OPUS), as counted by [@zxcvbn-ts/language-id and language-en](https://github.com/zxcvbn-ts/zxcvbn). Changes: shortened and merged by the same script | [Open Data Commons Attribution License 1.0](https://opendatacommons.org/licenses/by/1-0/) for the data, MIT for the packages |
| `internal/strength/*.go` | Written for this project after the method and constants of [zxcvbn](https://github.com/dropbox/zxcvbn), Copyright (c) 2012-2016 Dan Wheeler and Dropbox, Inc. | MIT |
| `internal/site/suffixes.txt` | [Public Suffix List](https://publicsuffix.org) by its contributors. Changes: comments removed, international names written in ASCII, one rule per line. `internal/site/gen_suffixes.py` makes it from the original | [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/) |
| `internal/webauthn/testdata/vectors.json` | Test vectors from section 16 of [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/), Copyright (c) World Wide Web Consortium. Changes: written as JSON, public keys worked out from the private ones. `internal/webauthn/testdata/gen_vectors.py` makes it from the original | [W3C Software and Document License](https://www.w3.org/copyright/software-license-2023/) |
| `internal/site/testdata/test_psl.txt` | [Test cases of the Public Suffix List](https://github.com/publicsuffix/list/tree/main/tests) | Public domain (CC0) |

`make web` and `make extension` also copy `wasm_exec.js` from the Go distribution (BSD-style
licence, The Go Authors) into the build. It is not kept in this repository. The browser
extension contains the fonts, the word list for passphrases and the Public Suffix List.

Go modules are listed in `go.mod` with their own licences.
