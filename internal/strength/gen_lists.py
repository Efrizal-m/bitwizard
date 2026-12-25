#!/usr/bin/env python3
"""Makes common.txt and vocabulary.txt from their sources.

    gen_lists.py PwnedPasswordTop100k.txt id/commonWords.json en/commonWords.json

The first file is the NCSC's list of the passwords that were leaked most often. The others
come from the npm packages @zxcvbn-ts/language-id and @zxcvbn-ts/language-en. All of them
start with what is used most, and so do the results.
"""
import itertools
import json
import pathlib
import sys

PASSWORDS, INDONESIAN, ENGLISH = 20_000, 10_000, 5_000


def pick(words, count):
    """The first words that are worth looking up. Short ones are found by trying all."""
    kept = []
    for word in dict.fromkeys(w.strip().lower() for w in words):
        if word.isascii() and word.isprintable() and " " not in word and 3 <= len(word) <= 24 and len(kept) < 10 ** len(word):
            kept.append(word)
    return kept[:count]


def write(name, words):
    path = pathlib.Path(__file__).with_name(name)
    path.write_text("".join(w + "\n" for w in words), encoding="ascii")
    print(name, len(words), path.stat().st_size)


common, indonesian, english = map(pathlib.Path, sys.argv[1:])
write("common.txt", pick(common.read_text(encoding="utf-8").split("\n"), PASSWORDS))
languages = (pick(json.loads(source.read_text(encoding="utf-8")), count) for source, count in ((indonesian, INDONESIAN), (english, ENGLISH)))
write("vocabulary.txt", dict.fromkeys(w for pair in itertools.zip_longest(*languages) for w in pair if w and w.isalpha()))
