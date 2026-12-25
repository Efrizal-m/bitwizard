"""Turns the Public Suffix List into suffixes.txt: ASCII rules, one per line, no comments.

Usage: python3 internal/site/gen_suffixes.py public_suffix_list.dat > internal/site/suffixes.txt
Get the list from https://publicsuffix.org/list/public_suffix_list.dat.
"""
import datetime
import sys

rules = set()
with open(sys.argv[1], encoding="utf-8") as f:
    for line in f:
        rule = line.split()[0] if line.strip() else ""
        if not rule or rule.startswith("//"):
            continue
        mark = "!" if rule.startswith("!") else ""
        labels = rule.removeprefix("!").split(".")
        rules.add(mark + ".".join(label if label == "*" else label.encode("idna").decode() for label in labels))

print("// Public Suffix List, https://publicsuffix.org, as of %s." % datetime.date.today().isoformat())
print("// Mozilla Public License 2.0, https://mozilla.org/MPL/2.0/. Changes: comments and sections")
print("// removed, sorted, internationalised names in ASCII. See gen_suffixes.py.")
print("\n".join(sorted(rules)))
