"""Reference implementation of BitWizard crypto format v1, used to generate test vectors.

It is written against a different stack than the Go code (Python `cryptography` on top of
OpenSSL, plus a from-the-spec HChaCha20), so agreement between the two is evidence that the
Go implementation is correct and not merely self-consistent.

Usage: python3 gen_vectors.py > vectors.json    (needs: pip install cryptography>=44)
"""
import base64
import hashlib
import json
import math
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FORMAT_V1 = b"\x01"


def rotl(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)


def hchacha20(key, nonce16):
    s = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        quarter(s, 0, 4, 8, 12); quarter(s, 1, 5, 9, 13); quarter(s, 2, 6, 10, 14); quarter(s, 3, 7, 11, 15)
        quarter(s, 0, 5, 10, 15); quarter(s, 1, 6, 11, 12); quarter(s, 2, 7, 8, 13); quarter(s, 3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


# Known answer from draft-irtf-cfrg-xchacha, section 2.2.1.
assert hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927")).hex() == (
    "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
), "HChaCha20 does not match the published test vector"


def seal(key, nonce24, plaintext, aad):
    subkey = hchacha20(key, nonce24[:16])
    ct = ChaCha20Poly1305(subkey).encrypt(b"\x00" * 4 + nonce24[16:], plaintext, FORMAT_V1 + aad)
    return FORMAT_V1 + nonce24 + ct


def derive(password, salt, mem_kib, time, threads, *labels):
    master = Argon2id(salt=salt, length=32, iterations=time, lanes=threads, memory_cost=mem_kib).derive(password)
    return [HKDF(algorithm=SHA256(), length=32, salt=None, info=label).derive(master) for label in labels]


def det(label, n):
    """Deterministic filler bytes so the vectors are reproducible."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(("bitwizard-test-vector/%s/%d" % (label, i)).encode()).digest()
        i += 1
    return out[:n]


kdf = []
for name, password, mem_kib, time, threads in [
    ("minimum", "correct horse battery staple", 19 * 1024, 2, 1),
    ("default", "correct horse battery staple", 64 * 1024, 3, 4),
    ("non-ascii", "kata sandi rahasia ✓ 日本語", 19 * 1024, 2, 2),
]:
    salt = det("salt/" + name, 16)
    auth, kek, backup = derive(password.encode("utf-8"), salt, mem_kib, time, threads,
                               b"bitwizard/v1/auth", b"bitwizard/v1/kek", b"bitwizard/v1/backup")
    auth_hash = hashlib.sha256(b"bitwizard/v1/auth-hash\x00" + auth).digest()
    kdf.append({"name": name, "password": password, "salt": salt.hex(), "mem_kib": mem_kib, "time": time,
                "threads": threads, "auth": auth.hex(), "kek": kek.hex(), "backup": backup.hex(),
                "auth_hash": auth_hash.hex()})

aead = []
for name, plaintext, aad in [
    ("empty", b"", b""),
    ("short", b"hello", b"context"),
    ("block", det("pt", 256), det("aad", 40)),
]:
    key, nonce = det("key/" + name, 32), det("nonce/" + name, 24)
    aead.append({"name": name, "key": key.hex(), "nonce": nonce.hex(), "aad": aad.hex(),
                 "plaintext": plaintext.hex(), "envelope": seal(key, nonce, plaintext, aad).hex()})

user_id, item_id = det("user", 16).hex(), det("item", 16).hex()
kek, vault_key = bytes.fromhex(kdf[0]["kek"]), det("vault-key", 32)
wrap_nonce, item_nonce = det("nonce/wrap", 24), det("nonce/item", 24)
doc = json.dumps({"v": 1, "type": "login", "name": "Contoh", "username": "budi", "password": "s3cr3t"},
                 separators=(",", ":")).encode()
padded = doc + b" " * (-len(doc) % 256)



def padme(n):
    """The padded size of an attachment: Nikitin et al., "Reducing Metadata Leakage from
    Encrypted Files and Communication with PURBs", algorithm 1, but at least 256."""
    if n <= 256:
        return 256
    e = math.floor(math.log2(n))
    s = math.floor(math.log2(e)) + 1
    last = 2 ** (e - s)
    return math.ceil(n / last) * last


attachment_id, attachment_nonce, content = det("attachment", 16).hex(), det("nonce/attachment", 24), det("content", 1000)
attachment = seal(vault_key, attachment_nonce, content + b"\x00" * (padme(len(content)) - len(content)),
                  b"bitwizard/v1/attachment\x00" + user_id.encode() + b"\x00" + attachment_id.encode())

# Sealed files: a header line, authenticated byte for byte, and one base64 envelope. With
# version 2 there are more lines, one for each attachment. In a backup it is sealed as
# above; in an export it is sealed with the key of the file.
files = []
for fmt, label, version in [("bitwizard-backup", b"bitwizard/v1/backup", 1), ("bitwizard-export", b"bitwizard/v1/export", 1),
                            ("bitwizard-export", b"bitwizard/v1/export", 2)]:
    name = fmt if version == 1 else "%s/%d" % (fmt, version)
    password, salt, nonce = "sepeda ungu melompati awan", det("salt/" + name, 16), det("nonce/" + name, 24)
    key, = derive(password.encode(), salt, 19 * 1024, 2, 1, label)
    header = json.dumps({"format": fmt, "version": version, "created_at": 1766631600000, "kdf": {
        "alg": "argon2id", "mem_kib": 19 * 1024, "time": 2, "threads": 1, "salt": base64.b64encode(salt).decode(),
    }}, separators=(",", ":")).encode()
    content = b'{"pesan":"isi file"}'
    content += b" " * (-len(content) % 256)
    envelope = seal(key, nonce, content, b"bitwizard/v1/file\x00" + header)
    made = {"password": password, "nonce": nonce.hex(), "content": content.decode(),
            "file": (header + b"\n" + base64.b64encode(envelope) + b"\n").decode()}
    if version == 2:
        part_id, part_nonce, part = det("part", 16).hex(), det("nonce/part", 24), det("part content", 256)
        sealed = seal(key, part_nonce, part, b"bitwizard/v1/file-part\x00" + part_id.encode())
        made["file"] += base64.b64encode(sealed).decode() + "\n"
        made["part"] = {"id": part_id, "nonce": part_nonce.hex(), "content": part.hex()}
    files.append(made)

json.dump({
    "kdf": kdf,
    "aead": aead,
    "wrap": {"user_id": user_id, "kek": kek.hex(), "vault_key": vault_key.hex(), "nonce": wrap_nonce.hex(),
             "wrapped": seal(kek, wrap_nonce, vault_key, b"bitwizard/v1/vault-key\x00" + user_id.encode()).hex()},
    "item": {"user_id": user_id, "item_id": item_id, "vault_key": vault_key.hex(), "nonce": item_nonce.hex(),
             "document": doc.decode(), "padded_len": len(padded),
             "envelope": seal(vault_key, item_nonce, padded,
                              b"bitwizard/v1/item\x00" + user_id.encode() + b"\x00" + item_id.encode()).hex()},
    "attachment": {"user_id": user_id, "attachment_id": attachment_id, "vault_key": vault_key.hex(), "nonce": attachment_nonce.hex(),
                   "content": det("content", 1000).hex(), "envelope": attachment.hex()},
    "padded_sizes": {str(n): padme(n) for n in [0, 1, 256, 257, 1000, 4097, 65535, 1000000, 9999999, 10000000]},
    "files": files,
}, sys.stdout, indent=1)
sys.stdout.write("\n")
