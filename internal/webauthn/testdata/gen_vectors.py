"""Turns the test vectors of the WebAuthn specification into JSON.

    python3 gen_vectors.py index.bs > vectors.json

index.bs is the source of the specification, from https://github.com/w3c/webauthn. The
vectors are in section 16, "Test Vectors" (Copyright World Wide Web Consortium, W3C Software
and Document License). The public keys are worked out from the private ones here, with the
"cryptography" library, so that they do not come from the code under test.
"""
import json
import re
import sys

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

WANTED = {
    "ES256 Credential with No Attestation": "",
    "ES256 Credential with Self Attestation": "",
    'ES256 Credential with "crossOrigin": true in clientDataJSON': "inside another page",
    'ES256 Credential with "topOrigin" in clientDataJSON': "inside another page",
    "ES256 Credential with very long credential ID": "",
    "Packed Attestation with ES256 Credential": "",
    "Packed Attestation with ES384 Credential": "another kind of key",
    "Packed Attestation with RS256 Credential": "",
    "Packed Attestation with Ed25519 Credential": "another kind of key",
    "TPM Attestation with ES256 Credential": "",
    "Android Key Attestation with ES256 Credential": "",
    "Apple Anonymous Attestation with ES256 Credential": "",
    "FIDO U2F Attestation with ES256 Credential": "",
}


def values(block):
    return dict(re.findall(r"^([\w ]+?)(?: = 2\^\d+ - 1)? = h'([0-9a-f]*)'", block, re.M))


def der(key):
    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo).hex()


def public_key(made):
    if "private_key_p" in made:
        p, q = int(made["private_key_p"], 16), int(made["private_key_q"], 16)
        return der(rsa.RSAPublicNumbers(65537, p * q).public_key())
    return der(ec.derive_private_key(int(made["credential_private_key"], 16), ec.SECP256R1()).public_key())


out = []
source = open(sys.argv[1], encoding="utf-8").read()
for title, body in re.findall(r"^## (.+?) ## \{#sctn-test-vectors-[^}]+\}\n(.*?)(?=^## |^# )", source, re.M | re.S):
    if title not in WANTED:
        continue
    made, used = (values(block) for block in re.findall(r"<xmp[^>]*>(.*?)</xmp>", body, re.S))
    vector = {
        "name": title,
        "refused": WANTED[title],
        "id": made["credential_id"],
        "registration": {"challenge": made["challenge"], "client_data": made["clientDataJSON"], "attestation": made["attestationObject"]},
        "assertion": {
            "challenge": used["challenge"], "client_data": used["clientDataJSON"],
            "authenticator_data": used["authenticatorData"], "signature": used["signature"],
        },
    }
    if WANTED[title] != "another kind of key":
        vector["public_key"] = public_key(made)
    out.append(vector)
assert len(out) == len(WANTED), f"{len(out)} vectors found, not {len(WANTED)}"
print(json.dumps({"origin": "https://example.org", "vectors": out}, indent=1))
