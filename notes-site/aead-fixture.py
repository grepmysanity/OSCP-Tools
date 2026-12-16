"""Local AEAD integrity fixture. Uses only random dummy data; no network or files."""
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = AESGCM.generate_key(bit_length=128)
nonce = os.urandom(12)
message = b"reference-fixture"
aad = b"context:demo-account"
cipher = AESGCM(key)
sealed = cipher.encrypt(nonce, message, aad)
assert cipher.decrypt(nonce, sealed, aad) == message
print("baseline accepted")

changed = sealed[:-1] + bytes([sealed[-1] ^ 1])
for label, candidate, context in [
    ("modified tag", changed, aad),
    ("wrong associated data", sealed, b"context:another-account"),
]:
    try:
        cipher.decrypt(nonce, candidate, context)
    except InvalidTag:
        print(label + " rejected")
    else:
        raise AssertionError(label + " unexpectedly accepted")
