"""Original finite crypto-construction teaching lab, CC0-1.0.

Python 3.10+ and cryptography. Public deterministic teaching keys/nonces only.
No sockets, credentials or production data. These are not protocol templates.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import hashlib
import hmac
import importlib.metadata
import json
import os
import platform
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = bytes(range(16))
MAC_KEY = bytes(range(128, 160))
IV = bytes(range(16, 32))
NONCE = bytes(range(12))
CONTEXT = b'tenant=north;purpose=teaching'
MAX_QUERIES = 5000


def xor(left, right):
    if len(left) != len(right): raise ValueError('XOR inputs must have equal lengths.')
    return bytes(a ^ b for a, b in zip(left, right))


def ctr(data, iv=IV):
    operation = Cipher(algorithms.AES(KEY), modes.CTR(iv)).encryptor()
    return operation.update(data) + operation.finalize()


def pad(data):
    operation = padding.PKCS7(128).padder()
    return operation.update(data) + operation.finalize()


def unpad(data):
    operation = padding.PKCS7(128).unpadder()
    return operation.update(data) + operation.finalize()


def cbc_encrypt(data, iv=IV):
    operation = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
    return operation.update(pad(data)) + operation.finalize()


def cbc_raw(iv, ciphertext):
    operation = Cipher(algorithms.AES(KEY), modes.CBC(iv)).decryptor()
    return operation.update(ciphertext) + operation.finalize()


def aead_attempt(key, nonce, sealed, context):
    # Application parsing occurs only after decrypt() verifies authentication.
    try: plaintext = AESGCM(key).decrypt(nonce, sealed, context)
    except InvalidTag:
        return {'status': 'integrity-rejected', 'consumer_calls': 0, 'exception': 'InvalidTag'}
    return {'status': 'accepted', 'consumer_calls': 1,
            'plaintext_hex': plaintext.hex(), 'plaintext_text': plaintext.decode('ascii')}


class PaddingOracle:
    def __init__(self, budget=MAX_QUERIES):
        if type(budget) is not int or not 1 <= budget <= MAX_QUERIES: raise ValueError('Invalid oracle budget.')
        self.budget, self.queries = budget, 0

    def query(self, iv, block):
        if self.queries >= self.budget: raise ValueError('Oracle query budget exceeded; recovery is incomplete.')
        self.queries += 1
        if len(iv) != 16 or len(block) != 16: return False
        try: unpad(cbc_raw(iv, block)); return True
        except ValueError: return False


def recover_block(original_iv, block, oracle):
    """Recover one padded plaintext block using only a bounded boolean oracle."""
    if len(original_iv) != 16 or len(block) != 16: raise ValueError('This teaching recovery supports exactly one block.')
    intermediate = bytearray(16)
    attempts = []
    for index in range(15, -1, -1):
        wanted = 16 - index
        probe = bytearray(16)
        for later in range(index + 1, 16): probe[later] = intermediate[later] ^ wanted
        found = False
        for candidate in range(256):
            probe[index] = candidate
            if not oracle.query(bytes(probe), block): continue
            if wanted == 1:
                # Distinguish a 1-byte padding hit from an accidental longer pad.
                confirmation = bytearray(probe); confirmation[index - 1] ^= 1
                if not oracle.query(bytes(confirmation), block): continue
            intermediate[index] = candidate ^ wanted
            attempts.append({'position': index, 'padding_value': wanted, 'chosen_probe_byte': candidate})
            found = True; break
        if not found: raise ValueError('No usable padding distinction at position ' + str(index))
    return xor(bytes(intermediate), original_iv), attempts


def authenticated_bytes(iv, ciphertext, context):
    # A fixed domain plus length-prefixing prevents ambiguous concatenation.
    return b'teaching-etm-v1' + b''.join(len(part).to_bytes(4, 'big') + part for part in [context, iv, ciphertext])


def tag(iv, ciphertext, context=CONTEXT):
    return hmac.new(MAC_KEY, authenticated_bytes(iv, ciphertext, context), hashlib.sha256).digest()


class AuthenticatedReceiver:
    def __init__(self): self.decrypt_calls = 0

    def receive(self, iv, ciphertext, supplied_tag, context=CONTEXT):
        if context != CONTEXT or len(iv) != 16 or not ciphertext or len(ciphertext) > 64 or len(ciphertext) % 16 or len(supplied_tag) != 32:
            return {'status': 'rejected', 'consumer_calls': 0}
        expected = tag(iv, ciphertext, context)
        if not hmac.compare_digest(expected, supplied_tag): return {'status': 'rejected', 'consumer_calls': 0}
        self.decrypt_calls += 1
        try: plaintext = unpad(cbc_raw(iv, ciphertext))
        except ValueError: return {'status': 'rejected', 'consumer_calls': 0}
        return {'status': 'accepted', 'consumer_calls': 1, 'plaintext_hex': plaintext.hex()}


class AuthenticatedOracle:
    def __init__(self, receiver, original_tag):
        self.receiver, self.original_tag, self.queries = receiver, original_tag, 0

    def query(self, iv, block):
        if self.queries >= MAX_QUERIES: raise ValueError('Oracle query budget exceeded.')
        self.queries += 1
        return self.receiver.receive(iv, block, self.original_tag)['status'] == 'accepted'


def construction_cases():
    original = b'role=user;quota=0100'
    changed = b'role=user;quota=0900'
    ciphertext = ctr(original)
    forged = xor(ciphertext, xor(original, changed))
    modified_plaintext = ctr(forged)
    assert modified_plaintext == changed
    reused_ciphertext = ctr(changed)
    recovered = xor(xor(ciphertext, reused_ciphertext), original)
    assert recovered == changed
    sealed = AESGCM(KEY).encrypt(NONCE, original, CONTEXT)
    candidates = {
        'unchanged': (KEY, NONCE, sealed, CONTEXT),
        'ciphertext-byte': (KEY, NONCE, bytes([sealed[0] ^ 1]) + sealed[1:], CONTEXT),
        'tag-byte': (KEY, NONCE, sealed[:-1] + bytes([sealed[-1] ^ 1]), CONTEXT),
        'wrong-context': (KEY, NONCE, sealed, b'tenant=south;purpose=teaching'),
        'wrong-key': (bytes(range(32, 48)), NONCE, sealed, CONTEXT),
        'wrong-nonce': (KEY, bytes([NONCE[0] ^ 1]) + NONCE[1:], sealed, CONTEXT),
        'truncated': (KEY, NONCE, sealed[:8], CONTEXT),
    }
    results = {name: aead_attempt(*values) for name, values in candidates.items()}
    assert results['unchanged']['status'] == 'accepted'
    assert all(v['status'] == 'integrity-rejected' and v['consumer_calls'] == 0 for k, v in results.items() if k != 'unchanged')
    try: aead_attempt(KEY, b'bad', sealed, CONTEXT)
    except ValueError as error: api_misuse = {'status': 'inconclusive-api-input', 'exception': type(error).__name__}
    else: raise AssertionError('The deliberately invalid nonce was not rejected by the API.')
    # AESGCM does not maintain sender-side nonce uniqueness on behalf of callers.
    same_nonce_second = AESGCM(KEY).encrypt(NONCE, changed, CONTEXT)
    reused_gcm_recovery = xor(xor(sealed[:-16], same_nonce_second[:-16]), original)
    assert reused_gcm_recovery == changed
    fresh_nonce = NONCE[:-1] + bytes([NONCE[-1] ^ 1])
    fresh = AESGCM(KEY).encrypt(fresh_nonce, changed, CONTEXT)
    assert xor(xor(sealed[:-16], fresh[:-16]), original) != changed
    return {'original_plaintext': original.decode(), 'intended_changed_plaintext': changed.decode(),
            'ctr_ciphertext_hex': ciphertext.hex(), 'ctr_forged_ciphertext_hex': forged.hex(),
            'ctr_changed_plaintext': modified_plaintext.decode(),
            'ctr_reused_iv_known_plaintext_recovery': recovered.decode(),
            'aead_cases': results, 'api_misuse': api_misuse,
            'gcm_repeated_nonce_was_accepted_by_encrypt': True,
            'gcm_repeated_nonce_known_plaintext_recovery': reused_gcm_recovery.decode(),
            'fresh_nonce_same_xor_recovery_matches': False,
            'limit': 'Actual confidentiality/integrity consequences on public teaching constructions; no key recovery, GCM tag forgery, target-app permission or universal mode inference.'}


def oracle_case(plaintext):
    if not 1 <= len(plaintext) <= 15: raise ValueError('The teaching secret must fit one padded block.')
    ciphertext = cbc_encrypt(plaintext)
    control = PaddingOracle()
    valid = control.query(IV, ciphertext)
    invalid_iv = IV[:-1] + bytes([IV[-1] ^ 1])
    invalid = control.query(invalid_iv, ciphertext)
    assert valid and not invalid
    oracle = PaddingOracle()
    recovered, attempts = recover_block(IV, ciphertext, oracle)
    assert recovered == pad(plaintext) and unpad(recovered) == plaintext
    receiver = AuthenticatedReceiver(); authentic_tag = tag(IV, ciphertext)
    authentic = receiver.receive(IV, ciphertext, authentic_tag)
    assert authentic['status'] == 'accepted'
    mutations = [
        ('modified-iv', invalid_iv, ciphertext, authentic_tag, CONTEXT),
        ('modified-ciphertext', IV, bytes([ciphertext[0] ^ 1]) + ciphertext[1:], authentic_tag, CONTEXT),
        ('modified-tag', IV, ciphertext, bytes([authentic_tag[0] ^ 1]) + authentic_tag[1:], CONTEXT),
        ('changed-context', IV, ciphertext, authentic_tag, b'tenant=south;purpose=teaching'),
        ('missing-tag', IV, ciphertext, b'', CONTEXT),
    ]
    fixed_before = receiver.decrypt_calls
    fixed_results = {name: receiver.receive(iv, data, mac, context) for name, iv, data, mac, context in mutations}
    assert all(v['status'] == 'rejected' and v['consumer_calls'] == 0 for v in fixed_results.values())
    assert receiver.decrypt_calls == fixed_before
    guarded = AuthenticatedOracle(receiver, authentic_tag)
    before = receiver.decrypt_calls
    try: recover_block(IV, ciphertext, guarded)
    except ValueError as error: blocked = {'status': 'no-recovery', 'reason': str(error)}
    else: raise AssertionError('The authenticated receiver unexpectedly supplied a usable oracle.')
    blocked.update(queries=guarded.queries, decrypt_calls_during_attack=receiver.decrypt_calls - before)
    assert blocked['decrypt_calls_during_attack'] == 0
    return {'plaintext_hex': plaintext.hex(), 'iv_hex': IV.hex(), 'ciphertext_hex': ciphertext.hex(),
            'valid_padding_control': valid, 'invalid_padding_control': invalid,
            'recovered_padded_block_hex': recovered.hex(), 'recovered_plaintext_hex': unpad(recovered).hex(),
            'recovered_plaintext_text': plaintext.decode('ascii'), 'oracle_queries': oracle.queries,
            'query_budget': MAX_QUERIES, 'recovery_steps': attempts,
            'authentic_etm_control': authentic, 'fixed_mutations': fixed_results,
            'modified_records_decrypted_before_rejection': 0, 'authenticated_oracle_attempt': blocked,
            'limit': 'One mutable IV/one CBC block, PKCS7, reliable boolean oracle. No network, TLS/general-product exploit, timing-channel measurement or complete protocol assurance.'}


def run(output):
    output = Path(output)
    if output.exists(): raise ValueError('Use a new output folder; previous evidence is retained.')
    report = {'schema_version': 1, 'status': 'passed', 'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'environment': {'system': platform.system(), 'machine': platform.machine(), 'python': platform.python_version(),
                              'cryptography': importlib.metadata.version('cryptography'), 'crypto_backend': backend.openssl_version_text(),
                              'effective_uid': os.geteuid() if hasattr(os, 'geteuid') else None},
              'source_files': {'crypto_lab.py': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
              'fixture_only': 'All keys, nonces, messages and tokens are public deterministic teaching material. Never use this key/nonce policy for deployment.',
              'construction': construction_cases(), 'padding_oracles': [oracle_case(b'account=demo'), oracle_case(b'quota=0200')],
              'cleanup': 'No network/process/service/system changes; only this new output folder is written.'}
    output.mkdir(parents=True)
    (output / 'crypto-run.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        report = run(args.output)
        print(json.dumps({'status': report['status'], 'environment': report['environment'],
                          'aead_cases': {k: v['status'] for k, v in report['construction']['aead_cases'].items()},
                          'oracle_queries': [v['oracle_queries'] for v in report['padding_oracles']],
                          'fixed_decrypt_calls_during_attack': [v['authenticated_oracle_attempt']['decrypt_calls_during_attack'] for v in report['padding_oracles']]}, indent=2))
        return 0
    except (ValueError, OSError, AssertionError) as error:
        print(json.dumps({'status': 'inconclusive', 'reason': str(error)})); return 2


if __name__ == '__main__': raise SystemExit(main())
