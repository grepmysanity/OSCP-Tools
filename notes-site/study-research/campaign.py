"""Deterministic grammar exploration and same-fault reduction, CC0-1.0.

This is a small bounded teaching generator, not a coverage-guided engine.
Every replay starts a fresh local process; there is no socket or remote target.
"""
import hashlib
import re
from bounded_io import execute


def frame(payload):
    if len(payload) > 64: raise ValueError('Protocol maximum is 64 bytes.')
    return b'HELLO\nDATA ' + str(len(payload)).encode('ascii') + b'\n' + payload + b'\nQUIT\n'


def parse_frame(data):
    match = re.fullmatch(rb'HELLO\nDATA ([0-9]{1,2})\n(.*)\nQUIT\n', data, re.DOTALL)
    if not match or int(match[1]) != len(match[2]) or len(match[2]) > 64:
        raise ValueError('Reduction requires a valid teaching frame.')
    return match[2]


def cases():
    generated = [('seed-short', frame(b'ABCD')), ('seed-boundary', frame(b'A' * 8))]
    for size in [0, 1, 7, 8, 9, 10, 16, 64]:
        for byte, label in [(b'A', 'ascii'), (b'\0', 'nul')]:
            generated.append((f'length-{size}-{label}', frame(byte * size)))
    generated.extend([
        ('missing-handshake', b'DATA 4\nABCD\nQUIT\n'),
        ('crlf-handshake', b'HELLO\r\nDATA 4\nABCD\nQUIT\n'),
        ('missing-DATA', b'HELLO\nQUIT\n'),
        ('invalid-decimal', b'HELLO\nDATA X\nABCD\nQUIT\n'),
        ('protocol-limit', b'HELLO\nDATA 65\n' + b'A' * 65 + b'\nQUIT\n'),
        ('length-incomplete', b'HELLO\nDATA 4'),
        ('empty-length', b'HELLO\nDATA \n\nQUIT\n'),
        ('declared-length-mismatch', b'HELLO\nDATA 9\n' + b'A' * 8 + b'\nQUIT\n'),
        ('wrong-final-state', b'HELLO\nDATA 4\nABCD\nSTOP\n'),
        ('surplus-byte', frame(b'ABCD') + b'X'),
    ])
    return generated


def fault_signature(result):
    if result['status'] != 'completed': return None
    text = result['stderr_text']
    if 'ERROR: AddressSanitizer: heap-buffer-overflow' in text and 'in consume_data' in text:
        return 'AddressSanitizer:heap-buffer-overflow:consume_data'
    return None


def classify(result):
    signature = fault_signature(result)
    if signature: return 'same-memory-fault'
    if result['status'] != 'completed': return result['status']
    if result['exit_code'] == 0 and result['stdout_text'].startswith('ACCEPT '): return 'accepted'
    if result['exit_code'] == 65 and result['stderr_text'].startswith('REJECT '): return 'protocol-rejection'
    return 'unclassified-exit'


def explore(target, *, env=None):
    records = []
    for name, data in cases():
        run = execute([str(target)], data, env=env)
        records.append({'name': name, 'sha256': hashlib.sha256(data).hexdigest(),
                        'bytes': len(data), 'classification': classify(run),
                        'fault_signature': fault_signature(run), 'run': run})
    return records


def minimize(target, original, *, env=None):
    payload = parse_frame(original)
    expected = fault_signature(execute([str(target)], original, env=env))
    if not expected: raise ValueError('No same-fault oracle on this target/build.')
    attempts = []
    current = payload
    # Recompute declared length after each payload reduction; raw deletion can
    # otherwise only demonstrate that the protocol rejects broken framing.
    for length in range(len(payload)):
        candidate = frame(payload[:length])
        run = execute([str(target)], candidate, env=env)
        same = fault_signature(run) == expected
        attempts.append({'payload_length': length, 'same_fault': same, 'classification': classify(run)})
        if same:
            current = payload[:length]; break
    normalized = frame(b'\0' * len(current))
    if fault_signature(execute([str(target)], normalized, env=env)) == expected:
        current = b'\0' * len(current)
    reduced = frame(current)
    replays = [execute([str(target)], reduced, env=env) for _ in range(3)]
    if not all(fault_signature(r) == expected for r in replays):
        raise ValueError('Reduced input did not reproduce consistently.')
    return reduced, {'signature': expected, 'original_bytes': len(original),
                     'reduced_bytes': len(reduced), 'payload_bytes': len(current),
                     'sha256': hashlib.sha256(reduced).hexdigest(), 'attempts': attempts,
                     'replays': replays,
                     'limit': 'Smallest prefix length tested under this grammar and oracle; not a universal globally minimal crashing input.'}
