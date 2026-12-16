"""Deterministic, local educational artifacts. Never opens a network socket."""
from pathlib import Path
import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import struct
import sys
from collections import Counter
from math import log2


def checksum(data):
    if len(data) % 2: data += b'\x00'
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def frame(src, dst, sport, dport, seq, ack, flags, payload=b''):
    source = ipaddress.ip_address(src).packed; target = ipaddress.ip_address(dst).packed
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = source + target + struct.pack('!BBH', 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp) + len(payload), 1, 0, 64, 6, 0, source, target)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    ethernet = bytes.fromhex('0200000000020200000000010800')
    return ethernet + ip + tcp + payload


def capture(port=80, status=200, warm=False, opaque=False):
    client, server, sport = '192.0.2.10', '198.51.100.22', 49152
    request = b'GET /health HTTP/1.1\r\nHost: lab.example.test\r\nConnection: close\r\n\r\n'
    reason, content = ('OK', b'OK\n') if status == 200 else ('Forbidden', b'Denied\n')
    response = f'HTTP/1.1 {status} {reason}\r\nContent-Length: {len(content)}\r\nConnection: close\r\n\r\n'.encode() + content
    if opaque:
        # An opaque educational application record, not an actual TLS session.
        request = b'\x17\x03\x03\x00\x10' + bytes(range(16))
        response = b'\x17\x03\x03\x00\x10' + bytes(reversed(range(16)))
    packets = [
        frame(client, server, sport, port, 1000, 0, 2),
        frame(server, client, port, sport, 2000, 1001, 18),
        frame(client, server, sport, port, 1001, 2001, 16),
        frame(client, server, sport, port, 1001, 2001, 24, request),
        frame(server, client, port, sport, 2001, 1001 + len(request), 16),
        frame(server, client, port, sport, 2001, 1001 + len(request), 24, response),
        frame(client, server, sport, port, 1001 + len(request), 2001 + len(response), 16),
        frame(server, client, port, sport, 2001 + len(response), 1001 + len(request), 17),
        frame(client, server, sport, port, 1001 + len(request), 2002 + len(response), 16),
        frame(client, server, sport, port, 1001 + len(request), 2002 + len(response), 17),
        frame(server, client, port, sport, 2002 + len(response), 1002 + len(request), 16),
    ]
    if warm: packets = packets[3:]
    data = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for i, packet in enumerate(packets):
        data += struct.pack('<IIII', 1704067200, i * 10000, len(packet), len(packet)) + packet
    return data


STATE_MEANING = {
    'S0': 'Connection attempt seen, no reply.',
    'S1': 'Connection established, not terminated.',
    'SF': 'Normal establishment and termination.',
    'REJ': 'Connection attempt rejected.',
    'RSTO': 'Established, originator aborted (sent RST).',
    'RSTR': 'Established, responder aborted (sent RST).',
    'SH': 'Originator SYN then FIN; no responder SYN-ACK (half-open).',
    'OTH': 'No SYN seen; midstream traffic only.',
}


def log_artifacts():
    sep = '\t'
    conn_fields = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state']
    conn_rows = [
        ['1704067200.000000', 'CLAB0001', '192.0.2.10', '49152', '198.51.100.22', '80', 'tcp', 'http', '0.012', '74', '96', 'SF'],
        ['1704067201.000000', 'CLAB0002', '192.0.2.10', '49153', '198.51.100.23', '445', 'tcp', '-', '3.000', '0', '0', 'S0'],
        ['1704067202.000000', 'CLAB0003', '192.0.2.10', '49154', '198.51.100.24', '22', 'tcp', '-', '0.001', '0', '0', 'REJ'],
        ['1704067203.000000', 'CLAB0004', '192.0.2.10', '49155', '198.51.100.22', '443', 'tcp', 'ssl', '0.200', '517', '1223', 'SF'],
        ['1704067204.000000', 'CLAB0005', '192.0.2.10', '49156', '198.51.100.22', '80', 'tcp', 'http', '0.030', '88', '402', 'SF'],
    ]
    conn_head = ['#separator \\x09', '#path\tconn', '#fields\t' + sep.join(conn_fields),
                 '#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring']
    conn_log = '\n'.join(conn_head + [sep.join(r) for r in conn_rows]) + '\n'
    http_fields = ['ts', 'uid', 'method', 'host', 'uri', 'status_code', 'resp_mime_types']
    http_rows = [
        ['1704067200.012000', 'CLAB0001', 'GET', 'lab.example.test', '/health', '200', 'text/plain'],
        ['1704067204.030000', 'CLAB0005', 'GET', 'lab.example.test', '/admin', '403', 'text/html'],
    ]
    http_head = ['#separator \\x09', '#path\thttp', '#fields\t' + sep.join(http_fields),
                 '#types\ttime\tstring\tstring\tstring\tstring\tcount\tstring']
    http_log = '\n'.join(http_head + [sep.join(r) for r in http_rows]) + '\n'
    # Synthetic Snort fast-alert OUTPUT lines (what an analyst reads), not detection rules.
    snort = '\n'.join([
        '01/01-00:00:02.000000  [**] [1:2013028:6] ET POLICY curl User-Agent Outbound [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.0.2.10:49152 -> 198.51.100.22:80',
        '01/01-00:00:03.000000  [**] [1:2100498:7] GPL ATTACK_RESPONSE id check returned root [**] [Classification: Potentially Bad Traffic] [Priority: 2] {TCP} 198.51.100.22:80 -> 192.0.2.10:49152',
    ]) + '\n'
    es_hit = lambda i, src: {'_index': 'zeek-conn-2024.01.01', '_id': str(i), '_source': src}
    es_hits = {'took': 12, 'timed_out': False, '_shards': {'total': 1, 'successful': 1, 'skipped': 0, 'failed': 0},
               'hits': {'total': {'value': 2, 'relation': 'eq'}, 'max_score': 1.0, 'hits': [
                   es_hit(1, {'ts': '2024-01-01T00:00:01Z', 'id.orig_h': '192.0.2.10', 'id.resp_h': '198.51.100.23', 'id.resp_p': 445, 'conn_state': 'S0'}),
                   es_hit(2, {'ts': '2024-01-01T00:00:02Z', 'id.orig_h': '192.0.2.10', 'id.resp_h': '198.51.100.24', 'id.resp_p': 22, 'conn_state': 'REJ'})]}}
    es_empty = {'took': 3, 'timed_out': False, '_shards': {'total': 1, 'successful': 1, 'skipped': 0, 'failed': 0},
                'hits': {'total': {'value': 0, 'relation': 'eq'}, 'max_score': None, 'hits': []}}
    es_wrong = {'error': {'root_cause': [{'type': 'index_not_found_exception', 'reason': 'no such index [zeek-con-2024.01.01]', 'index': 'zeek-con-2024.01.01'}],
                          'type': 'index_not_found_exception', 'reason': 'no such index [zeek-con-2024.01.01]'}, 'status': 404}
    broken = '\n'.join(conn_head + ['1704067200.000000\tCLABBAD\t192.0.2.10']) + '\n'
    return {
        'zeek-conn.log': conn_log.encode(), 'zeek-http.log': http_log.encode(), 'snort-fast.log': snort.encode(),
        'es-hits.json': (json.dumps(es_hits, indent=2) + '\n').encode(),
        'es-empty.json': (json.dumps(es_empty, indent=2) + '\n').encode(),
        'es-wrongindex.json': (json.dumps(es_wrong, indent=2) + '\n').encode(),
        'zeek-conn-broken.log': broken.encode(),
    }


def host_artifacts():
    snapshot = {
        'principal': {'user': 'analyst', 'uid': 1000, 'groups': ['analyst', 'developers']},
        'files': [
            {'path': '/etc/shadow', 'owner': 'root', 'group': 'shadow', 'mode': '0640'},
            {'path': '/opt/app/config.yml', 'owner': 'root', 'group': 'developers', 'mode': '0664'},
            {'path': '/usr/local/bin/backup', 'owner': 'root', 'group': 'developers', 'mode': '4775'},
            {'path': '/srv/data', 'owner': 'analyst', 'group': 'analyst', 'mode': '0700'},
            {'path': '/var/tmp/cache', 'owner': 'root', 'group': 'root', 'mode': '0777'},
        ],
        'sudo_rules': [{'principal': '%developers', 'run_as': 'root', 'commands': ['/usr/bin/systemctl restart app'], 'nopasswd': True}],
        'listeners': [{'proto': 'tcp', 'address': '0.0.0.0', 'port': 8080, 'process': 'app'}],
    }
    locked = {
        'principal': {'user': 'analyst', 'uid': 1000, 'groups': ['analyst']},
        'files': [
            {'path': '/etc/shadow', 'owner': 'root', 'group': 'shadow', 'mode': '0640'},
            {'path': '/opt/app/config.yml', 'owner': 'root', 'group': 'root', 'mode': '0640'},
            {'path': '/usr/local/bin/backup', 'owner': 'root', 'group': 'root', 'mode': '0755'},
            {'path': '/srv/data', 'owner': 'analyst', 'group': 'analyst', 'mode': '0750'},
        ],
        'sudo_rules': [],
        'listeners': [{'proto': 'tcp', 'address': '127.0.0.1', 'port': 8080, 'process': 'app'}],
    }
    broken = {'principal': {'user': 'analyst', 'groups': ['analyst']}, 'files': [{'path': '/x', 'owner': 'root', 'group': 'root', 'mode': '97xx'}]}
    return {'host-snapshot.json': (json.dumps(snapshot, indent=2) + '\n').encode(),
            'host-locked.json': (json.dumps(locked, indent=2) + '\n').encode(),
            'host-broken.json': (json.dumps(broken, indent=2) + '\n').encode()}


def windows_artifacts():
    snapshot = {
        'principal': {'user': 'CORP\\analyst', 'admin': False, 'groups': ['CORP\\Developers', 'BUILTIN\\Users'],
                      'privileges': ['SeChangeNotifyPrivilege', 'SeImpersonatePrivilege']},
        'services': [
            {'name': 'AppSvc', 'binary_path': 'C:\\Program Files\\App\\app.exe', 'run_as': 'LocalSystem', 'start': 'auto', 'binary_writable_by': ['CORP\\Developers'], 'path_quoted': True},
            {'name': 'HelperSvc', 'binary_path': 'C:\\Program Files\\Common Helper\\helper.exe', 'run_as': 'LocalSystem', 'start': 'auto', 'binary_writable_by': [], 'path_quoted': False},
        ],
        'firewall': {'active_profile': 'Public', 'inbound_default': 'block',
                     'rules': [{'name': 'App 8080', 'direction': 'inbound', 'action': 'allow', 'port': 8080, 'profile': 'Public'}]},
        'objects': [
            {'path': 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'type': 'registry', 'writable_by': ['CORP\\Developers']},
            {'path': 'C:\\inetpub\\config.xml', 'type': 'file', 'writable_by': ['BUILTIN\\Users']},
        ],
    }
    locked = {
        'principal': {'user': 'CORP\\analyst', 'admin': False, 'groups': ['BUILTIN\\Users'], 'privileges': ['SeChangeNotifyPrivilege']},
        'services': [
            {'name': 'AppSvc', 'binary_path': 'C:\\Program Files\\App\\app.exe', 'run_as': 'NT SERVICE\\AppSvc', 'start': 'auto', 'binary_writable_by': [], 'path_quoted': True},
        ],
        'firewall': {'active_profile': 'Domain', 'inbound_default': 'block', 'rules': []},
        'objects': [
            {'path': 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'type': 'registry', 'writable_by': ['BUILTIN\\Administrators']},
            {'path': 'C:\\inetpub\\config.xml', 'type': 'file', 'writable_by': ['BUILTIN\\Administrators']},
        ],
    }
    broken = {'principal': {'user': 'CORP\\analyst'}, 'services': []}
    return {'windows-snapshot.json': (json.dumps(snapshot, indent=2) + '\n').encode(),
            'windows-locked.json': (json.dumps(locked, indent=2) + '\n').encode(),
            'windows-broken.json': (json.dumps(broken, indent=2) + '\n').encode()}


def file_artifacts():
    # A file whose magic (ZIP container) contradicts its .pdf name. No executable content.
    disguised = b'PK\x03\x04\x14\x00\x00\x00\x00\x00' + b'synthetic container entry: not a pdf\n'
    # Plain text carrying indicators as strings, to be read as leads, not proof.
    sample = ('Synthetic triage sample.\n'
              'Contact: analyst@lab.example.test\n'
              'Fetch: https://downloads.example.test/update?id=7 from 198.51.100.22\n'
              'Encoded note: ' + base64.b64encode(b'harmless sample blob for training').decode() + '\n'
              'Mentions the tokens powershell and certutil as literal strings only.\n').encode()
    # A benign file that merely contains an alarming-looking string in its content.
    benign = b'Welcome. This note prints the label uid=0(root) as example text. Nothing is executed here.\n'
    # Opaque bytes with no printable strings of length 4+.
    opaque = bytes([0x00, 0x01, 0x02, 0x03, 0xff, 0xfe, 0x10, 0x11, 0x00, 0x7f]) * 3
    return {'disguised.pdf': disguised, 'sample-indicators.txt': sample,
            'benign-root.txt': benign, 'opaque.bin': opaque}


def _high_entropy_bytes(n, seed):
    out = bytearray()
    cur = seed
    while len(out) < n:
        cur = hashlib.sha256(cur).digest()
        out += cur
    return bytes(out[:n])


def binary_artifacts():
    # Structure descriptors with real byte blobs so entropy is computed, not asserted.
    # These are NOT runnable executables; the samples are data blobs for triage teaching.
    text_code = bytes([0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x90, 0xc9, 0xc3]) * 96
    rdata = (b'GET /update?id=7 HTTP/1.1\r\nHost: downloads.example.test\r\n\r\nstatus=ok\n') * 12
    packed = _high_entropy_bytes(2048, b'packed-section-seed')
    sample = {
        'format': 'PE', 'arch': 'x86-64', 'bitness': 64, 'type': 'exe', 'subsystem': 'console', 'is_signed': False,
        'sections': [
            {'name': '.text', 'size': len(text_code), 'sample_b64': base64.b64encode(text_code).decode()},
            {'name': '.rdata', 'size': len(rdata), 'sample_b64': base64.b64encode(rdata).decode()},
            {'name': '.packed', 'size': len(packed), 'sample_b64': base64.b64encode(packed).decode()},
        ],
        'imports': [
            {'library': 'KERNEL32.dll', 'functions': ['VirtualAlloc', 'VirtualProtect', 'GetProcAddress', 'LoadLibraryA', 'CreateFileW']},
            {'library': 'WS2_32.dll', 'functions': ['WSAStartup', 'connect', 'send', 'recv']},
            {'library': 'ADVAPI32.dll', 'functions': ['CryptAcquireContextW', 'CryptEncrypt']},
        ],
    }
    benign_text = bytes([0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x05, 0x10]) * 192
    benign_rdata = (b'Settings saved. Open file. Print document. About dialog.\n') * 12
    benign = {
        'format': 'PE', 'arch': 'x86-64', 'bitness': 64, 'type': 'exe', 'subsystem': 'GUI', 'is_signed': True,
        'sections': [
            {'name': '.text', 'size': len(benign_text), 'sample_b64': base64.b64encode(benign_text).decode()},
            {'name': '.rdata', 'size': len(benign_rdata), 'sample_b64': base64.b64encode(benign_rdata).decode()},
        ],
        'imports': [
            {'library': 'KERNEL32.dll', 'functions': ['CreateFileW', 'ReadFile', 'WriteFile', 'CloseHandle']},
            {'library': 'USER32.dll', 'functions': ['MessageBoxW', 'CreateWindowExW']},
            {'library': 'GDI32.dll', 'functions': ['TextOutW']},
        ],
    }
    broken = {'format': 'PE', 'sections': [{'name': '.text', 'size': 10, 'sample_b64': 'not valid base64!!'}], 'imports': []}
    return {'binary-sample.json': (json.dumps(sample, indent=2) + '\n').encode(),
            'binary-benign.json': (json.dumps(benign, indent=2) + '\n').encode(),
            'binary-broken.json': (json.dumps(broken, indent=2) + '\n').encode()}


def password_artifacts():
    """Known teaching passwords only; the descriptor records the actual producer."""
    def descriptor(password, algorithm='sha256', salt=b'', iterations=1):
        digest = (hashlib.sha256(password.encode('utf-8')).hexdigest() if algorithm == 'sha256'
                  else hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations).hex())
        return {'fixture_version': 1, 'fixture_only': True, 'producer': 'fixture_lab.py deterministic educational generator',
                'algorithm': algorithm, 'encoding': 'utf-8', 'normalization': 'none', 'digest_hex': digest,
                'salt_hex': salt.hex(), 'iterations': iterations, 'account': 'TEACHING-ONLY'}
    raw = descriptor('Maple!42')
    return {
        'password-sha256.json': (json.dumps(raw, indent=2) + '\n').encode(),
        'password-changed.json': (json.dumps(descriptor('Copper7?'), indent=2) + '\n').encode(),
        'password-salted.json': (json.dumps(descriptor('Copper7?', 'pbkdf2-hmac-sha256', b'fixed-teaching-salt', 1000), indent=2) + '\n').encode(),
        'password-unicode.json': (json.dumps(descriptor('Caf\u00e9-73'), indent=2) + '\n').encode(),
        'password-broken.json': (json.dumps({**raw, 'digest_hex': 'not-a-digest'}, indent=2) + '\n').encode(),
        'password-hash.txt': (raw['digest_hex'] + '\n').encode(),
        'password-candidates.txt': b'winter\nMaple!42\nsummer\n',
        'password-negative.txt': b'winter\nsummer\n',
        'password-changed-candidates.txt': 'winter\nCopper7?\nCaf\u00e9-73\n'.encode('utf-8'),
    }


def recover_password(path, candidates_path):
    """Perform a bounded offline dictionary check, never an online login."""
    if path.stat().st_size > 65536 or candidates_path.stat().st_size > 1024 * 1024:
        raise ValueError('Descriptor/candidates exceed the 64 KiB/1 MiB limits.')
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('fixture_only') is not True or type(data.get('fixture_version')) is not int or data['fixture_version'] != 1:
        raise ValueError('A version-1 educational password descriptor is required.')
    algorithm = data.get('algorithm')
    if algorithm not in {'sha256', 'pbkdf2-hmac-sha256'} or data.get('encoding') != 'utf-8' or data.get('normalization') != 'none':
        raise ValueError('Unsupported producer/encoding; length alone cannot identify a password hash.')
    if not isinstance(data.get('digest_hex'), str) or not re.fullmatch(r'[0-9a-fA-F]{64}', data['digest_hex']):
        raise ValueError('SHA-256 output must be exactly 32 bytes encoded as hexadecimal.')
    salt_hex, iterations = data.get('salt_hex'), data.get('iterations')
    if not isinstance(salt_hex, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){0,64}', salt_hex) or type(iterations) is not int:
        raise ValueError('Invalid salt or iteration count.')
    if algorithm == 'sha256' and (salt_hex or iterations != 1):
        raise ValueError('Raw SHA-256 requires no salt and one digest operation.')
    if algorithm == 'pbkdf2-hmac-sha256' and (not salt_hex or not 1 <= iterations <= 100000):
        raise ValueError('This teaching KDF requires a salt and 1..100000 iterations.')
    # Preserve spaces and Unicode bytes; remove only LF/CRLF record delimiters.
    raw = candidates_path.read_bytes()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('Candidates must be valid UTF-8; no replacement decoding.') from error
    lines = text.split('\n')
    if lines and lines[-1] == '': lines.pop()
    candidates = [line[:-1] if line.endswith('\r') else line for line in lines]
    if not 1 <= len(candidates) <= 4096 or any(len(c.encode('utf-8')) > 256 for c in candidates):
        raise ValueError('Use 1..4096 candidate lines of at most 256 UTF-8 bytes each.')
    if len(candidates) * iterations > 2000000:
        raise ValueError('Teaching work budget exceeded; reduce the candidate set or use a dedicated tool.')
    expected = bytes.fromhex(data['digest_hex'])
    salt = bytes.fromhex(salt_hex)
    recovered = None
    tested = 0
    for candidate in candidates:
        tested += 1
        encoded = candidate.encode('utf-8')
        digest = (hashlib.sha256(encoded).digest() if algorithm == 'sha256'
                  else hashlib.pbkdf2_hmac('sha256', encoded, salt, iterations))
        if hmac.compare_digest(digest, expected):
            recovered = candidate
            break
    return {'fixture_only': True, 'algorithm': algorithm, 'encoding': 'utf-8', 'normalization': 'none',
            'artifact_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'candidate_file_sha256': hashlib.sha256(raw).hexdigest(), 'candidates_available': len(candidates),
            'candidates_tested': tested, 'status': 'recovered' if recovered is not None else 'exhausted candidate set',
            'recovered_teaching_password': recovered, 'offline_digest_match': recovered is not None,
            'limit': 'Only the supplied candidate bytes and producer were checked. A matching digest does not establish a login, rights or use on another account. Exhaustion does not prove password strength.'}


def generate(output):
    output.mkdir(parents=True, exist_ok=True)
    artifacts = {
        'http-success.pcap': capture(), 'http-denied.pcap': capture(port=8080, status=403),
        'warm-start.pcap': capture(warm=True), 'opaque-records.pcap': capture(port=443, opaque=True),
        'truncated.pcap': capture()[:-9],
    }
    artifacts.update(log_artifacts())
    artifacts.update(host_artifacts())
    artifacts.update(windows_artifacts())
    artifacts.update(file_artifacts())
    artifacts.update(binary_artifacts())
    artifacts.update(password_artifacts())
    cases = {
        'credential-success.json': {'requested_principal': 'LAB\\analyst', 'effective_principal': 'LAB\\analyst', 'authentication': 'accepted', 'action': 'read_training_marker', 'allowed_actions': ['read_training_marker'], 'marker': 'TRAINING-MARKER-READ'},
        'credential-denied.json': {'requested_principal': 'LAB\\analyst', 'effective_principal': 'LAB\\analyst', 'authentication': 'accepted', 'action': 'execute_process', 'allowed_actions': ['read_training_marker'], 'marker': 'TRAINING-MARKER-READ'},
        'credential-guest.json': {'requested_principal': 'LAB\\analyst', 'effective_principal': 'LAB\\guest', 'authentication': 'accepted', 'action': 'read_training_marker', 'allowed_actions': ['read_training_marker'], 'marker': 'GUEST-READ'},
        'credential-rejected.json': {'requested_principal': 'LAB\\analyst', 'effective_principal': 'LAB\\analyst', 'authentication': 'rejected', 'action': 'read_training_marker', 'allowed_actions': ['read_training_marker'], 'marker': 'TRAINING-MARKER-READ'},
        'credential-broken.json': {'requested_principal': 'LAB\\analyst', 'authentication': 'accepted'},
    }
    for name, value in cases.items(): artifacts[name] = (json.dumps(value, indent=2) + '\n').encode()
    manifest = {'fixture_version': 7, 'scope': 'Generated educational artifacts and bounded real offline password digest checks; no actual authentication, remote access, network capture, detection engine, log ingestion or cryptographic TLS validation.',
                'created_with': 'Python standard library fixture_lab.py', 'clock': 'Synthetic 2024-01-01 UTC timestamps, not a capture or detection date.', 'files': {}}
    for name, data in artifacts.items():
        (output / name).write_bytes(data)
        manifest['files'][name] = {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def inspect_credential(path):
    if path.stat().st_size > 65536: raise ValueError('Credential fixture exceeds the 64 KiB limit.')
    data = json.loads(path.read_text())
    required = {'requested_principal', 'effective_principal', 'authentication', 'action', 'allowed_actions', 'marker'}
    if not isinstance(data, dict) or set(data) != required: raise ValueError('Fixture schema incomplete or contains unexpected fields.')
    if any(not isinstance(data[k], str) for k in required - {'allowed_actions'}): raise ValueError('Text fields must be strings.')
    if not isinstance(data['allowed_actions'], list) or not all(isinstance(x, str) for x in data['allowed_actions']): raise ValueError('Allowed actions must be a text list.')
    if data['authentication'] not in ('accepted', 'rejected', 'indeterminate'): raise ValueError('Unknown authentication state.')
    accepted = data['authentication'] == 'accepted'
    principal_matches = accepted and data['requested_principal'] == data['effective_principal']
    allowed = accepted and data['action'] in data['allowed_actions']
    return {'fixture_only': True, 'authentication': data['authentication'],
            'effective_principal': data['effective_principal'], 'requested_identity_confirmed': principal_matches,
            'requested_action': data['action'], 'authorization': 'allowed' if allowed else 'denied' if accepted else 'not tested',
            'observed_effect': data['marker'] if allowed else None,
            'supports_claimed_capability': principal_matches and allowed}


def inspect_pcap(path, port=None):
    if path.stat().st_size > 4 * 1024 * 1024: raise ValueError('Fixture inspector accepts at most 4 MiB; use a full analyzer for larger artifacts.')
    data = path.read_bytes()
    if len(data) < 24 or data[:4] != bytes.fromhex('d4c3b2a1'): raise ValueError('Only little-endian classic PCAP is supported; pcapng and other formats need Wireshark/TShark.')
    magic, major, minor, zone, sigfigs, snaplen, linktype = struct.unpack('<IHHIIII', data[:24])
    if (major, minor) != (2, 4) or linktype != 1: raise ValueError('Expected PCAP 2.4 with Ethernet link type.')
    offset = 24; count = 0; rows = []; handshake = set(); truncated = False
    while offset < len(data):
        if offset + 16 > len(data): raise ValueError('Incomplete PCAP record header; absence of packets is not a valid conclusion.')
        seconds, usec, incl, orig = struct.unpack('<IIII', data[offset:offset+16]); offset += 16
        if incl > snaplen or incl > orig or usec >= 1000000 or offset + incl > len(data): raise ValueError('Incomplete or invalid captured record; collect/recover the artifact before interpretation.')
        packet = data[offset:offset+incl]; offset += incl; count += 1
        truncated |= incl < orig
        if len(packet) < 54 or packet[12:14] != b'\x08\x00': raise ValueError('Fixture inspector expects Ethernet IPv4/TCP; use a full analyzer for other protocols.')
        ip = packet[14:]; ihl = (ip[0] & 15) * 4
        if ip[0] >> 4 != 4 or ihl < 20 or len(ip) < ihl or ip[9] != 6: raise ValueError('Unsupported IP/TCP layout.')
        total = struct.unpack('!H', ip[2:4])[0]
        if struct.unpack('!H', ip[6:8])[0] & 0x3fff: raise ValueError('Fragmented IPv4 is outside this fixture inspector; use a full analyzer.')
        if total < ihl + 20: raise ValueError('IPv4 total length cannot contain the TCP header.')
        if checksum(ip[:ihl]) != 0 or total > len(ip): raise ValueError('Bad IPv4 checksum or truncated IPv4 payload.')
        tcp = ip[ihl:total]
        if len(tcp) < 20: raise ValueError('TCP header is incomplete.')
        sport, dport = struct.unpack('!HH', tcp[:4]); hlen = (tcp[12] >> 4) * 4
        if hlen < 20 or len(tcp) < hlen: raise ValueError('TCP header length is invalid.')
        pseudo = ip[12:20] + struct.pack('!BBH', 0, 6, len(tcp))
        if checksum(pseudo + tcp) != 0: raise ValueError('Bad TCP checksum in this synthetic fixture; real offload captures need broader analysis.')
        payload = tcp[hlen:]; flags = tcp[13]
        if port is not None and port not in (sport, dport): continue
        if flags & 2: handshake.add('SYN+ACK' if flags & 16 else 'SYN')
        row = {'frame': count, 'timestamp_utc': seconds + usec/1000000, 'source': str(ipaddress.ip_address(ip[12:16])),
               'destination': str(ipaddress.ip_address(ip[16:20])), 'source_port': sport, 'destination_port': dport,
               'tcp_flags_hex': hex(flags), 'payload_bytes': len(payload)}
        if payload.startswith(b'GET '): row['application'] = payload.split(b'\r\n', 1)[0].decode('ascii')
        elif payload.startswith(b'HTTP/'): row['application'] = payload.split(b'\r\n', 1)[0].decode('ascii')
        elif payload: row['application'] = 'Opaque application bytes; no content/cryptographic claim.'
        rows.append(row)
    return {'fixture_only': True, 'frames_in_artifact': count, 'matched_frames': len(rows), 'requested_port': port,
            'capture_truncation_flag': truncated, 'handshake_observations': sorted(handshake),
            'handshake_scope': 'Matched packets only; SYN flags alone do not verify a completed handshake.',
            'scope_limit': 'Small Ethernet/IPv4/TCP fixture inspector; not a general dissector, session reassembler or TLS validator.', 'records': rows}


def _zeek(lines):
    fields = None
    rows = []
    for line in lines:
        if line.startswith('#'):
            if line.startswith('#fields'):
                fields = line.split('\t')[1:]
            continue
        if not line:
            continue
        if fields is None:
            raise ValueError('Zeek log has data before a #fields header.')
        cells = line.split('\t')
        if len(cells) != len(fields):
            raise ValueError('Zeek row column count does not match the #fields header; the log is truncated or malformed.')
        rows.append(dict(zip(fields, cells)))
    if fields is None:
        raise ValueError('No #fields header found; this is not a readable Zeek TSV log.')
    if 'conn_state' in fields:
        conns = [{'uid': r['uid'], 'orig': r.get('id.orig_h'), 'resp': r.get('id.resp_h'),
                  'resp_port': r.get('id.resp_p'), 'service': r.get('service'), 'conn_state': r['conn_state'],
                  'conn_state_meaning': STATE_MEANING.get(r['conn_state'], 'Unrecognized state; consult Zeek documentation.'),
                  'orig_bytes': r.get('orig_bytes'), 'resp_bytes': r.get('resp_bytes')} for r in rows]
        return {'fixture_only': True, 'kind': 'zeek-conn', 'records': len(conns), 'connections': conns,
                'states_present': {c['conn_state']: c['conn_state_meaning'] for c in conns},
                'limit': 'conn_state summarizes the observed TCP/flow outcome, not successful application activity, authorization or compromise. A missing uid here may still exist in another log or outside collection.'}
    if 'method' in fields or 'status_code' in fields:
        reqs = [{'uid': r.get('uid'), 'method': r.get('method'), 'host': r.get('host'), 'uri': r.get('uri'),
                 'status_code': r.get('status_code'), 'resp_mime_types': r.get('resp_mime_types')} for r in rows]
        return {'fixture_only': True, 'kind': 'zeek-http', 'records': len(reqs), 'requests': reqs,
                'limit': 'A status_code is the server reply Zeek parsed from cleartext HTTP. It does not establish who was authenticated or that a request achieved an attacker objective. Correlate uid with conn.log; encrypted sessions appear without URIs.'}
    raise ValueError('Unsupported Zeek log type; this inspector reads conn and http logs only.')


SNORT = re.compile(r'^(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+(.*?)\s+\[\*\*\]\s+(?:\[Classification:\s*(.*?)\]\s+)?\[Priority:\s*(\d+)\]\s+\{(\w+)\}\s+(\S+)\s+->\s+(\S+)\s*$')


def _snort(lines):
    alerts = []
    for line in lines:
        if not line:
            continue
        m = SNORT.match(line)
        if not m:
            raise ValueError('Line is not a recognized Snort fast-alert record; confirm the file is fast.log output.')
        alerts.append({'timestamp': m[1], 'gid': int(m[2]), 'sid': int(m[3]), 'rev': int(m[4]), 'message': m[5],
                       'classification': m[6], 'priority': int(m[7]), 'proto': m[8], 'source': m[9], 'destination': m[10]})
    if not alerts:
        raise ValueError('No Snort alerts present; an empty alert file is not proof that nothing occurred.')
    return {'fixture_only': True, 'kind': 'snort', 'alerts': len(alerts), 'signatures': alerts,
            'interpretation': 'Each alert is a signature match on observed bytes. The classification and priority are the rule author’s judgment, not confirmation of compromise. For example, an "id check returned root" alert can fire on that string appearing in benign content.',
            'limit': 'An alert localizes where to look. Confirm impact from correlated flow, host and application evidence; absence of alerts only means no configured signature matched the collected traffic.'}


def inspect_logs(path):
    if path.stat().st_size > 1024 * 1024:
        raise ValueError('Log fixture inspector accepts at most 1 MiB; use the real analysis stack for larger logs.')
    text = path.read_text()
    stripped = text.lstrip()
    if stripped.startswith('{'):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as error:
            raise ValueError('Elasticsearch response is not valid JSON: ' + str(error))
        if 'error' in obj:
            err = obj['error'].get('type') if isinstance(obj['error'], dict) else str(obj['error'])
            return {'fixture_only': True, 'kind': 'elasticsearch', 'query_status': 'failed', 'error_type': err,
                    'http_status': obj.get('status'),
                    'interpretation': 'The query failed (for example a wrong or absent index). A failed query is not evidence that no events occurred; fix the index/time/field and re-run.',
                    'limit': 'Resolve the query error before concluding anything about activity.'}
        hits = obj.get('hits', {})
        total = hits.get('total', {})
        value = total.get('value') if isinstance(total, dict) else total
        if value is None:
            raise ValueError('Response has no hits.total; this is not a standard search response.')
        returned = len(hits.get('hits', []))
        interp = ('Matching documents exist in this index and time window.' if value else
                  'Zero hits for THIS index, time range and query. That is not proof nothing happened: the data may be in another index/time, not ingested, filtered out, or carried in encrypted traffic that was never logged.')
        return {'fixture_only': True, 'kind': 'elasticsearch', 'query_status': 'ok',
                'total_hits': value, 'relation': total.get('relation') if isinstance(total, dict) else None,
                'returned_documents': returned, 'indices': sorted({h.get('_index') for h in hits.get('hits', [])}),
                'interpretation': interp,
                'limit': 'Hit counts describe indexed data only; they do not measure ground-truth activity or prove intent.'}
    lines = text.splitlines()
    first = next((l for l in lines if l.strip()), '')
    if first.startswith('#'):
        return _zeek(lines)
    if SNORT.match(first):
        return _snort(lines)
    raise ValueError('Unrecognized log format; this inspector reads Zeek TSV, Snort fast.log and Elasticsearch JSON responses.')


def _perm_class(perm, cls):
    shift = {'owner': 6, 'group': 3, 'other': 0}[cls]
    bits = (perm >> shift) & 7
    return {'read': bool(bits & 4), 'write': bool(bits & 2), 'execute': bool(bits & 1)}


def inspect_host(path):
    if path.stat().st_size > 1024 * 1024:
        raise ValueError('Host snapshot inspector accepts at most 1 MiB.')
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or 'principal' not in data or 'files' not in data:
        raise ValueError('Snapshot must be an object with principal and files.')
    principal = data['principal']
    if not isinstance(principal, dict) or 'user' not in principal or not isinstance(principal.get('groups'), list):
        raise ValueError('principal needs a user and a groups list.')
    user = principal['user']
    groups = set(principal['groups'])
    files = []
    unsafe = []
    for entry in data['files']:
        if not isinstance(entry, dict) or 'mode' not in entry:
            raise ValueError('File entry needs a mode: ' + str(entry.get('path') if isinstance(entry, dict) else entry))
        try:
            perm = int(str(entry['mode']), 8)
        except ValueError:
            raise ValueError('File mode is not octal: ' + str(entry.get('path')))
        if not 0 <= perm <= 0o7777:
            raise ValueError('File mode out of range: ' + str(entry.get('path')))
        owner, group = entry.get('owner'), entry.get('group')
        applied = 'owner' if user == owner else 'group' if group in groups else 'other'
        effective = _perm_class(perm, applied)
        flags = []
        setuid, sticky = bool(perm & 0o4000), bool(perm & 0o1000)
        other_w, group_w = bool(perm & 0o0002), bool(perm & 0o0020)
        if setuid and owner == 'root' and (other_w or (group_w and group in groups)):
            flags.append('setuid-root and writable by a non-root principal — unsafe; a writer controls code that runs as root')
        elif setuid and owner == 'root':
            flags.append('setuid-root (elevated-trust surface; confirm it is intended and unmodified)')
        if other_w and not sticky:
            flags.append('world-writable without the sticky bit — unsafe on a shared or privileged path')
        files.append({'path': entry.get('path'), 'owner': owner, 'group': group, 'mode': oct(perm),
                      'class_applied': applied, 'effective': effective, 'flags': flags})
        unsafe.extend(str(entry.get('path')) + ': ' + flag for flag in flags)
    sudo = []
    for rule in data.get('sudo_rules', []):
        who = rule.get('principal', '')
        if who == user or (who.startswith('%') and who[1:] in groups):
            sudo.append({'via': who, 'run_as': rule.get('run_as'), 'commands': rule.get('commands', []), 'nopasswd': bool(rule.get('nopasswd'))})
    return {'fixture_only': True, 'principal': user, 'groups': sorted(groups), 'files': files,
            'sudo_reach': sudo, 'listeners': data.get('listeners', []), 'unsafe_findings': unsafe,
            'limit': 'Standard Unix mode evaluation only. It does not read POSIX ACLs, SELinux/AppArmor, mount options, file capabilities or runtime state, and it does not execute anything. Verify on the host and confirm the smallest safe correction before changing a control.'}


PRIVILEGED_RUN_AS = {'LocalSystem', 'NT AUTHORITY\\SYSTEM', 'SYSTEM', 'NetworkService', 'NT AUTHORITY\\NETWORK SERVICE', 'LocalService', 'NT AUTHORITY\\LOCAL SERVICE'}
NOTABLE_PRIVILEGES = {'SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeDebugPrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeTcbPrivilege'}
BROAD_PRINCIPALS = {'Everyone', 'Authenticated Users', 'NT AUTHORITY\\Authenticated Users', 'BUILTIN\\Users', 'Users'}


def inspect_windows(path):
    if path.stat().st_size > 1024 * 1024:
        raise ValueError('Windows snapshot inspector accepts at most 1 MiB.')
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or 'principal' not in data:
        raise ValueError('Snapshot must be an object with a principal.')
    principal = data['principal']
    if not isinstance(principal, dict) or 'user' not in principal or not isinstance(principal.get('groups'), list):
        raise ValueError('principal needs a user and a groups list.')
    user = principal['user']
    ids = {user} | set(principal['groups'])

    def writers(entries):
        if not isinstance(entries, list):
            raise ValueError('writable_by / binary_writable_by must be a list.')
        return [e for e in entries if e in ids or e in BROAD_PRINCIPALS]

    unsafe = []
    services = []
    for svc in data.get('services', []):
        who = writers(svc.get('binary_writable_by', []))
        privileged = svc.get('run_as') in PRIVILEGED_RUN_AS
        flags = []
        if who and privileged:
            flags.append('service binary writable by this principal; a writer controls code that runs as ' + str(svc.get('run_as')))
        if not svc.get('path_quoted', True) and ' ' in str(svc.get('binary_path', '')) and privileged:
            flags.append('unquoted service path with spaces; verify no writable intermediate directory permits a hijack')
        services.append({'name': svc.get('name'), 'run_as': svc.get('run_as'), 'path_quoted': svc.get('path_quoted'),
                         'writable_by_principal': bool(who), 'flags': flags})
        unsafe.extend(str(svc.get('name')) + ': ' + f for f in flags)
    firewall = data.get('firewall', {})
    profile = firewall.get('active_profile')
    exposed = [r for r in firewall.get('rules', []) if r.get('direction') == 'inbound' and r.get('action') == 'allow']
    fw_flags = []
    if profile == 'Public':
        for r in exposed:
            fw_flags.append('inbound allow on the Public profile (port ' + str(r.get('port')) + '); confirm the exposure is intended')
    unsafe.extend(fw_flags)
    objects = []
    for obj in data.get('objects', []):
        who = writers(obj.get('writable_by', []))
        flags = []
        target = str(obj.get('path', ''))
        if who and ('\\CurrentVersion\\Run' in target or '\\Services\\' in target):
            flags.append('autorun/persistence-relevant location writable by this principal')
        objects.append({'path': obj.get('path'), 'type': obj.get('type'), 'effective_write': bool(who), 'flags': flags})
        unsafe.extend(target + ': ' + f for f in flags)
    return {'fixture_only': True, 'principal': user, 'is_admin': bool(principal.get('admin')),
            'notable_privileges': sorted(set(principal.get('privileges', [])) & NOTABLE_PRIVILEGES),
            'services': services,
            'firewall': {'active_profile': profile, 'inbound_default': firewall.get('inbound_default'),
                         'inbound_allow_rules': [{'name': r.get('name'), 'port': r.get('port')} for r in exposed], 'flags': fw_flags},
            'objects': objects, 'unsafe_findings': unsafe,
            'limit': 'Reads a described snapshot of tokens, service metadata, firewall profile and object ACLs. It does not query a live host, resolve SDDL or nested group membership, read effective MIC/UAC state, or execute anything. Confirm effective rights and the smallest safe correction on the host.'}


MAGICS = [(b'MZ', 'PE/DOS executable (MZ)'), (b'\x7fELF', 'ELF executable'), (b'%PDF', 'PDF document'),
          (b'PK\x03\x04', 'ZIP / Office Open XML container'), (b'\x1f\x8b', 'gzip compressed'),
          (b'\x89PNG\r\n\x1a\n', 'PNG image'), (b'GIF8', 'GIF image'), (b'\xff\xd8\xff', 'JPEG image')]
EXT_TYPE = {'pdf': 'PDF document', 'zip': 'ZIP / Office Open XML container', 'docx': 'ZIP / Office Open XML container',
            'xlsx': 'ZIP / Office Open XML container', 'pptx': 'ZIP / Office Open XML container', 'png': 'PNG image',
            'jpg': 'JPEG image', 'jpeg': 'JPEG image', 'gif': 'GIF image', 'exe': 'PE/DOS executable (MZ)',
            'dll': 'PE/DOS executable (MZ)', 'gz': 'gzip compressed', 'txt': 'text', 'log': 'text', 'csv': 'text', 'json': 'text'}
NOTABLE_TOKENS = ['powershell', 'cmd.exe', '/bin/sh', '/bin/bash', 'virtualalloc', 'createremotethread',
                  'rundll32', 'regsvr32', 'certutil', 'mshta', 'wget', 'curl', 'bitsadmin']
URL_RE = re.compile(r'https?://[^\s"\'<>]+')
IPV4_RE = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b')
EMAIL_RE = re.compile(r'\b[\w.+-]+@[\w-]+\.[\w.-]+\b')
B64_RE = re.compile(r'\b[A-Za-z0-9+/]{24,}={0,2}\b')


def _strings(data, minlen=4, cap=300):
    out, cur = [], bytearray()
    for byte in data:
        if 0x20 <= byte <= 0x7e:
            cur.append(byte)
            continue
        if len(cur) >= minlen:
            out.append(cur.decode('ascii'))
        cur = bytearray()
        if len(out) >= cap:
            return out
    if len(cur) >= minlen and len(out) < cap:
        out.append(cur.decode('ascii'))
    return out


def inspect_file(path):
    if path.stat().st_size > 5 * 1024 * 1024:
        raise ValueError('File triage inspector accepts at most 5 MiB; use a full forensic tool for larger files.')
    data = path.read_bytes()
    detected = next((label for magic, label in MAGICS if data.startswith(magic)), None)
    if detected is None:
        printable = sum(1 for b in data if 0x20 <= b <= 0x7e or b in (9, 10, 13))
        detected = 'text' if data and printable / len(data) > 0.9 else 'unknown / opaque bytes'
    ext = path.suffix.lower().lstrip('.')
    claimed = EXT_TYPE.get(ext)
    mismatch = bool(claimed and detected != 'unknown / opaque bytes' and claimed != detected)
    strings = _strings(data)
    joined = '\n'.join(strings)
    low = joined.lower()
    indicators = {'urls': sorted(set(URL_RE.findall(joined)))[:20], 'ipv4': sorted(set(IPV4_RE.findall(joined)))[:20],
                  'emails': sorted(set(EMAIL_RE.findall(joined)))[:20], 'base64_blobs': len(set(B64_RE.findall(joined))),
                  'notable_tokens': sorted({t for t in NOTABLE_TOKENS if t in low})}
    return {'fixture_only': True, 'path': path.name, 'size_bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'detected_type': detected, 'claimed_type_from_extension': claimed, 'type_mismatch': mismatch,
            'string_count': len(strings), 'sample_strings': strings[:12], 'indicators': indicators,
            'limit': 'Static triage only. A detected type, string or indicator is a lead, not proof of malicious behavior, execution or intent. No unpacking, sandbox, signature lookup or dynamic analysis is performed.'}


IMPORT_CATEGORIES = {
    'memory/loader': ['virtualalloc', 'virtualprotect', 'writeprocessmemory', 'createremotethread', 'loadlibrary', 'getprocaddress', 'ntunmapviewofsection', 'queueuserapc'],
    'networking': ['wsastartup', 'connect', 'send', 'recv', 'socket', 'internetopen', 'httpsendrequest', 'winhttpopen', 'urldownloadtofile'],
    'cryptography': ['cryptacquirecontext', 'cryptencrypt', 'cryptdecrypt', 'bcryptencrypt', 'bcryptdecrypt'],
    'filesystem': ['createfile', 'readfile', 'writefile', 'findfirstfile', 'deletefile', 'movefile'],
    'registry': ['regopenkey', 'regsetvalue', 'regcreatekey', 'regqueryvalue'],
    'process': ['createprocess', 'openprocess', 'shellexecute', 'winexec'],
    'ui': ['messagebox', 'createwindow', 'textout'],
}


def _entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * log2(c / n) for c in counts.values()), 3)


def inspect_binary(path):
    if path.stat().st_size > 1024 * 1024:
        raise ValueError('Binary descriptor inspector accepts at most 1 MiB.')
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or not isinstance(data.get('sections'), list) or not isinstance(data.get('imports'), list):
        raise ValueError('Descriptor needs format, a sections list and an imports list.')
    sections = []
    high = []
    for sec in data['sections']:
        try:
            raw = base64.b64decode(sec['sample_b64'], validate=True)
        except Exception:
            raise ValueError('Section sample is not valid base64: ' + str(sec.get('name')))
        ent = _entropy(raw)
        flags = ['high entropy; possibly packed, compressed or encrypted (a lead, not proof)'] if ent >= 7.2 else []
        if flags:
            high.append(sec.get('name'))
        sections.append({'name': sec.get('name'), 'size': sec.get('size'), 'sample_bytes': len(raw), 'entropy': ent, 'flags': flags})
    funcs = [f.lower() for imp in data['imports'] for f in imp.get('functions', [])]
    categories = sorted({cat for cat, keys in IMPORT_CATEGORIES.items() if any(k in f for f in funcs for k in keys)})
    observations = []
    if high:
        observations.append('High-entropy section(s) ' + ', '.join(high) + ': a packing/compression/encryption lead to verify, not proof.')
    if 'memory/loader' in categories and ('networking' in categories or 'cryptography' in categories):
        observations.append('Import profile combines ' + ' + '.join(c for c in ('memory/loader', 'networking', 'cryptography') if c in categories) + ': capability the program could use, not evidence it did.')
    if not data.get('is_signed', False):
        observations.append('Not signed: provenance is unverified; confirm the publisher and hash.')
    return {'fixture_only': True, 'format': data.get('format'), 'arch': data.get('arch'), 'bitness': data.get('bitness'),
            'type': data.get('type'), 'subsystem': data.get('subsystem'), 'is_signed': bool(data.get('is_signed', False)),
            'sections': sections, 'high_entropy_sections': high, 'import_categories': categories, 'observations': observations,
            'limit': 'Static structural triage of a described binary. Entropy and imports are capability leads, not evidence of execution, behaviour or malice; many benign programs share them. No disassembly, emulation, unpacking or sandbox is performed.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    generate_parser = commands.add_parser('generate'); generate_parser.add_argument('directory', type=Path)
    credential_parser = commands.add_parser('credential'); credential_parser.add_argument('file', type=Path)
    packet_parser = commands.add_parser('packet'); packet_parser.add_argument('file', type=Path); packet_parser.add_argument('--port', type=int)
    logs_parser = commands.add_parser('logs'); logs_parser.add_argument('file', type=Path)
    host_parser = commands.add_parser('host'); host_parser.add_argument('file', type=Path)
    windows_parser = commands.add_parser('windows'); windows_parser.add_argument('file', type=Path)
    file_parser = commands.add_parser('file'); file_parser.add_argument('file', type=Path)
    binary_parser = commands.add_parser('binary'); binary_parser.add_argument('file', type=Path)
    password_parser = commands.add_parser('password'); password_parser.add_argument('file', type=Path); password_parser.add_argument('--candidates', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == 'generate': value = generate(args.directory)
        elif args.command == 'credential': value = inspect_credential(args.file)
        elif args.command == 'logs': value = inspect_logs(args.file)
        elif args.command == 'host': value = inspect_host(args.file)
        elif args.command == 'windows': value = inspect_windows(args.file)
        elif args.command == 'file': value = inspect_file(args.file)
        elif args.command == 'binary': value = inspect_binary(args.file)
        elif args.command == 'password': value = recover_password(args.file, args.candidates)
        else:
            if args.port is not None and not 0 <= args.port <= 65535: raise ValueError('Port must be 0–65535.')
            value = inspect_pcap(args.file, args.port)
        print(json.dumps(value, indent=2))
    except (ValueError, OSError, UnicodeError, json.JSONDecodeError) as error:
        print('INCONCLUSIVE: ' + str(error), file=sys.stderr); return 2
    return 0


if __name__ == '__main__': sys.exit(main())
