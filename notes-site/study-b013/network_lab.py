"""Original bounded Ethernet/IPv4/TCP teaching captures and analysis, CC0-1.0.

No packet is sent. Generated captures are not observations of a live network.
Only classic little-endian PCAP, Ethernet, unfragmented IPv4 and TCP are supported.
"""
from pathlib import Path
from collections import defaultdict
import argparse
import hashlib
import ipaddress
import json
import re
import struct

MAX_CAPTURE = 1048576
BASE_TIME = 1791216000
CLIENT, SERVER = '198.51.100.10', '198.51.100.20'


def checksum(data):
    data += b'\0' * (len(data) % 2)
    value = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while value >> 16: value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def packet(source, destination, sport, dport, seq, ack, flags, payload=b''):
    src, dst = ipaddress.ip_address(source).packed, ipaddress.ip_address(destination).packed
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 80, flags, 65535, 0, 0)
    pseudo = src + dst + struct.pack('!BBH', 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp + payload)) + tcp[18:] + payload
    ip = struct.pack('!BBHHHBBH4s4s', 69, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    ethernet = bytes.fromhex('0200000000020200000000010800')
    return ethernet + ip + tcp


def conversation(sport, status, *, missing=False, conflict=False):
    request = b'GET /exercise HTTP/1.1\r\nHost: teaching.invalid\r\nUser-Agent: lab-signal\r\nConnection: close\r\n\r\n'
    body = b'ALLOWED\n' if status == 200 else b'DENIED\n'
    response = ('HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % (status, 'OK' if status == 200 else 'Forbidden', len(body))).encode() + body
    frames = [packet(CLIENT, SERVER, sport, 80, 1000, 0, 2),
              packet(SERVER, CLIENT, 80, sport, 9000, 1001, 18),
              packet(CLIENT, SERVER, sport, 80, 1001, 9001, 16)]
    # Deliberately reorder two request segments; retransmit identical bytes.
    frames.append(packet(CLIENT, SERVER, sport, 80, 1027, 9001, 24, request[26:]))
    if not missing: frames.append(packet(CLIENT, SERVER, sport, 80, 1001, 9001, 24, request[:26]))
    frames.append(packet(CLIENT, SERVER, sport, 80, 1027, 9001, 24, request[26:]))
    if conflict:
        replacement = bytearray(request[26:]); replacement[-4] ^= 1
        frames.append(packet(CLIENT, SERVER, sport, 80, 1027, 9001, 24, bytes(replacement)))
    ce, se = 1001 + len(request), 9001 + len(response)
    frames.extend([packet(SERVER, CLIENT, 80, sport, 9001, ce, 16),
                   packet(SERVER, CLIENT, 80, sport, 9001, ce, 24, response[:23]),
                   packet(SERVER, CLIENT, 80, sport, 9024, ce, 24, response[23:]),
                   packet(CLIENT, SERVER, sport, 80, ce, se, 16),
                   packet(CLIENT, SERVER, sport, 80, ce, se, 17),
                   packet(SERVER, CLIENT, 80, sport, se, ce + 1, 17),
                   packet(CLIENT, SERVER, sport, 80, ce + 1, se + 1, 16)])
    return frames


def write_capture(path, frames):
    output = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for index, frame in enumerate(frames):
        output.extend(struct.pack('<IIII', BASE_TIME + index, 100000, len(frame), len(frame)))
        output.extend(frame)
    Path(path).write_bytes(output)


def generate(destination):
    folder = Path(destination); folder.mkdir(parents=True, exist_ok=False)
    variants = {
        'complete.pcap': conversation(40001, 200) + conversation(40002, 403),
        'changed.pcap': conversation(40101, 403),
        'gap.pcap': conversation(40201, 200, missing=True),
        'conflict.pcap': conversation(40301, 200, conflict=True),
    }
    for name, frames in variants.items(): write_capture(folder / name, frames)
    (folder / 'truncated.pcap').write_bytes((folder / 'complete.pcap').read_bytes()[:-3])
    manifest = {p.name: {'bytes': p.stat().st_size, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(folder.glob('*.pcap'))}
    (folder / 'input-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def read_capture(path):
    path = Path(path)
    if path.stat().st_size > MAX_CAPTURE: raise ValueError('Capture exceeds 1 MiB analysis bound.')
    data = path.read_bytes()
    if len(data) < 24 or data[:4] != b'\xd4\xc3\xb2\xa1': raise ValueError('Only classic little-endian PCAP is supported.')
    magic, major, minor, zone, sig, snaplen, link = struct.unpack('<IHHIIII', data[:24])
    if (major, minor, link) != (2, 4, 1): raise ValueError('Unsupported PCAP version or link type.')
    if snaplen == 0: raise ValueError('Invalid zero snap length.')
    offset, frames = 24, []
    while offset < len(data):
        if len(data) - offset < 16: raise ValueError('Truncated packet record header.')
        sec, usec, captured, original = struct.unpack('<IIII', data[offset:offset + 16]); offset += 16
        if usec >= 1000000: raise ValueError('Invalid microsecond timestamp.')
        if captured > snaplen or captured > original or offset + captured > len(data): raise ValueError('Truncated or invalid packet record length.')
        if captured != original: raise ValueError('Snaplen-truncated packets cannot support complete stream analysis.')
        frames.append((sec + usec / 1000000, data[offset:offset + captured])); offset += captured
        if len(frames) > 4096: raise ValueError('Packet-count bound exceeded.')
    return frames


def decode(frame):
    if len(frame) < 54 or frame[12:14] != b'\x08\x00': raise ValueError('Unsupported or truncated Ethernet/IPv4 frame.')
    ip = frame[14:]; ihl = (ip[0] & 15) * 4
    if ip[0] >> 4 != 4 or ihl < 20 or len(ip) < ihl + 20: raise ValueError('Invalid IPv4 header.')
    total = struct.unpack('!H', ip[2:4])[0]
    if total > len(ip) or total < ihl + 20 or ip[9] != 6: raise ValueError('Unsupported or truncated IP/TCP record.')
    if struct.unpack('!H', ip[6:8])[0] & 0x3fff: raise ValueError('IPv4 fragmentation requires a separate reassembly engine.')
    if checksum(ip[:ihl]) != 0: raise ValueError('Invalid IPv4 checksum.')
    tcp = ip[ihl:total]; thl = (tcp[12] >> 4) * 4
    if thl < 20 or thl > len(tcp): raise ValueError('Invalid TCP header length.')
    pseudo = ip[12:20] + struct.pack('!BBH', 0, 6, len(tcp))
    if checksum(pseudo + tcp) != 0: raise ValueError('Invalid TCP checksum.')
    sport, dport, seq, ack = struct.unpack('!HHII', tcp[:12])
    return {'source': str(ipaddress.ip_address(ip[12:16])), 'destination': str(ipaddress.ip_address(ip[16:20])),
            'sport': sport, 'dport': dport, 'seq': seq, 'ack': ack, 'flags': tcp[13], 'payload': tcp[thl:]}


def reassemble(records):
    positions, conflicts, repeats = {}, set(), 0
    syn = [r['seq'] + 1 for r in records if r['flags'] & 2]
    base = syn[0] if syn else min((r['seq'] for r in records if r['payload']), default=0)
    for record in records:
        start = record['seq'] + bool(record['flags'] & 2)
        if record['payload'] and start < base: raise ValueError('Pre-SYN sequence data requires a full TCP engine.')
        if abs(start - base) > 65536: raise ValueError('Sequence-wrap/large-window case requires a full TCP engine.')
        for pos, value in enumerate(record['payload'], start):
            if pos in positions:
                if positions[pos] == value: repeats += 1
                else: conflicts.add(pos)
            else: positions[pos] = value
    end = max(positions, default=base - 1) + 1
    missing = [p - base for p in range(base, end) if p not in positions]
    complete = bool(syn) and not missing and not conflicts
    content = bytes(positions[p] for p in range(base, end)) if not missing and not conflicts else b''
    return {'syn_observed': bool(syn), 'complete_observed_bytes': complete, 'missing_offsets': missing,
            'conflicting_offsets': sorted(p - base for p in conflicts), 'identical_retransmitted_bytes': repeats,
            'unique_payload_bytes': len(positions), 'content_hex': content.hex(), 'display': content.decode('ascii', errors='replace')}


def analyze(path, port=80):
    if type(port) is not int or not 1 <= port <= 65535: raise ValueError('Invalid TCP port.')
    flows = defaultdict(list)
    packets = read_capture(path)
    for timestamp, frame in packets:
        record = decode(frame)
        if port not in [record['sport'], record['dport']]: continue
        if record['dport'] == port:
            key = (record['source'], record['sport'], record['destination'], record['dport']); direction = 'request'
        else:
            key = (record['destination'], record['dport'], record['source'], record['sport']); direction = 'response'
        flows[key].append({**record, 'timestamp': timestamp, 'direction': direction})
    output = []
    for key, records in sorted(flows.items()):
        request = reassemble([r for r in records if r['direction'] == 'request'])
        response = reassemble([r for r in records if r['direction'] == 'response'])
        raw = bytes.fromhex(response['content_hex'])
        request_raw = bytes.fromhex(request['content_hex'])
        request_complete = bool(re.fullmatch(br'GET [^\r\n ]+ HTTP/1\.1\r\n(?:[^\r\n]+\r\n)*\r\n', request_raw))
        headers, separator, body = raw.partition(b'\r\n\r\n')
        length = re.search(br'\r\nContent-Length: ([0-9]+)(?:\r\n|$)', headers, re.I)
        response_complete = bool(separator and length and int(length.group(1)) == len(body))
        status = None
        if response['complete_observed_bytes'] and raw.startswith(b'HTTP/1.1 '):
            try: status = int(raw.split(b' ', 2)[1])
            except (ValueError, IndexError): pass
        output.append({'five_tuple': [*key, 'tcp'], 'start_time': min(r['timestamp'] for r in records),
                       'request': request, 'response': response, 'http_status': status,
                       'application_transaction_complete': request['complete_observed_bytes'] and response['complete_observed_bytes'] and request_complete and response_complete and status is not None})
    return {'status': 'analyzed' if output else 'valid-empty-selection', 'capture_sha256': hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            'frames': len(packets), 'filter_port': port, 'flows': output,
            'limits': 'Generated traffic only; observed bytes are not a full TCP stack. Transaction checks support one bodyless GET and one Content-Length response only. No TLS, IPv6, fragments, sequence wrap, IP reuse, chunking, pipelining or application authorization proof.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', type=Path, required=True); parser.add_argument('--port', type=int, default=80)
    args = parser.parse_args()
    try: print(json.dumps(analyze(args.capture, args.port), indent=2)); return 0
    except (OSError, ValueError) as error: print(json.dumps({'status': 'inconclusive', 'reason': str(error)})); return 2


if __name__ == '__main__': raise SystemExit(main())
