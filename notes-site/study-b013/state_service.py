"""Original ephemeral loopback-only stateful teaching service, CC0-1.0.

HELLO newline -> ARM TEACH newline -> DATA + uint8 length + exactly length bytes.
FAULT is an intentionally defective application response, not a process crash.
"""
from pathlib import Path
import hashlib
import socket
import threading
import time


class Service:
    def __init__(self, *, fixed=False, connection_limit=96):
        if not 1 <= connection_limit <= 128: raise ValueError('Invalid connection budget.')
        self.fixed, self.limit = fixed, connection_limit
        self.records, self.errors = [], []
        self.stop_event = threading.Event(); self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0)); self.listener.listen(4); self.listener.settimeout(0.1)
        self.address = self.listener.getsockname()
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def __enter__(self): self.thread.start(); return self
    def __exit__(self, *args):
        self.stop_event.set(); self.listener.close(); self.thread.join(timeout=2)
        if self.thread.is_alive(): raise RuntimeError('Teaching server thread did not stop.')

    def serve(self):
        connections = 0
        while not self.stop_event.is_set() and connections < self.limit:
            try: client, peer = self.listener.accept()
            except socket.timeout: continue
            except OSError: break
            connections += 1
            with client:
                try: self.handle(client, connections)
                except (OSError, ValueError) as error: self.errors.append(type(error).__name__ + ': ' + str(error))

    def handle(self, client, number):
        client.settimeout(0.3); buffer = bytearray(); state = 'new'; states = []
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not self.stop_event.is_set():
            data = client.recv(128)
            if not data: return
            buffer.extend(data)
            if len(buffer) > 256: client.sendall(b'REJECT:input-bound\n'); return
            while buffer:
                if state == 'armed' and buffer.startswith(b'DATA'):
                    if len(buffer) < 5: break
                    length = buffer[4]
                    if length > 32: client.sendall(b'REJECT:length-bound\n'); return
                    if len(buffer) < 5 + length: break
                    frame = bytes(buffer[:5 + length]); del buffer[:5 + length]
                    if buffer: client.sendall(b'REJECT:trailing-data\n'); return
                    response = b'REJECT:capacity\n' if self.fixed and length > 8 else b'FAULT:capacity\n' if length > 8 else b'ACCEPTED\n'
                    self.records.append({'connection': number, 'state_prefix': states[:], 'declared_length': length,
                                         'frame_hex': frame.hex(), 'frame_sha256': hashlib.sha256(frame).hexdigest(), 'response': response.decode().strip()})
                    client.sendall(response); return
                if b'\n' not in buffer: break
                line, _, rest = buffer.partition(b'\n'); buffer[:] = rest
                if state == 'new' and line == b'HELLO': state = 'ready'; states.append('HELLO'); client.sendall(b'READY\n')
                elif state == 'ready' and line == b'ARM TEACH': state = 'armed'; states.append('ARM TEACH'); client.sendall(b'ARMED\n')
                else:
                    self.records.append({'connection': number, 'state_prefix': states[:], 'response': 'REJECT:state', 'frame_hex': bytes(line).hex()})
                    client.sendall(b'REJECT:state\n'); return


def replay(address, body, *, prefix=True, split=False):
    if address[0] != '127.0.0.1' or not 0 <= len(body) <= 32: raise ValueError('Replay is limited to the owned loopback service and a 32-byte body.')
    with socket.create_connection(address, timeout=1) as client:
        client.settimeout(1); observations = []
        if prefix:
            for message in [b'HELLO\n', b'ARM TEACH\n']:
                client.sendall(message); observations.append(client.recv(64).decode().strip())
        frame = b'DATA' + bytes([len(body)]) + body
        if not prefix: frame += b'\n'
        if split:
            client.sendall(frame[:3]); client.sendall(frame[3:5]); client.sendall(frame[5:])
        else: client.sendall(frame)
        observations.append(client.recv(64).decode().strip())
    return {'states': observations, 'frame_hex': frame.hex(), 'body_bytes': len(body)}


def controls():
    with Service() as vulnerable:
        valid = replay(vulnerable.address, b'A' * 8, split=True)
        fault = replay(vulnerable.address, b'A' * 9)
        wrong_state = replay(vulnerable.address, b'A' * 9, prefix=False)
        again = replay(vulnerable.address, b'A' * 9)
    with Service(fixed=True) as fixed:
        patched = replay(fixed.address, b'A' * 9)
        boundary = replay(fixed.address, b'A' * 8)
    if valid['states'][-1] != 'ACCEPTED' or boundary['states'][-1] != 'ACCEPTED' or fault['states'][-1] != 'FAULT:capacity' or again['states'][-1] != 'FAULT:capacity' or wrong_state['states'][-1] != 'REJECT:state' or patched['states'][-1] != 'REJECT:capacity':
        raise AssertionError('Stateful control/patch results disagree.')
    return {'status': 'passed', 'valid_fragmented': valid, 'same_fault': fault, 'fresh_connection_replay': again,
            'missing_prefix': wrong_state, 'patch_retest': patched, 'fixed_boundary': boundary,
            'scope': 'Actual fresh loopback TCP connections; semantic error response, not memory corruption, a service crash, remote reliability or C2 access.',
            'listeners_closed': not vulnerable.thread.is_alive() and not fixed.thread.is_alive()}
