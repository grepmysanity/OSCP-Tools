"""CC0-1.0. Finite original task and tenant fixtures; literal loopback only.

Public teaching identities/keys, no shell or externally selectable endpoint.
HTTP is intentionally cleartext on loopback; HMAC is not encryption or a real C2.
"""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import hashlib
import hmac
import json
import socket
import threading
from urllib import request, error

KEY = b'PUBLIC-TEACHING-KEY-NOT-A-SECRET'
SESSION = 'owned-session-42'
TASK = {'id': 'task-42', 'operation': 'sha256', 'input': 'TEACH-42'}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')


def mac(path, sequence, body, key=KEY):
    return hmac.new(key, b'POST\n' + path.encode() + b'\n' + str(sequence).encode() + b'\n' + SESSION.encode() + b'\n' + body, hashlib.sha256).hexdigest()


def execute_task(task):
    if set(task) != {'id', 'operation', 'input'} or task['operation'] != 'sha256' or task['id'] != TASK['id'] or task['input'] != TASK['input']:
        raise ValueError('Only the exact original public teaching hash task is supported.')
    return {'id': task['id'], 'sha256': hashlib.sha256(task['input'].encode()).hexdigest()}


class TeachingHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(2)

    def log_message(self, *_):
        pass

    def reply(self, status, data):
        body = canonical(data)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.server.events.append({'method': self.command, 'path': self.path, 'status': status, 'body_sha256': hashlib.sha256(body).hexdigest()})


class Channel(TeachingHandler):
    def do_GET(self):
        self.reply(200 if self.path == '/health' else 404, {'listener': 'reachable', 'authenticated_session': False})

    def do_POST(self):
        try:
            length = int(self.headers.get('Content-Length', '-1'))
            sequence = int(self.headers.get('X-Sequence', '-1'))
            if not 0 <= length <= 512:
                raise ValueError('body length')
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError('truncated body')
            value = json.loads(raw)
        except (ValueError, UnicodeError, OSError):
            self.reply(400, {'result': 'input-error'}); return
        signature = self.headers.get('X-Teaching-MAC', '')
        if self.headers.get('X-Session') != SESSION or not hmac.compare_digest(signature, mac(self.path, sequence, raw)):
            self.reply(403, {'result': 'authentication-rejected'}); return
        if sequence != self.server.next_sequence:
            self.reply(409, {'result': 'sequence-rejected'}); return
        self.server.next_sequence += 1
        if self.path == '/session' and sequence == 0 and value == {'hello': 'TEACH'}:
            self.server.session_started = True
            self.reply(200, {'result': 'session-open', 'session': SESSION}); return
        if not self.server.session_started:
            self.reply(409, {'result': 'state-rejected'}); return
        if self.path == '/task' and value == {}:
            self.reply(200, {'task': TASK}); return
        if self.path == '/result':
            if value != execute_task(TASK):
                self.reply(422, {'result': 'task-evidence-rejected'}); return
            duplicate = TASK['id'] in self.server.results
            self.server.results[TASK['id']] = value
            self.reply(200, {'result': 'duplicate-ack' if duplicate else 'completed', 'unique_completions': len(self.server.results)}); return
        self.reply(404, {'result': 'operation-unsupported'})


PRINCIPALS = {'public-alice-token': {'name': 'alice', 'tenant': 'A'}, 'public-bob-token': {'name': 'bob', 'tenant': 'B'}}
RECORDS = {'a1': {'id': 'a1', 'tenant': 'A', 'value': 'PUBLIC-ALPHA'}, 'b1': {'id': 'b1', 'tenant': 'B', 'value': 'PUBLIC-BETA'}}


class TenantAPI(TeachingHandler):
    def do_GET(self):
        principal = PRINCIPALS.get(self.headers.get('Authorization', ''))
        if principal is None:
            self.reply(401, {'result': 'authentication-rejected'}); return
        record = RECORDS.get(self.path.removeprefix('/records/')) if self.path.startswith('/records/') else None
        self.server.decisions.append({'principal': principal['name'], 'principal_tenant': principal['tenant'], 'object': None if record is None else record['id'], 'policy': 'tenant-check' if self.server.fixed else 'authenticated-only'})
        if record is None or (self.server.fixed and record['tenant'] != principal['tenant']):
            self.reply(404, {'result': 'not-found-or-not-authorized'}); return
        self.reply(200, record)


@contextmanager
def own_server(handler, **state):
    server = HTTPServer(('127.0.0.1', 0), handler)
    server.timeout = 2
    server.events = []
    for key, value in state.items():
        setattr(server, key, value)
    origin = 'http://127.0.0.1:' + str(server.server_port)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True)
    thread.start()
    try:
        yield server, origin
    finally:
        server.shutdown(); server.server_close(); thread.join(2)
        if thread.is_alive():
            raise RuntimeError('Owned server did not stop.')


def call(origin, path, *, value=None, sequence=0, key=KEY, token=None, raw=None):
    # Called only with the origin yielded above; public API deliberately disallows hosts/ports.
    if not origin.startswith('http://127.0.0.1:') or not origin.rsplit(':', 1)[1].isdigit():
        raise ValueError('Literal owned loopback origin required.')
    headers = {}
    body = raw if raw is not None else (canonical(value) if value is not None else None)
    if body is not None:
        headers.update({'X-Session': SESSION, 'X-Sequence': str(sequence), 'X-Teaching-MAC': mac(path, sequence, body, key), 'Content-Type': 'application/json'})
    if token is not None:
        headers['Authorization'] = token
    try:
        response = request.urlopen(request.Request(origin + path, data=body, headers=headers), timeout=2)
    except error.HTTPError as result:
        response = result
    with response:
        data = response.read(2049)
        if len(data) > 2048:
            raise ValueError('Response over teaching cap.')
        return {'status': response.status, 'body': json.loads(data), 'body_sha256': hashlib.sha256(data).hexdigest()}


def closed(origin):
    try:
        with socket.create_connection(('127.0.0.1', int(origin.rsplit(':', 1)[1])), timeout=0.2):
            return False
    except OSError:
        return True


def channel_case():
    with own_server(Channel, next_sequence=0, session_started=False, results={}) as (server, origin):
        health = call(origin, '/health')
        wrong_key = call(origin, '/session', value={'hello': 'TEACH'}, key=b'wrong')
        malformed = call(origin, '/session', raw=b'{')
        opened = call(origin, '/session', value={'hello': 'TEACH'})
        task = call(origin, '/task', value={}, sequence=1)
        result = execute_task(task['body']['task'])
        completed = call(origin, '/result', value=result, sequence=2)
        replay = call(origin, '/result', value=result, sequence=2)
        duplicate = call(origin, '/result', value=result, sequence=3)
        wrong_evidence = call(origin, '/result', value={'id': 'task-42', 'sha256': '0'*64}, sequence=4)
        events = server.events[:]
        unique = len(server.results)
    assert [v['status'] for v in [health, wrong_key, malformed, opened, task, completed, replay, duplicate, wrong_evidence]] == [200, 403, 400, 200, 200, 200, 409, 200, 422]
    assert unique == 1 and closed(origin)
    try:
        execute_task(dict(TASK, operation='shell'))
        raise AssertionError('Unsupported operation accepted.')
    except ValueError:
        pass
    return {'status': 'passed', 'health': health, 'wrong_key': wrong_key, 'malformed': malformed, 'session': opened, 'task': task, 'completed': completed, 'replay': replay, 'duplicate': duplicate, 'wrong_evidence': wrong_evidence, 'unique_completions': unique, 'agent_hash_evaluations': 1, 'events': events, 'listener_closed': True, 'server_thread_stopped': True, 'transport': 'cleartext loopback HTTP, not TLS', 'framework_execution': 'None; original protocol only.'}


def enterprise_case():
    results = {}
    for fixed in [False, True]:
        with own_server(TenantAPI, fixed=fixed, decisions=[]) as (server, origin):
            cases = {'alice_own': call(origin, '/records/a1', token='public-alice-token'),
                     'alice_other': call(origin, '/records/b1', token='public-alice-token'),
                     'bob_own': call(origin, '/records/b1', token='public-bob-token'),
                     'wrong_token': call(origin, '/records/a1', token='invalid'),
                     'missing': call(origin, '/records/absent', token='public-alice-token')}
            events, decisions = server.events[:], server.decisions[:]
        assert [cases[k]['status'] for k in ['alice_own', 'alice_other', 'bob_own', 'wrong_token', 'missing']] == [200, 404 if fixed else 200, 200, 401, 404]
        assert closed(origin)
        results['fixed' if fixed else 'original'] = {'cases': cases, 'events': events, 'decisions': decisions, 'listener_closed': True}
    assert results['original']['cases']['alice_own']['body_sha256'] == results['fixed']['cases']['alice_own']['body_sha256']
    assert results['original']['cases']['bob_own']['body_sha256'] == results['fixed']['cases']['bob_own']['body_sha256']
    return {'status': 'passed', 'build_change': 'Only object-tenant authorization predicate; all principals and generated records unchanged.', 'builds': results}
