"""CC0 original bounded helpers. Only owned files, finite children and loopback."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import threading
from http.server import ThreadingHTTPServer


def digest(data):
    return hashlib.sha256(data.read_bytes() if isinstance(data, Path) else data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def invoke(argv, *, env=None, data=None, expected=(0,), timeout=15):
    process = subprocess.run([str(x) for x in argv], input=data, capture_output=True,
                             env=env, timeout=timeout)
    row = {'argv': [str(x) for x in argv], 'exit_code': process.returncode,
           'stdout': process.stdout.decode('utf-8', 'replace'),
           'stderr': process.stderr.decode('utf-8', 'replace')}
    if process.returncode not in expected:
        raise RuntimeError(json.dumps(row))
    return row


@contextmanager
def serve(handler, tls_context=None):
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    server.timeout = 2
    server.daemon_threads = False
    server.block_on_close = True
    if tls_context:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)
        if thread.is_alive():
            raise RuntimeError('Owned server thread did not terminate')


def environment():
    import platform
    return {'system': platform.system(), 'machine': platform.machine(),
            'python': platform.python_version(), 'uid': os.geteuid(), 'gid': os.getegid(),
            'capabilities': [x for x in Path('/proc/self/status').read_text().splitlines()
                             if x.startswith(('Cap', 'NoNewPrivs', 'Seccomp'))]}
