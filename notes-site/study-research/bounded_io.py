"""Finite byte-preserving local child execution. Original teaching code, CC0-1.0.

POSIX process groups, selectors and monotonic deadlines are intentional here.
This is not a sandbox or a Windows/network transport implementation.
"""
from pathlib import Path
import argparse
import hashlib
import json
import math
import os
import selectors
import signal
import subprocess
import tempfile
import time

MAX_INPUT = 4096


def execute(argv, data=b'', *, cwd=None, timeout=1.0, max_output=65536, env=None):
    if os.name != 'posix':
        raise ValueError('This process-group lab requires POSIX.')
    if not argv or any(not isinstance(a, str) or '\0' in a for a in argv):
        raise ValueError('Use a nonempty argument list with no NUL bytes.')
    if not isinstance(data, bytes) or len(data) > MAX_INPUT:
        raise ValueError('Input must be at most 4096 preserved bytes.')
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not .01 <= timeout <= 30:
        raise ValueError('Timeout must be finite and between 0.01 and 30 seconds.')
    if isinstance(max_output, bool) or not isinstance(max_output, int) or not 128 <= max_output <= 1048576:
        raise ValueError('Combined output budget must be 128–1048576 bytes.')
    started = time.monotonic()
    streams = {'stdout': bytearray(), 'stderr': bytearray()}
    result = {'argv': argv, 'input_bytes': len(data), 'input_sha256': hashlib.sha256(data).hexdigest(),
              'timeout_seconds': timeout, 'output_budget_bytes': max_output,
              'status': 'completed', 'exit_code': None, 'signal_number': None,
              'limit_hit': False, 'launch_error': None}
    # A regular temporary input file cannot deadlock on a full stdin pipe.
    with tempfile.TemporaryFile() as source:
        source.write(data); source.seek(0)
        try:
            child = subprocess.Popen(argv, stdin=source, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, cwd=cwd, env=env,
                                     start_new_session=True, shell=False)
        except OSError as error:
            result.update(status='launch-error', launch_error=str(error))
            child = None
        if child is not None:
            def stop_group():
                try: os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError: pass
            try:
                with selectors.DefaultSelector() as selector:
                    for key, pipe in [('stdout', child.stdout), ('stderr', child.stderr)]:
                        os.set_blocking(pipe.fileno(), False)
                        selector.register(pipe, selectors.EVENT_READ, key)
                    deadline = time.monotonic() + timeout
                    while selector.get_map() or child.poll() is None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            result['status'] = 'timeout'; result['limit_hit'] = True
                            stop_group(); break
                        for key, _ in selector.select(min(remaining, .05)):
                            chunk = os.read(key.fileobj.fileno(), 8192)
                            if not chunk:
                                selector.unregister(key.fileobj); continue
                            available = max_output - sum(len(v) for v in streams.values())
                            streams[key.data].extend(chunk[:available])
                            if len(chunk) > available:
                                result['status'] = 'output-limit'; result['limit_hit'] = True
                                stop_group(); break
                        if result['limit_hit']: break
                child.wait(timeout=2)
                result['exit_code'] = child.returncode
                if child.returncode < 0: result['signal_number'] = -child.returncode
            finally:
                # Also remove descendants if the direct child exited first.
                stop_group()
                if child.poll() is None: child.wait(timeout=2)
                child.stdout.close(); child.stderr.close()
    result['elapsed_seconds'] = round(time.monotonic() - started, 6)
    for key, value in streams.items():
        result[key + '_hex'] = value.hex()
        result[key + '_text'] = value.decode('utf-8', errors='replace')
        result[key + '_bytes_captured'] = len(value)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, required=True)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--timeout', type=float, default=1.0)
    parser.add_argument('--max-output', type=int, default=65536)
    args = parser.parse_args()
    try:
        with args.input.open('rb') as source: data = source.read(MAX_INPUT + 1)
        result = execute([str(args.target.resolve())], data, timeout=args.timeout, max_output=args.max_output)
        print(json.dumps(result, indent=2))
        # Zero means a collected completed run, not that the child accepted input.
        return 0 if result['status'] == 'completed' else 2
    except (OSError, ValueError) as error:
        print(json.dumps({'status': 'inconclusive', 'reason': str(error)}))
        return 2


if __name__ == '__main__': raise SystemExit(main())
