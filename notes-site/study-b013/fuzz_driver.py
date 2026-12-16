"""Original bounded AFL++ and boofuzz teaching drivers, CC0-1.0.

Requires installed engines. No installation, remote target or prebuilt payload.
"""
from pathlib import Path
from collections import Counter
import argparse
import hashlib
import importlib.metadata
import json
import os
import signal
import tempfile
from bounded_io import execute
from state_service import Service, replay

LAB = Path(__file__).resolve().parent


def checked(argv, cwd, env=None, timeout=30):
    result = execute([str(v) for v in argv], cwd=cwd, env=env, timeout=timeout, max_output=1048576)
    if result['status'] != 'completed' or result['exit_code'] != 0:
        raise RuntimeError('Required command failed: ' + Path(str(argv[0])).name + '\n' + result['stderr_text'][-2000:] + result['stdout_text'][-1000:])
    return result


def stats(path):
    values = dict(line.split(':', 1) for line in Path(path).read_text().splitlines() if ':' in line)
    return {k.strip(): v.strip() for k, v in values.items()}


def run_afl(output, afl_dir, compiler, *, env=None, seconds=6):
    if not 1 <= seconds <= 15: raise ValueError('Campaign duration must be 1–15 seconds per target.')
    output = Path(output); output.mkdir(exist_ok=False)
    afl_dir, compiler = Path(afl_dir), Path(compiler)
    for p in [afl_dir / 'afl-fuzz', afl_dir / 'afl-showmap', afl_dir / 'afl-tmin', afl_dir / 'afl-cmin', compiler]:
        if not p.is_file(): raise FileNotFoundError('Missing required local AFL tool: ' + p.name)
    runenv = os.environ.copy(); runenv.update(env or {})
    runenv.update({'AFL_NO_UI': '1', 'AFL_SKIP_CPUFREQ': '1', 'AFL_NO_AFFINITY': '1', 'AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES': '1'})
    result = {'status': 'inconclusive', 'engine': 'AFL++', 'source_sha256': hashlib.sha256((LAB / 'fuzz_target.c').read_bytes()).hexdigest(),
              'scope': 'LLVM-instrumented original binary-frame parser, persistent reset per input. Assertion oracle models a capacity defect; no memory corruption or execution-control claim.'}
    help_result = execute([str(afl_dir / 'afl-fuzz'), '-h'], env=runenv)
    result['engine_version_banner'] = (help_result['stdout_text'] + help_result['stderr_text']).splitlines()[:3]
    result['compiler_version'] = checked([compiler, '--version'], output, runenv)['stdout_text'].splitlines()[0]
    with tempfile.TemporaryDirectory(prefix='b013-afl-') as directory:
        build = Path(directory); seeds = build / 'seeds'; seeds.mkdir()
        (seeds / 'valid.bin').write_bytes(b'BIN\x01A')
        dictionary = build / 'dictionary.txt'; dictionary.write_text('magic="BIN"\ncapacity="\\x09AAAAAAAAA"\n')
        instrumented, fixed = build / 'instrumented', build / 'instrumented-fixed'
        commands = [[compiler, '-O1', '-g', '-Wall', '-Wextra', str(LAB / 'fuzz_target.c'), '-o', instrumented],
                    [compiler, '-O1', '-g', '-Wall', '-Wextra', '-DFIXED', str(LAB / 'fuzz_target.c'), '-o', fixed]]
        for command in commands: checked(command, build, runenv)
        replay_target, replay_fixed = build / 'replay', build / 'replay-fixed'
        for target, flags in [(replay_target, []), (replay_fixed, ['-DFIXED'])]:
            checked(['gcc', '-std=c11', '-O0', '-g', '-Wall', '-Wextra', '-Werror', *flags, str(LAB / 'fuzz_target.c'), '-o', target], build)
        result['builds'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in [instrumented, fixed, replay_target, replay_fixed]}
        result['compile_commands'] = [['afl-clang-fast', *[str(v).replace(str(LAB), '<lab>').replace(str(build), '<build>') for v in command[1:]]] for command in commands]
        for label, target in [('vulnerable', instrumented), ('fixed', fixed)]:
            campaign = output / label
            command = [afl_dir / 'afl-fuzz', '-V', str(seconds), '-m', 'none', '-t', '100', '-i', seeds, '-o', campaign, '-x', dictionary, '--', target]
            run = checked(command, build, runenv, timeout=seconds + 15)
            result[label] = {'budget_seconds': seconds, 'stats': stats(campaign / 'default/fuzzer_stats'), 'stdout_tail': run['stdout_text'][-1800:], 'stderr_tail': run['stderr_text'][-600:]}
        findings = [p for p in sorted((output / 'vulnerable/default/crashes').glob('id:*')) if p.is_file()]
        if not findings: raise RuntimeError('No assertion finding within this bounded campaign; exploration is incomplete, not a safe target verdict.')
        original = output / 'afl-finding.bin'; original.write_bytes(findings[0].read_bytes())
        reduced = output / 'afl-minimized.bin'
        checked([afl_dir / 'afl-tmin', '-i', original, '-o', reduced, '-t', '100', '-m', 'none', '--', instrumented], build, runenv, timeout=20)
        afl_reduced = reduced.read_bytes()
        # The exact-length framing makes blind byte deletion stop at an invalid
        # frame. Reduce the body and repair its length together, then require the
        # same assertion. Nine is the first failing length above capacity eight.
        if len(afl_reduced) < 13 or afl_reduced[:3] != b'BIN': raise ValueError('Unexpected minimized finding framing.')
        data = b'BIN\x09' + afl_reduced[4:13]
        framed = output / 'frame-reduced.bin'; framed.write_bytes(data)
        replays = [execute([str(replay_target)], data, cwd=build) for _ in range(3)]
        if any(r['status'] != 'completed' or r['signal_number'] != signal.SIGABRT or 'teaching destination-capacity invariant' not in r['stderr_text'] for r in replays):
            raise RuntimeError('Reduced input did not reproduce the same assertion in three fresh plain builds.')
        patched = execute([str(replay_fixed)], data, cwd=build)
        boundary = execute([str(replay_fixed)], b'BIN\x08AAAAAAAA', cwd=build)
        malformed = execute([str(replay_target)], b'BIN\x09AAAA', cwd=build)
        if patched['exit_code'] != 10 or boundary['exit_code'] != 0 or malformed['signal_number'] is not None or malformed['exit_code'] != 10: raise AssertionError('Patch/boundary/malformed controls disagree.')
        map_seeds, map_queue = output / 'seed-maps', output / 'queue-maps'
        for incoming, outgoing in [(seeds, map_seeds), (output / 'vulnerable/default/queue', map_queue)]:
            checked([afl_dir / 'afl-showmap', '-i', incoming, '-o', outgoing, '-m', 'none', '-t', '100', '--', fixed], build, runenv)
        def features(folder):
            return sorted({line.split(':', 1)[0] for p in folder.glob('*') if p.is_file() for line in p.read_text().splitlines() if ':' in line})
        corpus = output / 'corpus'; cminenv = dict(runenv); cminenv['AFL_PATH'] = str(afl_dir)
        minimized = checked([afl_dir / 'afl-cmin', '-e', '-i', output / 'vulnerable/default/queue', '-o', corpus, '-m', 'none', '-t', '100', '--', fixed], build, cminenv)
        map_corpus = output / 'corpus-maps'
        checked([afl_dir / 'afl-showmap', '-i', corpus, '-o', map_corpus, '-m', 'none', '-t', '100', '--', fixed], build, runenv)
        if features(map_queue) != features(map_corpus): raise AssertionError('Minimized corpus did not preserve the measured fixed-build bitmap union.')
        result['feedback'] = {'seed_bitmap_locations': len(features(map_seeds)), 'discovered_queue_bitmap_locations': len(features(map_queue)),
                              'minimized_corpus_bitmap_locations': len(features(map_corpus)),
                              'queue_cases': len([p for p in (output / 'vulnerable/default/queue').glob('id:*') if p.is_file()]),
                              'minimized_corpus_cases': len([p for p in corpus.iterdir() if p.is_file()]),
                              'afl_cmin_stdout_tail': minimized['stdout_text'][-1200:],
                              'measurement': 'Union of AFL bitmap locations on the same FIXED instrumented build; locations are not source lines, unique paths or all program edges.'}
        result['finding'] = {'original_bytes': original.stat().st_size, 'afl_tmin_bytes': len(afl_reduced), 'minimized_bytes': len(data), 'minimized_hex': data.hex(),
                             'original_sha256': hashlib.sha256(original.read_bytes()).hexdigest(), 'minimized_sha256': hashlib.sha256(data).hexdigest(),
                             'reducer': 'AFL tmin followed by exact-frame length/body reduction with the same-assertion oracle; first failing valid length 9.',
                             'same_assertion_fresh_replays': len(replays), 'signal': 'SIGABRT', 'patch_exit': patched['exit_code'], 'boundary_exit': boundary['exit_code'], 'malformed_exit': malformed['exit_code']}
        result['stability_limit'] = 'Reported stability below 100% requires further harness/runtime diagnosis. Measured map union and controlled same-fault replay are retained; no fully stable feedback or comprehensive coverage claim.'
        if int(result['fixed']['stats'].get('saved_crashes', '0')): raise AssertionError('Unexpected fixed-build crash; investigate before publication.')
        result['status'] = 'passed'
        result['limits'] = 'Stochastic finite campaign; queue/fault counts are run-specific. No full coverage, bug-count, remote reliability, sanitizer finding or binary-only QEMU/FRIDA execution is inferred.'
    # Retain reports and input evidence; remove bulky engine queues after their
    # statistics/maps and named finding have been measured and recorded.
    import shutil
    for name in ['vulnerable', 'fixed', 'seed-maps', 'queue-maps', 'corpus-maps']: shutil.rmtree(output / name)
    (output / 'afl-run.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def run_boofuzz(output, *, budget=24):
    if not 1 <= budget <= 32: raise ValueError('boofuzz case budget must be 1–32.')
    from boofuzz import Session, Target, TCPSocketConnection, Request, Static, Size, Block, Bytes
    output = Path(output); output.mkdir(exist_ok=False)
    report = {'status': 'inconclusive', 'engine': 'boofuzz', 'version': importlib.metadata.version('boofuzz'),
              'scope': 'Actual ephemeral loopback state graph HELLO -> ARM TEACH -> DATA; response oracle, not a crash/process monitor.'}
    runs = []
    for fixed in [False, True]:
        label = 'fixed' if fixed else 'vulnerable'
        callbacks = []
        def observe(target, fuzz_data_logger, session, **kwargs):
            callbacks.append({'case_index': session.total_mutant_index, 'response_hex': session.last_recv.hex()})
            if session.last_recv.startswith(b'FAULT:'): fuzz_data_logger.log_info('Semantic capacity oracle observed; this is not a process crash.')
        with Service(fixed=fixed, connection_limit=budget + 8) as server:
            connection = TCPSocketConnection(*server.address, recv_timeout=0.5, send_timeout=0.5)
            session = Session(target=Target(connection=connection), index_end=budget, web_port=None, keep_web_open=False, console_gui=False,
                              fuzz_loggers=[], db_filename=str(output / (label + '.db')), receive_data_after_each_request=True,
                              post_test_case_callbacks=[observe])
            hello = Request('hello-' + label, children=(Static('hello', b'HELLO\n'),))
            arm = Request('arm-' + label, children=(Static('arm', b'ARM TEACH\n'),))
            data = Request('data-' + label, children=(Static('type', b'DATA'), Size('length', block_name='body', length=1, endian='>', fuzzable=False),
                                                    Block('body', children=(Bytes('value', default_value=b'A', max_len=16),))))
            session.connect(hello); session.connect(hello, arm); session.connect(arm, data)
            session.fuzz(max_depth=1)
            runs.append({'build': label, 'case_budget': budget, 'actual_callbacks': len(callbacks), 'responses': dict(Counter(r['response'] for r in server.records)),
                         'callbacks': callbacks, 'data_records': server.records[:], 'transport_errors': server.errors[:]})
        if len(callbacks) != budget: raise RuntimeError('boofuzz did not complete the exact bounded case count.')
    faults = [row for row in runs[0]['data_records'] if row['response'] == 'FAULT:capacity']
    if not faults or runs[1]['responses'].get('FAULT:capacity', 0): raise AssertionError('Stateful semantic finding/fixed controls missing or disagreeing.')
    frame = bytes.fromhex(faults[0]['frame_hex']); body = frame[5:]
    (output / 'stateful-finding.bin').write_bytes(frame)
    with Service() as service: fresh = [replay(service.address, body) for _ in range(3)]
    with Service(fixed=True) as service: patched = replay(service.address, body)
    if any(r['states'][-1] != 'FAULT:capacity' for r in fresh) or patched['states'][-1] != 'REJECT:capacity': raise AssertionError('Fresh stateful replays do not preserve the oracle.')
    report.update({'status': 'passed', 'runs': runs, 'same_fault_fresh_connections': len(fresh), 'patch_retest': patched,
                   'finding_sha256': hashlib.sha256(frame).hexdigest(), 'listeners_closed': True,
                   'limit': 'Framework uses a stateful graph and typed length field; no feedback-guided network coverage, service crash or arbitrary remote protocol coverage is established.'})
    # boofuzz DBs include detailed run history; retain bounded original bytes and
    # portable JSON evidence rather than shipping engine-specific live databases.
    for path in output.glob('*.db'): path.unlink()
    (output / 'boofuzz-run.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boofuzz-only', action='store_true'); parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not args.boofuzz_only: parser.error('Use the full run_lab.py driver for AFL setup and limits.')
    try:
        record = run_boofuzz(args.output)
        print(json.dumps({'status': record['status'], 'version': record['version'], 'cases_per_build': [r['actual_callbacks'] for r in record['runs']]})); return 0
    except (OSError, ValueError, RuntimeError, AssertionError, ImportError) as error:
        print(json.dumps({'status': 'inconclusive', 'error': str(error)})); return 2


if __name__ == '__main__': raise SystemExit(main())
