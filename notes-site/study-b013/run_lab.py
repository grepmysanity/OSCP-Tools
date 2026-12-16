"""Execute the original B01–B03 labs and record explicit engine/runtime limits.

CC0-1.0. No installs or external target traffic. Optional engines must be installed.
Only new output/temp folders, owned ACLs and ephemeral loopback services are used.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import hashlib
import json
import os
import platform
import re
import resource
import shutil
import socket
import sys
from bounded_io import execute
import network_lab
import host_lab
import elastic_lab
import state_service
from fuzz_driver import run_afl

LAB = Path(__file__).resolve().parent
SOURCE_NAMES = ['network_lab.py', 'host_lab.py', 'host-windows.ps1', 'elastic_lab.py', 'fuzz_target.c', 'state_service.py', 'fuzz_driver.py', 'run_lab.py', 'bounded_io.py']


def command(argv, *, cwd, env=None, required=True):
    result = execute([str(v) for v in argv], cwd=cwd, env=env, timeout=30, max_output=1048576)
    if required and (result['status'] != 'completed' or result['exit_code'] != 0):
        raise RuntimeError(Path(str(argv[0])).name + ' failed: ' + result['stderr_text'][-1600:] + result['stdout_text'][-800:])
    return result


def zeek_run(tool, captures, output, env):
    version = command([tool, '--version'], cwd=output, env=env)['stdout_text'].strip()
    runs = {}
    for name in ['complete', 'changed', 'gap']:
        destination = output / ('zeek-' + name); destination.mkdir()
        run = command([tool, '-r', captures / (name + '.pcap'), 'LogAscii::use_json=T'], cwd=destination, env=env)
        logs = {}
        for log in ['conn', 'http', 'weird']:
            path = destination / (log + '.log')
            logs[log] = [json.loads(line) for line in path.read_text().splitlines() if line] if path.exists() else []
        uids = {row['uid'] for row in logs['conn']}
        if any(row['uid'] not in uids for row in logs['http']): raise AssertionError('HTTP/connection UID correlation failed.')
        runs[name] = {'stdout': run['stdout_text'], 'stderr': run['stderr_text'], 'logs': logs, 'capture_sha256': hashlib.sha256((captures / (name + '.pcap')).read_bytes()).hexdigest()}
    statuses = sorted(row.get('status_code') for row in runs['complete']['logs']['http'])
    if statuses != [200, 403]: raise AssertionError('Complete capture did not produce the two expected HTTP controls.')
    if [row.get('status_code') for row in runs['changed']['logs']['http']] != [403]: raise AssertionError('Changed capture status is not the expected denial.')
    return {'status': 'passed', 'version': version, 'runs': runs,
            'limits': 'Actual Zeek offline replay of generated captures; no live sensor/capture, production ingestion, authorization effect or encrypted HTTP interpretation.'}


def snort_run(tool, captures, output, env, *, daq_dir=None):
    version = command([tool, '-V'], cwd=output, env=env)['stdout_text']
    if not version: version = command([tool, '-V'], cwd=output, env=env)['stderr_text']
    if 'Version 2.' not in version: raise ValueError('This checked Snort-2 configuration is not a Snort-3 Lua configuration.')
    configuration = ('preprocessor stream5_global: track_tcp yes, track_udp no, track_icmp no\n'
                     'preprocessor stream5_tcp: policy linux, ports both 80\n'
                     'alert tcp any any -> any 80 (msg:"Teaching request marker"; flow:to_server,established; content:"lab-signal"; sid:1000001; rev:1;)\n')
    config = output / 'snort-teaching.conf'; config.write_text(configuration)
    options = ['--daq-dir', str(daq_dir)] if daq_dir else []
    checked = command([tool, *options, '--daq', 'pcap', '-c', config, '-r', captures / 'complete.pcap', '-T'], cwd=output, env=env)
    runs = {}
    for name in ['complete', 'changed', 'gap']:
        destination = output / ('snort-' + name); destination.mkdir()
        run = command([tool, *options, '--daq', 'pcap', '-c', config, '-r', captures / (name + '.pcap'), '-A', 'fast', '-l', destination, '-N', '-y'], cwd=destination, env=env)
        alert_path = destination / 'alert'; alerts = alert_path.read_text() if alert_path.exists() else ''
        flows = re.findall(r'\{TCP\}\s+(\d+\.\d+\.\d+\.\d+):(\d+)\s+->\s+(\d+\.\d+\.\d+\.\d+):(\d+)', alerts)
        runs[name] = {'alert_text': alerts, 'alert_sha256': hashlib.sha256(alerts.encode()).hexdigest(),
                      'alert_five_tuples': [[a, int(b), c, int(d), 'tcp'] for a, b, c, d in flows],
                      'stdout_tail': run['stdout_text'][-1500:], 'stderr_tail': run['stderr_text'][-1500:]}
    ports = {row[1] for row in runs['complete']['alert_five_tuples']}
    if not {40001, 40002} <= ports: raise AssertionError('The teaching rule did not match both allowed and denied HTTP control flows.')
    negative_config = output / 'snort-negative.conf'; negative_config.write_text(configuration.replace('lab-signal', 'marker-not-present'))
    negative_dir = output / 'snort-negative'; negative_dir.mkdir()
    negative = command([tool, *options, '--daq', 'pcap', '-c', negative_config, '-r', captures / 'complete.pcap', '-A', 'fast', '-l', negative_dir, '-N'], cwd=negative_dir, env=env)
    negative_alert = negative_dir / 'alert'
    if negative_alert.exists() and negative_alert.read_text().strip(): raise AssertionError('Unexpected marker-negative alert.')
    invalid_config = output / 'snort-invalid.conf'; invalid_config.write_text('include definitely-absent-teaching.rules\n')
    invalid = command([tool, *options, '--daq', 'pcap', '-c', invalid_config, '-r', captures / 'complete.pcap', '-T'], cwd=output, env=env, required=False)
    if invalid['status'] != 'completed' or invalid['exit_code'] == 0: raise AssertionError('Invalid configuration was not distinguished from the negative rule control.')
    return {'status': 'passed', 'version': version.strip(), 'configuration_validation_exit': checked['exit_code'], 'runs': runs,
            'valid_negative': {'exit_code': negative['exit_code'], 'alerts': 0},
            'configuration_error': {'exit_code': invalid['exit_code'], 'diagnostic': invalid['stderr_text'][-700:]},
            'limits': 'Actual Snort 2.9 offline detector, original single rule, generated PCAP. Marker alerts do not prove compromise, authorization, impact, or Snort-3 configuration support.'}


def run(output, *, snort=None, zeek=None, daq_dir=None, afl_dir=None, afl_cc=None, boofuzz_python=None, env=None):
    output = Path(output).resolve()
    if output.exists(): raise ValueError('Use a new output folder; previous evidence is retained.')
    output.mkdir(parents=True)
    # Preserve the inherited hard limit: a library must not be prevented from
    # managing its own child limit by an irreversible parent hard-limit change.
    resource.setrlimit(resource.RLIMIT_CORE, (0, resource.getrlimit(resource.RLIMIT_CORE)[1]))
    runenv = os.environ.copy(); runenv.update(env or {}); runenv['TZ'] = 'UTC'
    record = {'schema_version': 1, 'status': 'inconclusive', 'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'source_files': {name: hashlib.sha256((LAB / name).read_bytes()).hexdigest() for name in SOURCE_NAMES},
              'environment': {'system': platform.system(), 'release': platform.release(), 'machine': platform.machine(), 'python': platform.python_version(), 'libc': list(platform.libc_ver()), 'identity': host_lab.identity()},
              'rights': 'Source/input read and new-folder write/execute, owned ACL management and ephemeral loopback binding. No administrator operation, global service/firewall/user change or remote target.',
              'engine_requests': {'snort': bool(snort), 'zeek': bool(zeek), 'afl': bool(afl_dir and afl_cc), 'boofuzz': bool(boofuzz_python)}}
    try:
        record['capture_manifest'] = network_lab.generate(output / 'captures')
        analysis = {}
        for name in ['complete', 'changed', 'gap', 'conflict', 'truncated']:
            try: analysis[name] = network_lab.analyze(output / 'captures' / (name + '.pcap'))
            except ValueError as error: analysis[name] = {'status': 'inconclusive', 'reason': str(error)}
        record['packet_analysis'] = analysis
        record['empty_filter_control'] = network_lab.analyze(output / 'captures/complete.pcap', 443)
        record['linux_host'] = host_lab.run_linux()
        record['windows_model'] = host_lab.windows_cases(output / 'windows')
        record['stateful_controls'] = state_service.controls()
        record['snort'] = snort_run(snort, output / 'captures', output, runenv, daq_dir=daq_dir) if snort else {'status': 'blocked', 'reason': 'No Snort-2 executable supplied.'}
        record['zeek'] = zeek_run(zeek, output / 'captures', output, runenv) if zeek else {'status': 'blocked', 'reason': 'No Zeek executable supplied.'}
        if zeek:
            http = record['zeek']['runs']['complete']['logs']['http']
            documents = elastic_lab.normalize(http)
            record['query_model'] = elastic_lab.exercises(documents)
            (output / 'elastic-documents.json').write_text(json.dumps(documents, indent=2) + '\n')
            record['correlation'] = []
            conns = {row['uid']: row for row in record['zeek']['runs']['complete']['logs']['conn']}
            alerts = record['snort'].get('runs', {}).get('complete', {}).get('alert_five_tuples', [])
            for row in http:
                key = [row['id.orig_h'], row['id.orig_p'], row['id.resp_h'], row['id.resp_p'], 'tcp']
                packet = next(f for f in analysis['complete']['flows'] if f['five_tuple'] == key)
                if packet['http_status'] != row['status_code']: raise AssertionError('Packet/Zeek status disagreement.')
                record['correlation'].append({'zeek_uid': row['uid'], 'five_tuple': key, 'connection_state': conns[row['uid']]['conn_state'],
                                              'packet_http_status': packet['http_status'], 'zeek_http_status': row['status_code'],
                                              'snort_marker_matches': sum(a == key for a in alerts),
                                              'evidence_scope': 'UID joins Zeek logs; tuple and capture/time scope join packet and Snort evidence. Same marker matches both 200 and 403; no compromise inference.'})
        else: record['query_model'] = {'status': 'blocked', 'reason': 'No actual Zeek HTTP records; the driver does not fabricate engine-derived documents.'}
        record['afl'] = run_afl(output / 'afl', afl_dir, afl_cc, env=runenv) if afl_dir and afl_cc else {'status': 'blocked', 'reason': 'AFL engine and matching compiler not supplied.'}
        if boofuzz_python:
            command([boofuzz_python, LAB / 'fuzz_driver.py', '--boofuzz-only', '--output', output / 'boofuzz'], cwd=output, env=runenv)
            record['boofuzz'] = json.loads((output / 'boofuzz/boofuzz-run.json').read_text())
        else: record['boofuzz'] = {'status': 'blocked', 'reason': 'An interpreter with boofuzz 0.4.2 was not supplied.'}
        try:
            capture_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); capture_socket.close()
            capture = {'status': 'available-but-unexecuted', 'live_capture_executed': False}
        except OSError as error:
            capture = {'status': 'blocked', 'live_capture_executed': False, 'errno': error.errno, 'reason': error.strerror}
        record['unexecuted'] = {'raw_packet_capture': capture,
                               'windows_live': {'status': 'blocked', 'reason': 'No Windows kernel/PowerShell host. Supplied collector is unexecuted; XML/SDDL models stay distinct.'},
                               'elasticsearch': {'status': 'blocked', 'reason': 'No local cluster. Current one-ID namespace maps only UID 0; an ordinary-user Elasticsearch service cannot be started here. Query model is not engine execution.'},
                               'binary_only_instrumentation': {'status': 'unexecuted', 'reason': 'No AFL QEMU/FRIDA runtime supplied. Source instrumentation is not binary-only execution.'},
                               'learner_transfer': {'status': 'pending', 'reason': 'No independent immediate/delayed learner trial conducted.'}}
        if record['linux_host']['status'] != 'passed': raise AssertionError('Local Linux host controls did not pass.')
        record['status'] = 'passed'
        record['pass_scope'] = 'Core local controls and all explicitly requested engines passed. Unexecuted capabilities remain blocked/pending and are not included in this pass.'
    except (OSError, ValueError, RuntimeError, AssertionError) as error:
        record['error'] = type(error).__name__ + ': ' + str(error)
    (output / 'b013-run.json').write_text(json.dumps(record, indent=2) + '\n')
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    for key in ['snort', 'zeek', 'daq-dir', 'afl-dir', 'afl-cc', 'boofuzz-python']: parser.add_argument('--' + key, type=Path)
    parser.add_argument('--library-path'); parser.add_argument('--afl-path'); parser.add_argument('--clang', type=Path); parser.add_argument('--zeek-prefix', type=Path)
    args = parser.parse_args(); env = {}
    if args.library_path: env['LD_LIBRARY_PATH'] = args.library_path
    if args.afl_path: env['AFL_PATH'] = args.afl_path
    if args.clang: env['AFL_CC'] = str(args.clang)
    if args.zeek_prefix:
        env['ZEEKPATH'] = ':'.join(str(args.zeek_prefix / name) for name in ['share/zeek', 'share/zeek/policy', 'share/zeek/site', 'share/zeek/builtin-plugins'])
        env['ZEEK_PLUGIN_PATH'] = str(args.zeek_prefix / 'lib/zeek/plugins')
    result = run(args.output, snort=args.snort, zeek=args.zeek, daq_dir=args.daq_dir, afl_dir=args.afl_dir, afl_cc=args.afl_cc, boofuzz_python=args.boofuzz_python, env=env)
    print(json.dumps({'status': result['status'], 'requested_engines': result['engine_requests'], 'error': result.get('error'),
                      'pass_scope': result.get('pass_scope'), 'unexecuted': result.get('unexecuted')}, indent=2))
    return 0 if result['status'] == 'passed' else 2


if __name__ == '__main__': raise SystemExit(main())
